//! `wardline audit export`: a verified, tamper-evident provenance report from the spool.
//!
//! Every CAR archive is re-verified while exporting (content addressing, `prev_cid` hash links,
//! sequence continuity, receipt signatures and, when known, the expected gateway signer). Each
//! record carries its own `verified` flag so a reviewer can spot tampering row by row.

use std::path::PathBuf;

use serde_json::{json, Value};

use wardline_core::keys::did_for_signing_key;
use wardline_core::ToolReceipt;
use wardline_spool::car::read_car;

use crate::config::{default_home, WardlineConfig};
use crate::{load_signing_key, now_secs, CmdError, CmdOutput};

pub const AUDIT_SCHEMA: &str = "wardline.audit.v1";

#[derive(clap::Subcommand, Debug)]
pub enum AuditCommand {
    /// Export verified provenance records
    Export(ExportArgs),
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditFormat {
    Json,
    Jsonl,
    Csv,
}

#[derive(clap::Args, Debug)]
pub struct ExportArgs {
    /// Output format
    #[arg(long, value_enum, default_value = "json")]
    pub format: AuditFormat,
    /// Only records at or after this time (unix seconds, YYYY-MM-DD, or RFC 3339)
    #[arg(long)]
    pub since: Option<String>,
    /// Only this session id
    #[arg(long)]
    pub session: Option<String>,
    /// Only `allow` or `deny` decisions
    #[arg(long)]
    pub decision: Option<String>,
    /// wardline home directory (default: $WARDLINE_HOME or ~/.wardline)
    #[arg(long)]
    pub home: Option<PathBuf>,
    /// Read CAR files from this directory instead of the configured spool
    #[arg(long)]
    pub spool_dir: Option<PathBuf>,
    /// Write the report to a file instead of stdout
    #[arg(long)]
    pub output: Option<PathBuf>,
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Unix seconds -> `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs = ts % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, (secs / 60) % 60, secs % 60)
}

/// Parse unix seconds, `YYYY-MM-DD`, or RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`).
pub fn parse_time(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        return s.parse().map_err(|e| format!("bad timestamp '{s}': {e}"));
    }
    let bad = || format!("bad timestamp '{s}': use unix seconds, YYYY-MM-DD or RFC 3339");
    let num = |r: &str| r.parse::<i64>().map_err(|_| bad());
    if s.len() < 10 {
        return Err(bad());
    }
    let (date, rest) = s.split_at(10);
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3 {
        return Err(bad());
    }
    let (y, mo, d) = (num(parts[0])?, num(parts[1])?, num(parts[2])?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    let mut secs = days_from_civil(y, mo, d) * 86_400;
    if !rest.is_empty() {
        let rest = rest.strip_prefix(['T', 't', ' ']).ok_or_else(bad)?;
        if rest.len() < 8 {
            return Err(bad());
        }
        let (hms, mut tz) = rest.split_at(8);
        let t: Vec<&str> = hms.split(':').collect();
        if t.len() != 3 {
            return Err(bad());
        }
        secs += num(t[0])? * 3600 + num(t[1])? * 60 + num(t[2])?;
        if let Some(frac) = tz.strip_prefix('.') {
            let end = frac.find(|c: char| !c.is_ascii_digit()).unwrap_or(frac.len());
            tz = &frac[end..];
        }
        match tz {
            "Z" | "z" | "" => {}
            _ if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) => {
                let off = num(&tz[1..3])? * 3600 + num(&tz[4..6])? * 60;
                secs -= if tz.starts_with('+') { off } else { -off };
            }
            _ => return Err(bad()),
        }
    }
    u64::try_from(secs).map_err(|_| bad())
}

/// Verify one CAR file and turn every block into an audit record.
fn records_for_car(path: &std::path::Path, expected_signer: Option<&str>) -> Result<Vec<Value>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let car_sha256 = hex::encode(wardline_core::cidutil::sha256(&bytes));
    let car = read_car(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let car_file = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let mut prev = String::new();
    let mut expected_seq = 0u64;
    let mut out = Vec::new();
    for (i, blk) in car.blocks.iter().enumerate() {
        let mut errors: Vec<String> = Vec::new();
        let receipt: ToolReceipt = match serde_json::from_slice(&blk.block) {
            Ok(r) => r,
            Err(e) => {
                out.push(json!({
                    "car_file": car_file, "car_sha256": car_sha256, "block_index": i,
                    "verified": false, "verify_errors": [format!("block is not a receipt: {e}")],
                }));
                continue;
            }
        };
        if receipt.cid_bytes() != blk.cid {
            errors.push("content hash does not match block cid".into());
        }
        if receipt.prev_cid != prev {
            errors.push(format!("prev_cid does not link to the previous block ({prev})"));
        }
        if receipt.seq != expected_seq {
            errors.push(format!("sequence gap: expected {expected_seq}, found {}", receipt.seq));
        }
        if let Err(e) = receipt.verify_signature() {
            errors.push(format!("signature invalid: {e}"));
        }
        if let Some(signer) = expected_signer {
            if receipt.signer() != signer {
                errors.push(format!("signed by {} instead of this gateway ({signer})", receipt.signer()));
            }
        }
        let cap = &receipt.capability;
        out.push(json!({
            "ts": receipt.ts,
            "time": rfc3339(receipt.ts),
            "session_id": receipt.session_id,
            "seq": receipt.seq,
            "decision": receipt.effective_decision(),
            "reason": receipt.reason,
            "agent_did": receipt.actor_did,
            "capability": { "with": cap["with"], "can": cap["can"] },
            "resource": cap["with"],
            "ability": cap["can"],
            "auth_ucan_cid": receipt.auth_ucan_cid,
            "input_sha256": receipt.input_sha256,
            "output_sha256": receipt.output_sha256,
            "receipt_cid": receipt.cid_string(),
            "prev_cid": receipt.prev_cid,
            "signer_did": receipt.signer(),
            "car_file": car_file,
            "car_sha256": car_sha256,
            "block_index": i,
            "verified": errors.is_empty(),
            "verify_errors": errors,
        }));
        prev = receipt.cid_string();
        expected_seq = receipt.seq + 1;
    }
    Ok(out)
}

pub const CSV_COLUMNS: [&str; 18] = [
    "time", "ts", "session_id", "seq", "decision", "reason", "agent_did", "resource", "ability",
    "auth_ucan_cid", "input_sha256", "output_sha256", "receipt_cid", "prev_cid", "signer_did",
    "car_file", "car_sha256", "verified",
];

fn csv_field(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    // neutralize spreadsheet formula injection, then quote
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn cmd_audit(cmd: AuditCommand) -> Result<CmdOutput, CmdError> {
    let AuditCommand::Export(args) = cmd;
    let home = args.home.clone().unwrap_or_else(default_home);
    let cfg = WardlineConfig::load(&home).ok();
    let spool_dir = match (&args.spool_dir, &cfg) {
        (Some(d), _) => d.clone(),
        (None, Some(c)) => c.resolve(&home, &c.spool.dir),
        (None, None) => return Err("no wardline.toml found: pass --home or --spool-dir".to_string().into()),
    };
    let expected_signer = cfg.as_ref().and_then(|c| {
        load_signing_key(&c.resolve(&home, &c.identity.proxy_key).display().to_string())
            .ok()
            .map(|k| did_for_signing_key(&k))
    });
    let since = args.since.as_deref().map(parse_time).transpose()?;
    if let Some(d) = &args.decision {
        if d != "allow" && d != "deny" {
            return Err(format!("--decision must be allow or deny, not '{d}'").into());
        }
    }

    let mut cars: Vec<PathBuf> = std::fs::read_dir(&spool_dir)
        .map_err(|e| format!("cannot read spool dir {}: {e}", spool_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "car"))
        .collect();
    cars.sort();

    let mut records = Vec::new();
    let mut unreadable = Vec::new();
    for car in &cars {
        match records_for_car(car, expected_signer.as_deref()) {
            Ok(r) => records.extend(r),
            Err(e) => unreadable.push(e),
        }
    }
    records.retain(|r| {
        since.is_none_or(|s| r["ts"].as_u64().unwrap_or(0) >= s)
            && args.session.as_deref().is_none_or(|s| r["session_id"] == s)
            && args.decision.as_deref().is_none_or(|d| r["decision"] == d)
    });
    records.sort_by(|a, b| {
        (a["ts"].as_u64(), a["session_id"].as_str(), a["seq"].as_u64())
            .cmp(&(b["ts"].as_u64(), b["session_id"].as_str(), b["seq"].as_u64()))
    });

    let count = |f: &dyn Fn(&Value) -> bool| records.iter().filter(|r| f(r)).count();
    let mut sessions: Vec<&str> = records.iter().filter_map(|r| r["session_id"].as_str()).collect();
    sessions.sort();
    sessions.dedup();
    let tampered = count(&|r| r["verified"] == false) + unreadable.len();
    let summary = json!({
        "records": records.len(),
        "allow": count(&|r| r["decision"] == "allow"),
        "deny": count(&|r| r["decision"] == "deny"),
        "sessions": sessions.len(),
        "verified": count(&|r| r["verified"] == true),
        "tampered": tampered,
        "unreadable_archives": unreadable,
    });
    let report = json!({
        "schema": AUDIT_SCHEMA,
        "generated_at": rfc3339(now_secs()),
        "spool_dir": spool_dir.display().to_string(),
        "expected_signer_did": expected_signer,
        "filters": { "since": since, "session": args.session, "decision": args.decision },
        "summary": summary,
        "records": records,
    });

    let rendered = match args.format {
        AuditFormat::Json => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n",
        AuditFormat::Jsonl => report["records"]
            .as_array()
            .map(|rs| rs.iter().map(|r| format!("{r}\n")).collect::<String>())
            .unwrap_or_default(),
        AuditFormat::Csv => {
            let mut s = CSV_COLUMNS.join(",") + "\n";
            for r in report["records"].as_array().into_iter().flatten() {
                s.push_str(&CSV_COLUMNS.iter().map(|c| csv_field(&r[*c])).collect::<Vec<_>>().join(","));
                s.push('\n');
            }
            s
        }
    };

    if let Some(path) = &args.output {
        std::fs::write(path, &rendered).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        let msg = json!({ "ok": tampered == 0, "output": path.display().to_string(), "format": format!("{:?}", args.format).to_lowercase(), "summary": report["summary"] });
        let human = format!("wrote {} records to {}\n", report["summary"]["records"], path.display());
        if tampered > 0 {
            return Err(CmdError { msg: format!("{tampered} record(s) failed verification"), details: Some(msg), human: Some(human) });
        }
        return Ok(CmdOutput { json: msg, human });
    }
    // the report itself is the machine-readable output in every format; tampering still prints
    // the full report (so reviewers see which rows failed) but exits non-zero
    if tampered > 0 {
        return Err(CmdError { msg: format!("{tampered} record(s) failed verification"), details: None, human: Some(rendered) });
    }
    Ok(CmdOutput { json: Value::Null, human: rendered })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_roundtrip() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_766_102_400), "2025-12-19T00:00:00Z");
        assert_eq!(parse_time("2025-12-19").unwrap(), 1_766_102_400);
        assert_eq!(parse_time("2025-12-19T00:00:00Z").unwrap(), 1_766_102_400);
        assert_eq!(parse_time("2025-12-19T02:00:00.123+02:00").unwrap(), 1_766_102_400);
        assert_eq!(parse_time("1766102400").unwrap(), 1_766_102_400);
        assert_eq!(parse_time(&rfc3339(1_799_999_999)).unwrap(), 1_799_999_999);
        assert!(parse_time("yesterday").is_err());
        assert!(parse_time("2025-13-01").is_err());
    }

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_field(&json!("a,b")), "\"a,b\"");
        assert_eq!(csv_field(&json!("say \"hi\"")), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field(&json!("=cmd()")), "'=cmd()");
        assert_eq!(csv_field(&json!(true)), "true");
    }
}
