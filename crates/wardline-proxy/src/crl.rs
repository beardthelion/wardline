//! CRL distribution: durable local persistence and the (optional) remote control-plane feed.
//!
//! OSS default is local-only: revocations and epoch bumps arrive via `POST /revoke` and
//! `POST /epoch`, and are persisted to disk so a restart never forgets them. When a CRL sync URL
//! is configured (a hosted Team/Enterprise control plane), the proxy polls it for a signed feed.
//! The sync watermark only advances on a successful, fully-verified fetch, so a dead control
//! plane trips the fail-closed watchdog for long-lived delegations.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use wardline_core::revocation::{verify_epoch_update, verify_revocation_signature};
use wardline_core::{CrlSnapshot, SignedEpochUpdate, SignedRevocation};

use crate::{now_secs, AppState};

/// Wire format served by a CRL control plane at its sync URL.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrlFeed {
    #[serde(default)]
    pub revocations: Vec<SignedRevocation>,
    #[serde(default)]
    pub epochs: Vec<SignedEpochUpdate>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CrlApplyReport {
    pub revoked: usize,
    pub epochs: usize,
    pub rejected: Vec<String>,
}

/// Verify and apply a feed. Revocations must be signed by a pinned root (a feed carries no proof
/// bundles, and roots are axiomatic ancestors of every chain). Epoch updates are checked for
/// signature and authorization; their timestamps are not skew-limited because watermarks are
/// monotonic, so replaying an old update can never lower anything.
pub fn apply_crl_feed(state: &AppState, feed: &CrlFeed) -> CrlApplyReport {
    let mut report = CrlApplyReport::default();
    for rev in &feed.revocations {
        if let Err(e) = verify_revocation_signature(rev) {
            report.rejected.push(format!("revocation {}: {e}", rev.revoke_cid));
            continue;
        }
        if !state.root_dids.contains(&rev.iss) {
            report.rejected.push(format!("revocation {}: issuer is not a pinned root", rev.revoke_cid));
            continue;
        }
        if !state.store.is_revoked(&rev.revoke_cid) {
            state.store.revoke(&rev.revoke_cid);
            report.revoked += 1;
        }
    }
    for upd in &feed.epochs {
        if let Err(e) = verify_epoch_update(upd, &state.root_dids, upd.ts, 0) {
            report.rejected.push(format!("epoch {}: {e}", upd.target_did));
            continue;
        }
        if upd.min_epoch > state.store.min_epoch(&upd.target_did)
            && state.store.bump_epoch(&upd.target_did, upd.min_epoch).is_ok()
        {
            report.epochs += 1;
        }
    }
    report
}

/// Load a persisted snapshot; a missing file is an empty snapshot.
pub fn load_snapshot(path: &Path) -> Result<CrlSnapshot, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("corrupt crl file {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CrlSnapshot::default()),
        Err(e) => Err(format!("cannot read crl file {}: {e}", path.display())),
    }
}

/// Persist the store snapshot atomically (write temp file, then rename).
pub fn persist(state: &AppState) {
    let Some(path) = &state.crl_persist_path else { return };
    let snap = state.store.snapshot();
    let bytes = serde_json::to_vec_pretty(&snap).expect("snapshot serialization is infallible");
    let tmp = path.with_extension("tmp");
    let result = std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, path));
    if let Err(e) = result {
        eprintln!("wardline-proxy warn: failed to persist crl to {}: {e}", path.display());
    }
}

/// Fetch one feed from a control plane. Redirects are refused and the body is capped at 8 MiB.
pub async fn fetch_feed(url: &str, bearer: Option<&str>) -> Result<CrlFeed, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client.get(url).header("accept", "application/json");
    if let Some(token) = bearer {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await.map_err(|e| format!("crl fetch failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("crl endpoint returned {}", resp.status()));
    }
    let (body, truncated) = crate::ssrf::read_bounded(resp.bytes_stream(), 8 * 1024 * 1024)
        .await
        .map_err(|e| e.to_string())?;
    if truncated {
        return Err("crl feed exceeds 8 MiB".into());
    }
    serde_json::from_slice(&body).map_err(|e| format!("crl feed is not valid json: {e}"))
}

/// Where the sync watermark comes from.
#[derive(Debug, Clone)]
pub enum CrlSource {
    /// Local-only: revocations arrive via the HTTP API; the watermark is maintained locally.
    Local,
    /// Remote control plane feed polled at the sync URL.
    Remote { url: String, bearer: Option<String> },
}

/// Run the CRL sync loop forever. Local mode refreshes the watermark each interval; remote mode
/// refreshes it only after a successful fetch and apply.
pub async fn run_sync_loop(state: Arc<AppState>, source: CrlSource, interval: Duration) {
    loop {
        match &source {
            CrlSource::Local => state.store.note_sync(now_secs()),
            CrlSource::Remote { url, bearer } => match fetch_feed(url, bearer.as_deref()).await {
                Ok(feed) => {
                    let report = apply_crl_feed(&state, &feed);
                    for r in &report.rejected {
                        eprintln!("wardline-proxy warn: crl feed entry rejected: {r}");
                    }
                    if report.revoked > 0 || report.epochs > 0 {
                        persist(&state);
                    }
                    state.store.note_sync(now_secs());
                }
                Err(e) => eprintln!("wardline-proxy warn: crl sync failed (watchdog will fail closed): {e}"),
            },
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::keys::{did_for_signing_key, generate_signing_key};

    #[test]
    fn feed_applies_only_root_signed_entries() {
        let root = generate_signing_key();
        let root_did = did_for_signing_key(&root);
        let stranger = generate_signing_key();
        let state = AppState::new(vec![root_did.clone()], generate_signing_key(), None);

        let mut good = SignedRevocation { iss: root_did.clone(), revoke_cid: "bafygood".into(), reason: "x".into(), ts: 1, sig: String::new() };
        good.sign(&root);
        let mut bad = SignedRevocation { iss: did_for_signing_key(&stranger), revoke_cid: "bafybad".into(), reason: "x".into(), ts: 1, sig: String::new() };
        bad.sign(&stranger);
        let mut epoch = SignedEpochUpdate { iss: root_did.clone(), target_did: root_did.clone(), min_epoch: 5, ts: 1, sig: String::new() };
        epoch.sign(&root);
        let mut forged = epoch.clone();
        forged.min_epoch = 99; // signature no longer matches

        let feed = CrlFeed { revocations: vec![good, bad], epochs: vec![epoch.clone(), forged] };
        let report = apply_crl_feed(&state, &feed);
        assert_eq!(report.revoked, 1);
        assert_eq!(report.epochs, 1);
        assert_eq!(report.rejected.len(), 2);
        assert!(state.store.is_revoked("bafygood"));
        assert!(!state.store.is_revoked("bafybad"));
        assert_eq!(state.store.min_epoch(&root_did), 5);

        // replaying the same feed is a no-op
        let again = apply_crl_feed(&state, &CrlFeed { revocations: vec![], epochs: vec![epoch] });
        assert_eq!(again.epochs, 0);
        assert!(again.rejected.is_empty());
    }

    #[test]
    fn persist_and_reload() {
        let dir = std::env::temp_dir().join(format!("wardline-crl-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("crl.json");
        let mut state = AppState::new(vec![], generate_signing_key(), None);
        state.crl_persist_path = Some(path.clone());
        state.store.revoke("bafyx");
        persist(&state);
        let snap = load_snapshot(&path).unwrap();
        assert_eq!(snap.revoked, vec!["bafyx".to_string()]);
        assert_eq!(load_snapshot(&dir.join("missing.json")).unwrap(), CrlSnapshot::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
