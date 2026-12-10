//! CLI round-trip: keygen -> mint -> verify signatures; spool receipts -> verify-car.

use std::process::Command;

use wardline_core::chain::verify_token_signature;
use wardline_core::keys::{did_for_signing_key, generate_signing_key};
use wardline_spool::Spooler;

fn wardline(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wardline"))
        .args(args)
        .output()
        .expect("failed to run wardline binary")
}

#[test]
fn keygen_and_mint_roundtrip() {
    let dir = std::env::temp_dir().join(format!("wardline-cli-test-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("key.json");

    // keygen --out
    let out = wardline(&["keygen", "--out", key_path.to_str().unwrap()]);
    assert!(out.status.success(), "keygen failed: {}", String::from_utf8_lossy(&out.stderr));
    let key_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&key_path).unwrap()).unwrap();
    assert!(key_json["did"].as_str().unwrap().starts_with("did:key:z6Mk"));
    assert_eq!(key_json["secret_hex"].as_str().unwrap().len(), 64);

    // mint with the key file
    let aud = did_for_signing_key(&generate_signing_key());
    let out = wardline(&[
        "mint",
        "--iss-key", key_path.to_str().unwrap(),
        "--aud", &aud,
        "--with", "fs://workspace/repo/src/",
        "--can", "fs/read",
        "--nb", "{\"max_bytes\":1024}",
        "--ttl", "600",
        "--epoch", "14",
    ]);
    assert!(out.status.success(), "mint failed: {}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cid: b"), "expected cid on stderr: {stderr}");

    let token: wardline_core::UcanToken = serde_json::from_slice(&out.stdout).unwrap();
    verify_token_signature(&token).unwrap();
    assert_eq!(token.aud, aud);
    assert_eq!(token.nnc_epoch(), Some(14));
    assert_eq!(token.att[0].with, "fs://workspace/repo/src/");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verify_car_roundtrip() {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let dir = std::env::temp_dir().join(format!("wardline-cli-car-{}", rand::random::<u64>()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let spool = Spooler::new(&dir, generate_signing_key(), None);
    let proxy_key = generate_signing_key();
    let proxy_did = did_for_signing_key(&proxy_key);

    // build a three-step session of properly signed receipts
    let mut prev = String::new();
    for seq in 0..3u64 {
        let mut r = wardline_spool::ToolReceipt {
            session_id: "cli-sess".into(),
            seq,
            prev_cid: prev.clone(),
            actor_did: "did:key:z6Mkworker".into(),
            auth_ucan_cid: "bafyucan".into(),
            capability: serde_json::json!({"with": "fs://workspace/r/x", "can": "fs/read"}),
            input_sha256: "00".into(),
            output_sha256: "11".into(),
            ts: 1000 + seq,
            signer_did: proxy_did.clone(),
            sig: String::new(),
        };
        let sig = proxy_key.sign(&r.canonical_bytes());
        r.sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        prev = spool.ingest(&r).await.unwrap();
    }
    spool.finalize("cli-sess").await.unwrap();

    let car_path = dir.join("cli-sess.car");
    let item_path = dir.join("cli-sess.ans104");

    // verify-car with ans104 bundle and proxy-did enforcement
    let out = wardline(&[
        "verify-car",
        car_path.to_str().unwrap(),
        "--ans104", item_path.to_str().unwrap(),
        "--proxy-did", &proxy_did,
    ]);
    assert!(out.status.success(), "verify-car failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("3 receipts verified"), "unexpected output: {stdout}");

    // wrong proxy did is rejected
    let wrong = did_for_signing_key(&generate_signing_key());
    let out = wardline(&[
        "verify-car",
        car_path.to_str().unwrap(),
        "--proxy-did", &wrong,
    ]);
    assert!(!out.status.success(), "verify-car should fail for wrong proxy did");

    // corrupted car (flip a byte in the last block) is rejected
    let mut corrupted = std::fs::read(&car_path).unwrap();
    let n = corrupted.len();
    corrupted[n - 5] ^= 0xff;
    let bad_path = dir.join("corrupted.car");
    std::fs::write(&bad_path, &corrupted).unwrap();
    let out = wardline(&["verify-car", bad_path.to_str().unwrap()]);
    assert!(!out.status.success(), "verify-car should fail for corrupted content");

    let _ = std::fs::remove_dir_all(&dir);
}
