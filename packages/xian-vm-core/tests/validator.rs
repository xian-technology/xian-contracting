#![cfg(feature = "validator")]

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::sync::Arc;
use xian_fastpath_core::canonical_json;
use xian_vm_core::lmdb_env::{LmdbEnv, OpenOptions};
use xian_vm_core::state_root::empty_root;
use xian_vm_core::validator::{
    admit_transaction, decode_stored_value, encode_receipt, encode_stored_value, nonce_key,
    prepared_cached_tx, BlockExecutor, BlockMeta, BlockPolicy, BlockState, HashedKeys, StagedRoot,
    StateView,
};
use xian_vm_core::VmValue;

#[test]
fn a_native_host_can_prepare_and_rollback_nonce_state() {
    let mut overlay = BlockState::default();
    let key = nonce_key("alice");
    let nonce = VmValue::Int(42.into());
    let bytes = encode_stored_value(&nonce).unwrap();
    overlay.write(&key, Some(bytes.into()));
    let stored = overlay.lookup(&key).unwrap().as_deref().unwrap();
    assert_eq!(decode_stored_value(stored).unwrap(), nonce);

    let hashed = HashedKeys::new(vec![], vec!["__n.".into()]);
    let mut root = StagedRoot::default();
    let staged = root.prepare(&overlay, &hashed).unwrap();
    assert_ne!(staged, empty_root());
    assert_eq!(key, "__n.alice:");
    root.rollback();
    assert_eq!(
        root.prepare(&BlockState::default(), &hashed).unwrap(),
        empty_root()
    );
}

fn signed_call() -> Vec<u8> {
    let signer = SigningKey::from_bytes(&[8; 32]);
    let payload = json!({
        "sender": hex::encode(signer.verifying_key().to_bytes()),
        "chain_id": "local", "chi_supplied": 1000, "nonce": 0,
        "contract": "con_copy_metering", "function": "index", "kwargs": {"n": 64, "k": 1}
    });
    let signature = signer.sign(canonical_json(&payload).unwrap().as_bytes());
    let document = json!({
        "metadata": {"signature": hex::encode(signature.to_bytes())}, "payload": payload
    });
    hex::encode(canonical_json(&document).unwrap()).into_bytes()
}

fn seeded_view(balance: &str) -> (StateView, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("xian-validator-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let store = LmdbEnv::open(
        &path,
        OpenOptions {
            map_size: 1 << 20,
            max_dbs: 1,
            readahead: true,
            writemap: false,
            sync: true,
            metasync: true,
            readonly: false,
            lock: true,
        },
    )
    .unwrap();
    let compiled: Value =
        serde_json::from_str(include_str!("vectors/copy_metering_ir.json")).unwrap();
    let ir = encode_stored_value(&VmValue::String(compiled["ir"].to_string())).unwrap();
    store
        .write(|state| {
            state.put(b"con_copy_metering.__xian_ir_v1__", &ir)?;
            state.put(b"chi_cost.S:value", b"1000")?;
            state.put(balance.as_bytes(), b"10")
        })
        .unwrap();
    (StateView::new(Arc::new(store), Default::default()), path)
}

#[test]
fn the_host_can_charge_and_encode_an_admitted_call() {
    let raw = signed_call();
    let document = admit_transaction(&raw, "local").unwrap();
    let meta = BlockMeta {
        nanos: 1_700_000_000_000_000_000,
        height: VmValue::Int(1.into()),
        hash: VmValue::String("ab".repeat(32)),
        chain_id: VmValue::String("local".into()),
    };
    let tx = prepared_cached_tx(&raw, &document, &meta)
        .unwrap()
        .with_minimum(500)
        .unwrap();
    assert_eq!(tx.sender(), document["payload"]["sender"]);
    let balance = format!("currency.balances:{}", tx.sender());
    let (view, path) = seeded_view(&balance);
    let policy = BlockPolicy {
        meter_execution: true,
        charge_fees: true,
        distribute_fee_rewards: false,
        zk_enabled_without_state: false,
        protected_keys: Vec::new(),
    };
    let outcome = BlockExecutor::new(view.clone(), policy)
        .execute(&tx)
        .unwrap();
    let receipt: Value =
        serde_json::from_slice(&encode_receipt("test", &outcome, None).unwrap()).unwrap();
    assert_eq!(receipt["status"], 0, "{receipt}");
    assert_eq!(receipt["result"], 0);
    // The chosen floor of 500 plus half the unused reservation.
    assert_eq!(receipt["chi_used"], 750);
    assert_eq!(receipt["state"][0]["key"], balance);
    let after = br#"{"__fixed__":"9.25"}"#;
    assert_eq!(
        view.get(&balance).unwrap(),
        Some(decode_stored_value(after).unwrap())
    );
    assert_eq!(receipt["state"][0]["value"], json!({"__fixed__":"9.25"}));
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}
