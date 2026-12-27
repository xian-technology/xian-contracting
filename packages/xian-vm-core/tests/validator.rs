#![cfg(feature = "validator")]

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::sync::Arc;
use xian_fastpath_core::canonical_json;
use xian_vm_core::lmdb_env::{LmdbEnv, OpenOptions};
use xian_vm_core::protocols::{Schedule, EXECUTION_POLICY_KEY, P1};
use xian_vm_core::state_root::empty_root;
use xian_vm_core::validator::{
    account_candidate, admit_transaction, decode_stored_value, encode_receipt, encode_stored_value,
    nonce_key, prepared_cached_tx, prepared_transition, record_key, BlockExecutor, BlockMeta,
    BlockPolicy, BlockState, HashedKeys, StagedRoot, StateView,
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
    let path = std::env::temp_dir().join(format!(
        "xian-validator-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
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

fn meta() -> BlockMeta {
    BlockMeta {
        nanos: 1_700_000_000_000_000_000,
        height: VmValue::Int(1.into()),
        hash: VmValue::String("ab".repeat(32)),
        chain_id: VmValue::String("local".into()),
    }
}

fn paid_policy() -> BlockPolicy {
    BlockPolicy {
        meter_execution: true,
        charge_fees: true,
        distribute_fee_rewards: false,
        protected_keys: Vec::new(),
        rules: &P1.rules,
    }
}

#[test]
fn the_host_can_charge_and_encode_an_admitted_call() {
    let raw = signed_call();
    let document = admit_transaction(&raw, "local").unwrap();
    assert_paid(&raw, &document);
}

#[test]
fn compact_spend_preserves_the_admitted_call() {
    // At this boundary the node already checked the frame and proofs.
    let payload = admit_transaction(&signed_call(), "local").unwrap()["payload"].clone();
    let mut raw = b"XIAN\x01XIAN-ACCOUNT-AUTH\0\x01\x01".to_vec();
    raw.resize(5 + 3401, 0);
    raw.extend_from_slice(canonical_json(&payload).unwrap().as_bytes());
    let document = account_candidate(&raw, "local").unwrap();
    assert!(prepared_transition(&raw, &meta(), 100).is_none());
    assert_paid(&raw, &document);
}

fn assert_paid(raw: &[u8], document: &Value) {
    let meta = meta();
    let tx = prepared_cached_tx(raw, document, &meta)
        .unwrap()
        .with_minimum(500)
        .unwrap();
    assert_eq!(tx.sender(), document["payload"]["sender"]);
    let balance = format!("currency.balances:{}", tx.sender());
    let (view, path) = seeded_view(&balance);
    let policy = paid_policy();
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

#[test]
fn account_proof_requires_both_signatures_frame_epoch_and_role() {
    use libcrux_ml_dsa::ml_dsa_65;
    use xian_vm_core::validator::{verify_account_proof, AccountRole};

    let ed = SigningKey::from_bytes(&[13; 32]);
    let pq = ml_dsa_65::generate_key_pair([14; 32]);
    let payload = b"local host proof test";
    let (ed_key, pq_key) = (
        ed.verifying_key().to_bytes(),
        pq.verification_key.as_ref().try_into().unwrap(),
    );
    let message = [
        b"XIAN-ACCOUNT-TX\0\x01\x01\x0btransaction".as_slice(),
        &5u64.to_be_bytes(),
        &ed_key,
        pq.verification_key.as_ref(),
        &(payload.len() as u32).to_be_bytes(),
        payload,
    ]
    .concat();
    let signature = ml_dsa_65::sign(&pq.signing_key, &message, b"", [15; 32]).unwrap();
    let frame = [
        b"XIAN-ACCOUNT-AUTH\0\x01\x01".as_slice(),
        &5u64.to_be_bytes(),
        &ed.sign(&message).to_bytes(),
        signature.as_ref(),
    ]
    .concat();
    let check = |epoch, role, frame: &[u8]| {
        verify_account_proof(&ed_key, pq_key, epoch, role, payload, frame)
    };
    assert!(check(5, AccountRole::Transaction, &frame));
    assert!(!check(6, AccountRole::Transaction, &frame));
    assert!(!check(5, AccountRole::Authority, &frame));
    for index in [0, 20, 28, 28 + 64, frame.len() - 1] {
        let mut damaged = frame.clone();
        damaged[index] ^= 1;
        assert!(!check(5, AccountRole::Transaction, &damaged));
    }
}

#[test]
fn only_exact_policies_have_a_version_and_strict_ones_are_never_classical() {
    use xian_vm_core::validator::{allows_classical, policy_version};
    for (raw, version) in [
        (
            r#"{"version":1,"transition_chi":1,"enrollment_open":true}"#,
            Some(1),
        ),
        (r#"{"version":1,"transition_chi":1}"#, None),
        (r#"{"version":2,"transition_chi":1}"#, Some(2)),
        (
            r#"{"version":2,"transition_chi":1,"enrollment_open":true}"#,
            Some(2),
        ),
        (
            r#"{"version":2,"transition_chi":1,"enrollment_open":false}"#,
            Some(2),
        ),
        (
            r#"{"version":2,"transition_chi":1,"enrollment_open":1}"#,
            None,
        ),
        (
            r#"{"version":2,"transition_chi":1,"enrollment_open":null}"#,
            None,
        ),
        (r#"{"version":2,"transition_chi":1,"open":true}"#, None),
        (
            r#"{"version":2,"transition_chi":0,"enrollment_open":true}"#,
            None,
        ),
        (
            r#"{"version":2,"transition_chi":1,"enrollment_open":true,"legacy":true}"#,
            None,
        ),
        (
            r#"{"version":3,"transition_chi":1,"enrollment_open":true}"#,
            None,
        ),
    ] {
        let policy = decode_stored_value(raw.as_bytes()).unwrap();
        assert_eq!(policy_version(&policy), version, "{raw}");
        assert_eq!(allows_classical(Some(&policy)), version == Some(1), "{raw}");
    }
}

#[test]
fn strict_transition_uses_the_dedicated_preparation_path() {
    let raw = transition_wire();
    let doc = account_candidate(&raw, "local").unwrap();
    assert!(prepared_cached_tx(&raw, &doc, &meta()).is_none());
    assert!(prepared_transition(&raw, &meta(), 0).is_none());
    assert!(prepared_transition(&raw, &meta(), 101).is_none());
    let tx = prepared_transition(&raw, &meta(), 100).unwrap();
    assert_eq!(tx.sender(), doc["payload"]["sender"]);
    let key = record_key(tx.sender());
    let balance = format!("currency.balances:{}", tx.sender());
    let (view, path) = seeded_view(&balance);
    let outcome = BlockExecutor::new(view.clone(), paid_policy())
        .execute(&tx)
        .unwrap();
    assert_eq!(outcome.status, 0);
    assert_eq!(outcome.chi_used, 100.into());
    let record = view.get(&key).unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&encode_stored_value(&record).unwrap()).unwrap(),
        doc["payload"]["kwargs"]["record"]
    );
    let remaining = decode_stored_value(br#"{"__fixed__":"9.9"}"#).unwrap();
    assert_eq!(view.get(&balance).unwrap(), Some(remaining));
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn an_unfunded_transition_never_stages_the_new_authority() {
    let tx = prepared_transition(&transition_wire(), &meta(), 100).unwrap();
    let (view, path) = seeded_view("currency.balances:someone_else");
    let outcome = BlockExecutor::new(view.clone(), paid_policy())
        .execute(&tx)
        .unwrap();
    assert_eq!(outcome.status, 1);
    assert_eq!(view.get(&record_key(tx.sender())).unwrap(), None);
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}

/// An opening and the later spend of the same call, both structurally admitted.
/// The node checks the proofs before this boundary.
fn first_and_later(call: Value) -> (Vec<u8>, Vec<u8>, Value) {
    use xian_fastpath_core::compact_account::{account_address, OPENING_TAG, TAG};
    let pairs = [(1, 32), (3, 1952), (2, 32), (4, 1952)];
    let keys: Vec<u8> = pairs.iter().flat_map(|(b, n)| vec![*b; *n]).collect();
    let mut payload = json!({
        "sender": account_address(keys.as_slice().try_into().unwrap()),
        "chain_id": "local", "chi_supplied": 1000, "nonce": 0,
        "contract": "con_copy_metering", "function": "index", "kwargs": {"n": 64, "k": 1}
    });
    for (key, value) in call.as_object().unwrap() {
        payload[key] = value.clone();
    }
    let mut frame = b"XIAN-ACCOUNT-AUTH\0\x01\x01".to_vec();
    frame.resize(3401, 0);
    let body = canonical_json(&payload).unwrap().into_bytes();
    let pair = |ed: u8, pq: u8| json!({"ed25519": hex::encode([ed; 32]), "ml_dsa_65": hex::encode([pq; 1952])});
    let record = json!({"version": 1, "epoch": 0, "active": pair(1, 3), "recovery": pair(2, 4)});
    (
        [OPENING_TAG, &frame, &keys, &body].concat(),
        [TAG, &frame, &body].concat(),
        record,
    )
}

fn run(view: &StateView, raw: &[u8]) -> Value {
    run_under(paid_policy(), view, raw)
}

fn run_under(policy: BlockPolicy, view: &StateView, raw: &[u8]) -> Value {
    use xian_vm_core::validator::prepared_tx;
    let doc = account_candidate(raw, "local").unwrap();
    let cached = prepared_cached_tx(raw, &doc, &meta()).unwrap();
    // The lowest minimum: the chi used must show what each byte costs.
    let outcome = BlockExecutor::new(view.clone(), policy)
        .execute(&cached.with_minimum(1).unwrap())
        .unwrap();
    assert_eq!(
        prepared_tx(raw, &meta()).unwrap().sender(),
        doc["payload"]["sender"]
    );
    serde_json::from_slice(&encode_receipt("test", &outcome, None).unwrap()).unwrap()
}

fn balance_of(raw: &[u8]) -> String {
    let doc = account_candidate(raw, "local").unwrap();
    let sender = doc["payload"]["sender"].as_str().unwrap().to_owned();
    format!("currency.balances:{sender}")
}

fn on_fresh_state(balance: &str, test: impl FnOnce(&StateView)) {
    let (view, path) = seeded_view(balance);
    test(&view);
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}

/// What the state holds under the sender's record key.
fn stored_record(view: &StateView, balance: &str) -> Option<Vec<u8>> {
    let key = record_key(balance.split_once(':').unwrap().1);
    view.get(&key)
        .unwrap()
        .map(|record| encode_stored_value(&record).unwrap())
}

#[test]
fn an_opening_costs_the_same_as_the_later_call_and_leaves_its_record() {
    let (first, later, record) = first_and_later(json!({}));
    let balance = balance_of(&first);
    let mut later_receipt = Value::Null;
    on_fresh_state(&balance, |view| {
        later_receipt = run(view, &later);
        assert_eq!(stored_record(view, &balance), None);
    });
    on_fresh_state(&balance, |view| {
        let mut receipt = run(view, &first);
        assert_eq!(receipt["status"], 0);
        let stored = stored_record(view, &balance).unwrap();
        assert_eq!(stored, canonical_json(&record).unwrap().as_bytes());
        // The record is one more write. Everything else, the chi and the
        // remaining balance included, is the receipt of the later call.
        let written = receipt["state"].as_array_mut().unwrap().remove(0);
        assert_eq!(written["value"], record);
        assert_eq!(receipt, later_receipt);
        // A second opening of the same account in the block adds nothing.
        assert_eq!(run(view, &first)["state"].as_array().unwrap().len(), 1);
        assert_eq!(stored_record(view, &balance).unwrap(), stored);
    });
}

#[test]
fn an_opening_whose_call_fails_still_leaves_its_record() {
    for call in [
        json!({"function": "missing"}),
        json!({"contract": "con_missing"}),
        json!({"kwargs": {"n": "x", "k": 1}}),
        // Out of chi: the transaction alone uses more than ten.
        json!({"chi_supplied": 10}),
    ] {
        let (first, later, record) = first_and_later(call.clone());
        let balance = balance_of(&first);
        let mut charged = Value::Null;
        on_fresh_state(&balance, |view| charged = run(view, &later));
        on_fresh_state(&balance, |view| {
            let receipt = run(view, &first);
            assert_eq!(receipt["status"], 1, "{call}");
            assert_eq!(receipt["chi_used"], charged["chi_used"], "{call}");
            let state = receipt["state"].as_array().unwrap();
            assert_eq!(state[0]["value"], record, "{call}");
            assert_eq!(state[1..], charged["state"].as_array().unwrap()[..]);
            assert_eq!(state.len(), 2, "the fee was paid");
            assert!(stored_record(view, &balance).is_some(), "{call}");
        });
    }
}

#[test]
fn an_opening_that_cannot_pay_leaves_nothing() {
    let (first, _, _) = first_and_later(json!({}));
    let balance = balance_of(&first);
    on_fresh_state("currency.balances:other", |view| {
        // One chi less than the budget of 1000 chi at 1000 chi per token.
        for poor in [
            None,
            Some(br#"{"__fixed__":"0.999"}"#.as_slice()),
            Some(b"\"1\""),
        ] {
            view.overlay()
                .lock()
                .unwrap()
                .write(&balance, poor.map(Into::into));
            let receipt = run(view, &first);
            assert_eq!(receipt["status"], 1);
            let state = receipt["state"].as_array().unwrap();
            assert!(state.iter().all(|write| write["key"] == balance));
            assert_eq!(stored_record(view, &balance), None);
        }
    });
}

#[test]
fn an_opening_on_a_network_without_fees_leaves_its_record() {
    let (first, _, _) = first_and_later(json!({}));
    let balance = balance_of(&first);
    on_fresh_state("currency.balances:other", |view| {
        let free = BlockPolicy {
            charge_fees: false,
            ..paid_policy()
        };
        assert_eq!(run_under(free, view, &first)["status"], 0);
        assert!(stored_record(view, &balance).is_some());
    });
}

#[test]
fn an_opening_never_replaces_a_stored_record() {
    let (first, _, _) = first_and_later(json!({}));
    let balance = balance_of(&first);
    on_fresh_state(&balance, |view| {
        let key = record_key(balance.split_once(':').unwrap().1);
        let rotated = br#"{"epoch":1}"#;
        view.overlay()
            .lock()
            .unwrap()
            .write(&key, Some(rotated.as_slice().into()));
        let receipt = run(view, &first);
        assert_eq!(receipt["status"], 0);
        assert_eq!(stored_record(view, &balance).unwrap(), rotated);
    });
}

// The VM receives an already authenticated operation. Keep its opaque record
// and proof fields short here. The node owns key validation and role framing.
fn transition_wire() -> Vec<u8> {
    let doc = json!({
        "metadata": {"tx_format": "xian_account_v1", "auth": {"signature": "proof"}},
        "payload": {
            "sender": "ab".repeat(32), "nonce": 0, "chain_id": "local",
            "contract": "_accounts", "function": "rotate", "chi_supplied": 100,
            "kwargs": {"record": {"epoch": 1, "version": 1}},
        }
    });
    hex::encode(canonical_json(&doc).unwrap()).into_bytes()
}

#[test]
fn patch_readers_preserve_wire_tags_until_decoding_values() {
    use xian_vm_core::validator::parse_wire_json;
    let input = br#"{
        "x":0, "\u0061":"\ud83c\udf31",
        "x":[-9007199254740991,9007199254740991,true,null,{"__fixed__":"1.0"}]
    }"#;
    let string = |text: &str| VmValue::String(text.to_owned());
    let expected = VmValue::Dict(vec![
        (
            string("x"),
            VmValue::List(vec![
                VmValue::Int((-9007199254740991_i64).into()),
                VmValue::Int(9007199254740991_i64.into()),
                VmValue::Bool(true),
                VmValue::None,
                VmValue::Dict(vec![(string("__fixed__"), string("1.0"))]),
            ]),
        ),
        (string("a"), string("🌱")),
    ]);
    assert_eq!(parse_wire_json(input).unwrap(), expected);
    let with_bom = [b"\xef\xbb\xbf".as_slice(), input].concat();
    assert_eq!(parse_wire_json(&with_bom).unwrap(), expected);
    assert!(decode_stored_value(&with_bom).is_err());
    let nested = format!("{}0{}", "[".repeat(132), "]".repeat(132));
    assert!(parse_wire_json(nested.as_bytes()).is_ok());
    assert!(decode_stored_value(nested.as_bytes()).is_err());
}

#[test]
fn patch_readers_check_integer_spelling_even_in_overwritten_fields() {
    use xian_vm_core::validator::parse_wire_json;
    for token in [
        "-0",
        "00",
        "1.0",
        "1e0",
        "NaN",
        "-Infinity",
        "9007199254740992",
        "-9007199254740992",
    ] {
        let input = format!(r#"{{"x":[{token}],"x":0}}"#);
        assert!(parse_wire_json(input.as_bytes()).is_err(), "{input}");
    }
    assert!(parse_wire_json(b"\xff").is_err());
    assert!(parse_wire_json(br#""\ud800""#).is_err());
    assert!(parse_wire_json(br#"{"\ud800":null}"#).is_err());
}

#[test]
fn patch_policy_uses_vm_truth_and_rate_rules() {
    use xian_vm_core::validator::{is_truthy, valid_chi_rate, CHI_RATE_KEY};
    assert_eq!(CHI_RATE_KEY, "chi_cost.S:value");
    assert!(!is_truthy(&VmValue::List(vec![])));
    assert!(is_truthy(&VmValue::String("0".into())));
    assert_eq!(valid_chi_rate(VmValue::Int(1.into())), Some(1.into()));
    assert_eq!(valid_chi_rate(VmValue::Bool(true)), None);
    assert_eq!(valid_chi_rate(VmValue::Int(0.into())), None);
}

#[test]
fn patch_files_detect_json_byte_encodings_without_changing_lmdb() {
    use xian_vm_core::validator::parse_wire_json;
    let check = |bytes: Vec<u8>| {
        assert_eq!(
            parse_wire_json(&bytes).unwrap(),
            VmValue::String("𐀀".into())
        );
        assert!(parse_wire_json(&bytes[1..]).is_err());
        assert!(decode_stored_value(&bytes).is_err());
    };
    for prefix in ["", "\u{feff}"] {
        let input = format!("{prefix}\"𐀀\"");
        for encode in [u16::to_be_bytes, u16::to_le_bytes] {
            check(input.encode_utf16().flat_map(encode).collect());
        }
        for encode in [u32::to_be_bytes, u32::to_le_bytes] {
            check(input.chars().map(u32::from).flat_map(encode).collect());
        }
    }
    assert!(parse_wire_json(&[0xff, 0xfe, 0, 0xd8]).is_err());
    assert!(parse_wire_json(&[0, 0, 0xfe, 0xff, 0, 0, 0xd8, 0]).is_err());
}

fn query() -> xian_vm_core::validator::QueryCall {
    use xian_vm_core::validator::{call_kwargs, QueryCall};
    QueryCall {
        sender: "alice".into(),
        contract: "con_copy_metering".into(),
        function: "index".into(),
        kwargs: call_kwargs(&json!({"n":64,"k":1})).unwrap(),
        input_hash: "fe".repeat(32),
    }
}

#[test]
fn query_estimates_match_execute_tx_without_staging_fees() {
    use xian_vm_core::validator::Estimate;
    let key = "currency.balances:alice";
    let (view, path) = seeded_view(key);
    let mut policy = paid_policy();
    policy.distribute_fee_rewards = true;
    // Reference results from Python execute_tx on this module and state.
    for (budget, minimum, status, used, balance) in [
        (2000, 500, 0, 750, "9.25"),
        (2000, 0, 0, 513, "9.487"),
        (1, 0, 1, 500, "9.5"),
    ] {
        let terms = Estimate {
            supplied: 1000,
            budget,
            minimum,
            size_bytes: 130,
        };
        let outcome = query()
            .execute(&view, &meta(), policy.clone(), Some(terms))
            .unwrap();
        assert_eq!(outcome.status, status);
        assert_eq!(outcome.chi_used, used.into());
        assert_eq!(
            outcome.writes,
            [(
                key.into(),
                decode_stored_value(json!({"__fixed__":balance}).to_string().as_bytes()).unwrap()
            )]
        );
        assert!(outcome.rewards.is_none());
        assert!(!outcome.unprepared);
        assert!(view.overlay().lock().unwrap().items("").next().is_none());
        assert_eq!(view.get(key).unwrap(), Some(VmValue::Int(10.into())));
    }
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn query_views_read_the_callers_overlay_but_never_stage_changes() {
    let (view, path) = seeded_view("currency.balances:alice");
    let policy = BlockPolicy {
        meter_execution: false,
        charge_fees: false,
        ..paid_policy()
    };
    let run = || {
        query()
            .execute(&view, &meta(), policy.clone(), None)
            .unwrap()
    };
    let outcome = run();
    assert_eq!(outcome.status, 0);
    assert_eq!(outcome.result, VmValue::Int(0.into()));
    assert_eq!(outcome.chi_used, 5.into());
    assert!(outcome.writes.is_empty() && outcome.events.is_empty());
    let ir = "con_copy_metering.__xian_ir_v1__";
    view.overlay().lock().unwrap().write(ir, None);
    assert_eq!(run().status, 1);
    assert_eq!(view.get(ir).unwrap(), None);
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn query_events_use_the_same_sorted_abci_encoding_as_receipts() {
    use xian_vm_core::{
        validator::{event_value, write_abci_json},
        VmEvent,
    };
    let event = VmEvent {
        contract: "con_test".into(),
        event: "Transfer".into(),
        signer: VmValue::String("alice".into()),
        caller: VmValue::None,
        data_indexed: vec![],
        data: vec![
            ("z".into(), VmValue::Int(1.into())),
            ("a".into(), VmValue::Bytes("é".as_bytes().to_vec())),
        ],
    };
    let mut json = String::new();
    write_abci_json(&mut json, &event_value(&event)).unwrap();
    assert_eq!(
        json,
        r#"{"caller":null,"contract":"con_test","data":{"a":"\u00e9","z":1},"data_indexed":{},"event":"Transfer","signer":"alice"}"#
    );
}

#[test]
fn query_hash_and_caller_reach_the_contract_and_its_writes_are_isolated() {
    use xian_compiler_core::{compile_contract_source, CompileOptions};
    use xian_vm_core::validator::QueryCall;

    let source = "state = Variable()
@export
def sample():
    random.seed()
    value = random.getrandbits(29)
    state.set(value)
    return [ctx.signer, ctx.caller, ctx.this, value]
";
    let compiled = compile_contract_source(
        "con_sample",
        source,
        &CompileOptions {
            vm_profile: "xian_vm_v2".into(),
        },
    )
    .unwrap();
    let (view, path) = seeded_view("currency.balances:alice");
    let bytes = encode_stored_value(&VmValue::String(compiled.vm_ir_json)).unwrap();
    view.overlay()
        .lock()
        .unwrap()
        .write("con_sample.__xian_ir_v1__", Some(bytes.into()));
    let policy = BlockPolicy {
        meter_execution: false,
        charge_fees: false,
        ..paid_policy()
    };
    // Captured from Python execute_tx with the same metadata and input hashes.
    for (seed, expected) in [("fe", 157727466), ("fa", 281034992)] {
        let call = QueryCall {
            sender: "alice".into(),
            contract: "con_sample".into(),
            function: "sample".into(),
            kwargs: vec![],
            input_hash: seed.repeat(32),
        };
        let outcome = call.execute(&view, &meta(), policy.clone(), None).unwrap();
        assert_eq!(outcome.status, 0);
        let mut result = String::new();
        xian_vm_core::validator::write_abci_json(&mut result, &outcome.result).unwrap();
        assert_eq!(
            result,
            json!(["alice", "alice", "con_sample", expected]).to_string()
        );
        assert_eq!(
            outcome.writes,
            [("con_sample.state".into(), VmValue::Int(expected.into()))]
        );
        assert_eq!(view.get("con_sample.state").unwrap(), None);
    }
    drop(view);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_native_host_reads_the_block_protocol_from_the_stored_schedule() {
    let launch = Schedule::genesis(&P1, 10_000, 1_000).unwrap();
    let mut overlay = BlockState::default();
    overlay.write(
        EXECUTION_POLICY_KEY,
        Some(launch.encode().into_bytes().into()),
    );
    let stored = overlay
        .lookup(EXECUTION_POLICY_KEY)
        .unwrap()
        .as_deref()
        .unwrap();
    let schedule = Schedule::from_value(&decode_stored_value(stored).unwrap()).unwrap();
    assert_eq!(schedule, launch);
    let protocol = schedule.protocol_for(2).unwrap();
    assert_eq!(protocol.id, 1);
    let policy = BlockPolicy {
        rules: &protocol.rules,
        ..paid_policy()
    };
    assert_eq!(policy.rules.transaction_base_chi, 5);
    assert_eq!(schedule.status(1).stop, None);
}
