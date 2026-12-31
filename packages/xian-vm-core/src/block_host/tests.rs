//! A block host's reads see what its transaction's host syscalls staged.
use super::*;
use crate::state_view::tests::{encoded, Fixture};
use crate::VmBudget;

fn int(value: i64) -> VmValue {
    VmValue::Int(value.into())
}

/// A view holding `stored` in LMDB and `pending` in the overlay.
fn fixture(name: &str, stored: &[(&str, &str)], pending: &[(&str, Option<&str>)]) -> Fixture {
    let stored: Vec<(&str, Vec<u8>)> = stored
        .iter()
        .map(|(key, value)| (*key, encoded(value).to_vec()))
        .collect();
    let stored: Vec<(&str, &[u8])> = stored
        .iter()
        .map(|(key, value)| (*key, &value[..]))
        .collect();
    Fixture::new(&format!("block-host-{name}"), &stored, pending)
}

/// A host over `fixture` for a metered transaction to `submission`.
fn host<'a>(fixture: &Fixture, modules: &'a Modules) -> BlockHost<'a> {
    BlockHost::new(
        fixture.view.clone(),
        modules,
        Default::default(),
        HostCharges::new(budget(100_000_000), true, "submission"),
        inputs(),
    )
}

/// A transaction context with a block time and the zk feature on.
fn inputs() -> TxInputs {
    TxInputs {
        context: crate::VmExecutionContext {
            caller: Some("alice".to_owned()),
            signer: Some("alice".to_owned()),
            now: VmValue::Int(7.into()),
            ..Default::default()
        },
    }
}

fn budget(raw: u64) -> VmBudget {
    VmBudget::new(raw, &crate::protocols::P1.rules)
}

fn scan(host: &mut BlockHost<'_>, prefix: &str) -> Vec<(String, VmValue)> {
    let mut seen = Vec::new();
    host.visit_prefix(prefix, &mut |key, value| {
        seen.push((key, value));
        true
    })
    .unwrap();
    seen
}

#[test]
fn reads_see_staged_writes_before_the_overlay_and_lmdb() {
    let fixture = fixture(
        "get",
        &[("c.stored", "lmdb"), ("c.both", "lmdb")],
        &[("c.both", Some("overlay")), ("c.gone", Some("overlay"))],
    );
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    host.writes.stage("c.both", int(1));
    host.writes.stage("c.gone", VmValue::None);
    host.writes.stage("c.new", int(2));
    assert_eq!(host.get("c.stored").unwrap(), Some(text("lmdb")));
    assert_eq!(host.get("c.both").unwrap(), Some(int(1)));
    assert_eq!(host.get("c.gone").unwrap(), None);
    assert_eq!(host.get("c.new").unwrap(), Some(int(2)));
    assert!(host.stop.is_none());
}

#[test]
fn scans_merge_staged_entries_into_the_overlay_and_lmdb() {
    let fixture = fixture(
        "scan",
        &[("c.h:a", "lmdb"), ("c.h:c", "lmdb"), ("c.h:e", "lmdb")],
        &[("c.h:b", Some("overlay")), ("c.h:c", None)],
    );
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    host.writes.stage("c.h:a", int(1));
    host.writes.stage("c.h:d", int(4));
    host.writes.stage("c.h:e", VmValue::None);
    assert_eq!(
        scan(&mut host, "c.h:"),
        vec![
            ("c.h:a".to_owned(), int(1)),
            ("c.h:b".to_owned(), text("overlay")),
            ("c.h:d".to_owned(), int(4)),
        ]
    );
}

#[test]
fn hash_scans_skip_only_the_exact_null_excluded_from_the_state_root() {
    let fixture = Fixture::new(
        "block-host-absent",
        &[
            ("c.h:a", b"null"),
            ("c.h:b", b"7"),
            ("c.h:c", b"null"),
            ("c.h:d", br#""null""#),
            ("c.h:e", b"[null]"),
            ("c.h:f", b" null "),
        ],
        &[],
    );
    fixture
        .view
        .overlay()
        .lock()
        .unwrap()
        .write("c.h:b", Some(b"null".as_slice().into()));
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    host.writes.stage("c.h:c", int(3));
    assert_eq!(host.get("c.h:a").unwrap(), None);
    assert_eq!(host.get("c.h:b").unwrap(), None);
    assert_eq!(
        scan(&mut host, "c.h:"),
        vec![
            ("c.h:c".to_owned(), int(3)),
            ("c.h:d".to_owned(), text("null")),
            ("c.h:e".to_owned(), VmValue::List(vec![VmValue::None])),
            ("c.h:f".to_owned(), VmValue::None),
        ]
    );
}

#[test]
fn a_staged_ir_text_is_the_contracts_module_and_nothing_else_is() {
    let fixture = fixture("ir", &[("con_a.__xian_ir_v1__", "stored ir")], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let module_text = |host: &mut BlockHost<'_>, name: &str| match host.ir(name).unwrap() {
        Ir::Text(module) => Some(module.text.to_string()),
        _ => None,
    };
    host.writes.stage("con_b.__xian_ir_v1__", text("staged ir"));
    assert_eq!(
        module_text(&mut host, "con_b"),
        Some("staged ir".to_owned())
    );
    // Like `load_module_ir_json`, a staged value that is not IR text leaves
    // the stored IR in place.
    host.writes.stage("con_a.__xian_ir_v1__", text(""));
    assert_eq!(
        module_text(&mut host, "con_a"),
        Some("stored ir".to_owned())
    );
    // The staged module never enters the run's shared cache.
    let mut fresh = self::host(&fixture, &modules);
    assert_eq!(module_text(&mut fresh, "con_b"), None);
}

#[test]
fn the_staged_writes_leave_with_the_transaction() {
    let fixture = fixture("take", &[], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    host.writes.stage("c.k", int(1));
    let mut writes = std::collections::BTreeMap::new();
    let (staged, _) = host.finish().unwrap();
    staged.settle(0, &mut writes, &mut Vec::new());
    assert_eq!(writes.get("c.k"), Some(&int(1)));
    let mut next = self::host(&fixture, &modules);
    assert_eq!(next.get("c.k").unwrap(), None);
}

/// The syscall of a contract metadata change.
fn change(host: &mut BlockHost<'_>, syscall: &str, args: &[VmValue]) -> Option<VmValue> {
    metadata::change(host, syscall, args, &[]).map(|result| result.unwrap())
}

#[test]
fn metadata_changes_stage_the_value_and_charge_its_encoded_bytes_to_the_entry() {
    let fixture = fixture("set-owner", &[("con_x.__owner__", "alice")], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let owner = change(
        &mut host,
        "contract.set_owner",
        &[text("con_x"), text("bob")],
    );
    let developer = change(
        &mut host,
        "contract.set_developer",
        &[text("con_x"), text("dev2")],
    );
    assert_eq!(
        (owner, developer),
        (Some(VmValue::None), Some(VmValue::None))
    );
    assert_eq!(host.get("con_x.__owner__").unwrap(), Some(text("bob")));
    assert_eq!(host.get("con_x.__developer__").unwrap(), Some(text("dev2")));
    // (encoded key + encoded value) * 25: ("con_x.__owner__" + "\"bob\"")
    // and ("con_x.__developer__" + "\"dev2\""), no write cap.
    let charged = (15 + 5) * 25 + (19 + 6) * 25;
    let (_, charges) = host.finish().unwrap();
    assert_eq!(charges.raw_cost(), charged);
    let mut costs = std::collections::HashMap::from([("submission".to_owned(), 7)]);
    charges.add_contract_costs(&mut costs);
    assert_eq!(costs["submission"], 7 + charged);
}

#[test]
fn a_metadata_change_past_the_budget_fails_as_the_python_host_reports_it() {
    let fixture = fixture("set-owner-budget", &[], &[]);
    let modules = Modules::default();
    let shared = budget(400);
    let mut host = BlockHost::new(
        fixture.view.clone(),
        &modules,
        Default::default(),
        HostCharges::new(shared.clone(), true, "con_entry"),
        inputs(),
    );
    let refused = metadata::change(
        &mut host,
        "contract.set_owner",
        &[text("con_x"), text("bob")],
        &[],
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(refused.to_string(), "VmRuntimeExecutionError: Out of chi.");
    // Staged before the charge; the failed transaction drops it.
    assert_eq!(host.get("con_x.__owner__").unwrap(), Some(text("bob")));
    assert_eq!(host.finish().unwrap().1.raw_cost(), 500);
    // The shared budget took the charge.
    assert!(shared.charge(0).is_err());
}

#[test]
fn unmetered_metadata_changes_are_free() {
    let fixture = fixture("set-owner-free", &[], &[]);
    let modules = Modules::default();
    let mut host = BlockHost::new(
        fixture.view.clone(),
        &modules,
        Default::default(),
        HostCharges::new(budget(1), false, "submission"),
        inputs(),
    );
    change(&mut host, "contract.set_owner", &[text("con_x"), int(5)]);
    assert_eq!(host.get("con_x.__owner__").unwrap(), Some(int(5)));
    assert_eq!(host.finish().unwrap().1.raw_cost(), 0);
}

#[test]
fn metadata_changes_name_a_contract_by_its_name_or_handle() {
    let fixture = fixture("set-owner-back", &[], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let handle = VmValue::ContractHandle(crate::VmContractHandle {
        module: "con_y".to_owned(),
        origin: "dynamic_import".to_owned(),
    });
    assert_eq!(
        metadata::change(&mut host, "contract.set_owner", &[handle, text("bob")], &[]).unwrap(),
        Ok(VmValue::None)
    );
    assert_eq!(host.get("con_y.__owner__").unwrap(), Some(text("bob")));
    // Anything else is no contract name: the call fails (revision 14).
    assert_eq!(
        metadata::change(&mut host, "contract.set_owner", &[int(5), text("bob")], &[])
            .unwrap()
            .unwrap_err()
            .to_string(),
        "VmRuntimeExecutionError: contract metadata syscall arguments must be strings"
    );
    assert!(host.stop.is_none());
    // Any other shape is not served here.
    assert!(change(&mut host, "contract.set_owner", &[text("con_x")]).is_none());
    assert!(metadata::change(
        &mut host,
        "contract.set_owner",
        &[text("con_x"), text("bob")],
        &[("extra".to_owned(), int(1))]
    )
    .is_none());
    assert!(change(&mut host, "contract.owner_of", &[text("con_x")]).is_none());
    assert_eq!(host.get("con_x.__owner__").unwrap(), None);
}

const EVENTS: &str = "v = Variable()
Built = LogEvent(\"Built\", {\"by\": indexed(str), \"start\": int})

@construct
def seed(start: int):
    assert start > 0, \"bad start\"
    v.set(start)
    Built({\"by\": ctx.caller, \"start\": start})

@export
def get():
    return v.get()
";

/// `contract.deploy` as `submission.submit_contract` calls it.
fn deployment(name: &str, code: &str, start: Option<i64>) -> Vec<(String, VmValue)> {
    let arguments = start.map_or(VmValue::None, |start| {
        VmValue::Dict(vec![(text("start"), int(start))])
    });
    vec![
        ("name".to_owned(), text(name)),
        ("code".to_owned(), text(code)),
        ("owner".to_owned(), VmValue::None),
        ("constructor_args".to_owned(), arguments),
        ("developer".to_owned(), text("dev")),
        ("deployer".to_owned(), VmValue::None),
        ("initiator".to_owned(), VmValue::None),
    ]
}

fn deploy(host: &mut BlockHost<'_>, kwargs: &[(String, VmValue)]) -> Result<VmValue, String> {
    deploy::deploy(
        host,
        &mut Default::default(),
        "contract.deploy",
        &[],
        kwargs,
    )
    .expect("contract.deploy is served here")
    .map_err(|error| error.to_string())
}

#[test]
fn a_deployment_runs_the_constructor_and_stages_its_effects_and_metadata() {
    let fixture = fixture("deploy", &[], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let mut storage = std::collections::BTreeMap::new();
    deploy::deploy(
        &mut host,
        &mut storage,
        "contract.deploy",
        &[],
        &deployment("con_new", EVENTS, Some(5)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(storage.get("con_new.v"), Some(&int(5)));
    assert_eq!(host.get("con_new.__owner__").unwrap(), None);
    assert_eq!(
        host.get("con_new.__developer__").unwrap(),
        Some(text("dev"))
    );
    assert_eq!(
        host.get("con_new.__deployer__").unwrap(),
        Some(text("alice"))
    );
    assert_eq!(
        host.get("con_new.__initiator__").unwrap(),
        Some(text("alice"))
    );
    assert_eq!(host.get("con_new.__submitted__").unwrap(), Some(int(7)));
    let Some(VmValue::String(_)) = host.get("con_new.__source__").unwrap() else {
        panic!("the normalized source is staged");
    };
    assert!(matches!(host.ir("con_new").unwrap(), Ir::Text(_)));
    assert!(host.constructing.is_empty());
    // A second deployment of the name finds the staged one.
    assert_eq!(
        deploy(&mut host, &deployment("con_new", EVENTS, Some(5))),
        Err("VmRuntimeExecutionError: Contract already exists.".to_owned())
    );
    let (staged, charges) = host.finish().unwrap();
    let mut events = Vec::new();
    staged.settle(0, &mut std::collections::BTreeMap::new(), &mut events);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event, "Built");
    assert_eq!(events[0].caller, text("alice"));
    // The deployment itself, the constructor's work and the metadata writes.
    assert!(charges.raw_cost() > deployment_charge(EVENTS));
}

/// The deployment charge of submitted `code`.
fn deployment_charge(code: &str) -> u64 {
    deploy::DEPLOYMENT_BASE_COST + code.len() as u64 * deploy::DEPLOYMENT_COST_PER_SOURCE_BYTE
}

#[test]
fn a_deployment_pays_for_its_source_before_compiling_it() {
    let fixture = fixture("deploy-charge", &[], &[]);
    let modules = Modules::default();
    // A source that does not compile still pays for its compilation.
    let mut host = host(&fixture, &modules);
    let broken = "def broken(:\n";
    let refused = deploy(&mut host, &deployment("con_new", broken, None)).unwrap_err();
    assert!(refused.starts_with("CompilerError: "), "{refused}");
    assert_eq!(
        host.finish().unwrap().1.raw_cost(),
        // Gas7 also pays 22 key bytes at the read tariff when checking
        // whether the requested contract's IR already exists.
        deployment_charge(broken) + 44
    );
    // Out of budget for it: refused before compiling.
    let mut poor = BlockHost::new(
        fixture.view.clone(),
        &modules,
        Default::default(),
        HostCharges::new(budget(deployment_charge(broken) - 1), true, "submission"),
        inputs(),
    );
    assert_eq!(
        deploy(&mut poor, &deployment("con_new", broken, None)),
        Err("VmRuntimeExecutionError: Out of chi.".to_owned())
    );
    // Refused names and existing contracts are refused before the charge.
    let mut host = self::host(&fixture, &modules);
    assert!(deploy(&mut host, &deployment("Bad", broken, None)).is_err());
    assert_eq!(host.finish().unwrap().1.raw_cost(), 0);
}

#[test]
fn a_failed_constructor_fails_the_deployment_with_its_exception() {
    let fixture = fixture("deploy-fails", &[], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let refused = deploy::deploy(
        &mut host,
        &mut Default::default(),
        "contract.deploy",
        &[],
        &deployment("con_new", EVENTS, Some(0)),
    )
    .unwrap()
    .unwrap_err();
    assert!(
        refused
            .to_string()
            .starts_with("VmRuntimeExecutionError: contract constructor failed: "),
        "{refused}"
    );
    let exception = refused.exception().expect("the constructor's exception");
    assert_eq!(
        (exception.name.as_str(), &exception.args[..]),
        ("AssertionError", &[text("bad start")][..])
    );
    assert!(host.constructing.is_empty());
    assert_eq!(host.get("con_new.__xian_ir_v1__").unwrap(), None);
    assert_eq!(host.get("con_new.v").unwrap(), None);
    // The constructor's work still counts.
    assert!(host.finish().unwrap().1.raw_cost() > 0);
}

#[test]
fn deployments_refuse_bad_names_existing_contracts_and_bad_source_like_python() {
    let fixture = fixture("deploy-refused", &[("con_old.__source__", "x = 1")], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let refused = |host: &mut BlockHost<'_>, name: &str, code: &str| {
        deploy(host, &deployment(name, code, None)).unwrap_err()
    };
    let unsafe_name = "AssertionError: Contract name must start with a lowercase ASCII letter \
                       and contain only lowercase ASCII letters, digits, and underscores.";
    assert_eq!(refused(&mut host, "Bad", EVENTS), unsafe_name);
    assert_eq!(refused(&mut host, "con_é", EVENTS), unsafe_name);
    for name in ["1con", "_con", "con-x", "con x", "con\0"] {
        assert_eq!(refused(&mut host, name, EVENTS), unsafe_name, "{name:?}");
    }
    // The length limit counts characters, so 40 two-byte characters (80
    // bytes) fail the name rule, not the length check.
    assert_eq!(refused(&mut host, &"é".repeat(40), EVENTS), unsafe_name);
    assert_eq!(
        refused(&mut host, &"é".repeat(65), EVENTS),
        "AssertionError: Contract name length exceeds 64 characters!"
    );
    assert_eq!(
        refused(&mut host, "", EVENTS),
        "AssertionError: Contract name must be a non-empty string."
    );
    assert_eq!(
        refused(&mut host, &"c".repeat(65), EVENTS),
        "AssertionError: Contract name length exceeds 64 characters!"
    );
    assert_eq!(
        refused(&mut host, "con_old", EVENTS),
        "VmRuntimeExecutionError: Contract already exists."
    );
    assert_eq!(
        refused(&mut host, "con_new", ""),
        "VmRuntimeExecutionError: native contract deployment requires non-empty source code"
    );
    let syntax = refused(&mut host, "con_new", "def broken(:\n");
    assert!(syntax.starts_with("CompilerError: "), "{syntax}");
    assert!(syntax.contains("\n[{\"severity\":\"error\""), "{syntax}");
    assert!(host.stop.is_none());
}

#[test]
fn deployments_accept_names_at_the_rule_boundaries() {
    let fixture = fixture("deploy-boundary-names", &[], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let longest = format!("c{}", "_9".repeat(31)) + "z";
    assert_eq!(longest.len(), 64);
    for name in ["a", "z_0", longest.as_str()] {
        let deployed = deploy(&mut host, &deployment(name, EVENTS, Some(1)));
        assert!(deployed.is_ok(), "{name}: {deployed:?}");
    }
}

#[test]
fn pre_retirement_zk_source_cannot_be_deployed() {
    let source = "@export\ndef get():\n    return zk.is_available()\n";
    let fixture = fixture("retired-zk", &[], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    assert!(deploy(&mut host, &deployment("con_zk", source, None)).is_err());
}

#[test]
fn constructor_arguments_reach_the_constructor_as_they_are() {
    let fixture = fixture("deploy-args", &[], &[]);
    let modules = Modules::default();
    for (arguments, expected) in [
        // No wire round trip: a tuple stays a tuple (and fails `start: int`).
        (
            VmValue::Dict(vec![(text("start"), VmValue::Tuple(vec![int(1)]))]),
            "TypeError",
        ),
        (
            VmValue::Dict(vec![(int(1), int(1))]),
            "VmRuntimeExecutionError: constructor_args keys must be strings",
        ),
        (
            VmValue::List(vec![]),
            "VmRuntimeExecutionError: constructor_args must be a dict",
        ),
    ] {
        let mut host = host(&fixture, &modules);
        let mut kwargs = deployment("con_new", EVENTS, None);
        kwargs[3].1 = arguments;
        let error = deploy(&mut host, &kwargs).unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert!(host.stop.is_none());
    }
}

#[test]
fn a_code_hash_charges_the_bytes_it_hashes_first() {
    let source = "x = 1\n".repeat(100);
    let fixture = fixture("code-hash", &[("con_x.__source__", &source)], &[]);
    let modules = Modules::default();
    let mut host = host(&fixture, &modules);
    let args = [text("con_x"), text("source")];
    let digest = metadata::read(&mut host, "contract.code_hash", &args, &[]).unwrap();
    assert!(matches!(digest.unwrap(), VmValue::String(hex) if hex.len() == 64));
    let missing = [text("con_none"), text("source")];
    assert_eq!(
        metadata::read(&mut host, "contract.code_hash", &missing, &[])
            .unwrap()
            .unwrap(),
        VmValue::None
    );
    assert_eq!(host.finish().unwrap().1.raw_cost(), source.len() as u64 * 4);
    // Out of budget: refused before hashing.
    let mut poor = BlockHost::new(
        fixture.view.clone(),
        &modules,
        Default::default(),
        HostCharges::new(budget(10), true, "con_entry"),
        inputs(),
    );
    let refused = metadata::read(&mut poor, "contract.code_hash", &args, &[]).unwrap();
    assert_eq!(
        refused.unwrap_err().to_string(),
        "VmRuntimeExecutionError: Out of chi."
    );
}

#[test]
fn registered_accounts_and_strict_policy_disable_classical_signature_authority() {
    use crate::bundle_executor::HostServices;
    let name = "ab".repeat(32);
    let record = format!("_accounts.records:{name}");
    let transition = r#"{"version":1,"transition_chi":10,"enrollment_open":false}"#;
    let f = Fixture::new("classical-authority", &[], &[]);
    let modules = Modules::default();
    let mut host = self::host(&f, &modules);
    assert!(host.legacy_signature_allowed(&name).unwrap());
    for (policy, enrolled, expected) in [
        (transition, false, true),
        (transition, true, false),
        (r#"{"version":2,"transition_chi":100}"#, false, false),
        // Open enrollment only lets the node register keys. It is no classical authority.
        (
            r#"{"version":2,"transition_chi":100,"enrollment_open":true}"#,
            false,
            false,
        ),
        (r#"{"version":1,"enrollment_open":true}"#, false, false),
        ("null", false, false),
    ] {
        let mut overlay = crate::block_state::lock(f.view.overlay());
        overlay.write("_accounts.policy", Some(policy.as_bytes().into()));
        overlay.write(&record, enrolled.then(|| b"malformed".as_slice().into()));
        drop(overlay);
        assert_eq!(host.legacy_signature_allowed(&name).unwrap(), expected);
    }
}
