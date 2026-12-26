use super::*;

/// The protocols a test-protocols build supports, whatever this build's features.
static TABLE: &[&Protocol] = &[&P1, &TEST_P2];

fn components(protocol: &Protocol) -> Components {
    protocol.components.owned()
}

fn launch() -> Schedule {
    Schedule::genesis(&P1, 100, 10).unwrap()
}

fn upgrade(from_height: u64, protocol: &Protocol, proposal_id: u64) -> Entry {
    Entry {
        from_height,
        protocol: protocol.id,
        components: components(protocol),
        proposal_id: Some(proposal_id),
    }
}

/// The launch schedule with protocol 2 admitted at the end of block 50 for
/// height 200 (proposal 7).
fn upgraded() -> Schedule {
    launch().admit(50, upgrade(200, &TEST_P2, 7)).unwrap()
}

const LAUNCH_TEXT: &str = concat!(
    r#"{"version":1,"min_lead_blocks":100,"cancel_cutoff_blocks":10,"entries":["#,
    r#"{"from_height":1,"protocol":1,"components":{"#,
    r#""execution_revision":"xvm-execution-23","gas_schedule":"xvm-gas-8","#,
    r#""bytecode_version":"xvm-2","set_codec":"xian-set-1","#,
    r#""compiler_admission_revision":"xian-admission-11","#,
    r#""tx_admission_revision":"xian-fastpath-admission-6","#,
    r#""account_authorization_revision":"xian-account-authorization-3","#,
    r#""state_root":"xian-state-root-v4"}}]}"#
);

#[test]
fn the_launch_protocol_is_the_current_record_with_base_chi_5() {
    assert_eq!(P1.id, 1);
    assert_eq!(P1.rules.transaction_base_chi, 5);
    assert_eq!(launch().encode(), LAUNCH_TEXT);
    assert_eq!(newest_release().id, 1);
    assert!(!P1.test);
}

#[test]
fn the_test_protocol_changes_only_the_base_chi_and_its_gas_label() {
    assert!(TEST_P2.test);
    assert_eq!(TEST_P2.id, 2);
    assert_eq!(TEST_P2.rules.transaction_base_chi, 6);
    let mut expected = components(&P1);
    expected.gas_schedule = "xvm-gas-8-test-2".into();
    assert_eq!(components(&TEST_P2), expected);
}

#[test]
fn a_release_build_supports_no_test_protocol() {
    let ids: Vec<u32> = PROTOCOLS.iter().map(|protocol| protocol.id).collect();
    if cfg!(feature = "test-protocols") {
        assert_eq!(ids, [1, 2]);
    } else {
        assert_eq!(ids, [1]);
    }
    assert!(PROTOCOLS.iter().all(|p| p.test == (p.id == TEST_P2.id)));
    assert!(protocol(3).is_none());
}

#[test]
fn the_schedule_parses_only_its_canonical_text() {
    assert_eq!(Schedule::parse(LAUNCH_TEXT).unwrap(), launch());
    let spaced = LAUNCH_TEXT.replace(r#""version":1"#, r#""version": 1"#);
    assert_eq!(
        Schedule::parse(&spaced).unwrap_err().to_string(),
        "execution schedule is not in canonical form"
    );
    let reordered = LAUNCH_TEXT.replace(
        r#""min_lead_blocks":100,"cancel_cutoff_blocks":10"#,
        r#""cancel_cutoff_blocks":10,"min_lead_blocks":100"#,
    );
    assert!(Schedule::parse(&reordered).is_err());
    let with_null = LAUNCH_TEXT.replace(r#""protocol":1,"#, r#""protocol":1,"proposal_id":null,"#);
    assert!(Schedule::parse(&with_null).is_err());
    let unknown = LAUNCH_TEXT.replace(r#""version":1,"#, r#""version":1,"extra":1,"#);
    assert!(Schedule::parse(&unknown).is_err());
    assert!(Schedule::parse(r#"{"execution_revision":"xvm-execution-23"}"#).is_err());
    let upgraded = upgraded();
    assert_eq!(Schedule::parse(&upgraded.encode()).unwrap(), upgraded);
}

#[test]
fn the_schedule_refuses_what_breaks_its_invariants() {
    let refused = |from: &str, to: &str| {
        Schedule::parse(&LAUNCH_TEXT.replace(from, to))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        refused(r#""version":1"#, r#""version":2"#),
        "unsupported execution schedule version 2"
    );
    assert_eq!(
        refused(r#""from_height":1"#, r#""from_height":2"#),
        "the first schedule entry must start at height 1"
    );
    assert_eq!(
        refused(r#""protocol":1"#, r#""protocol":0"#),
        "protocol numbers start at 1"
    );
    assert_eq!(
        refused(
            r#""cancel_cutoff_blocks":10"#,
            r#""cancel_cutoff_blocks":100"#
        ),
        "the cancel cutoff must be at least 1 block and below the minimum lead"
    );
    assert_eq!(
        refused(
            r#""cancel_cutoff_blocks":10"#,
            r#""cancel_cutoff_blocks":0"#
        ),
        "the cancel cutoff must be at least 1 block and below the minimum lead"
    );
    assert_eq!(
        refused(r#""xvm-gas-8""#, r#""XVM gas""#),
        "invalid schedule component gas_schedule"
    );
    assert_eq!(
        refused(r#""xvm-gas-8""#, &format!("\"{}\"", "a".repeat(65))),
        "invalid schedule component gas_schedule"
    );
    assert_eq!(
        refused(
            r#""min_lead_blocks":100"#,
            r#""min_lead_blocks":9007199254740992"#
        ),
        "schedule numbers must be at most 2^53-1"
    );
    assert!(refused(
        r#""entries":[{"from_height":1"#,
        r#""entries":[],"x":[{"from_height":1"#
    )
    .starts_with("invalid execution schedule: unknown field `x`"));
    let entries = |second: &str| {
        let text = LAUNCH_TEXT.replace(
            r#""state_root":"xian-state-root-v4"}}]}"#,
            &format!(r#""state_root":"xian-state-root-v4"}}}},{second}]}}"#),
        );
        Schedule::parse(&text).unwrap_err().to_string()
    };
    let p1 = serde_json::to_string(&P1.components).unwrap();
    assert_eq!(
        entries(&format!(
            r#"{{"from_height":1,"protocol":2,"components":{p1},"proposal_id":1}}"#
        )),
        "schedule heights must strictly increase"
    );
    assert_eq!(
        entries(&format!(
            r#"{{"from_height":9,"protocol":1,"components":{p1},"proposal_id":1}}"#
        )),
        "schedule protocols must strictly increase"
    );
    assert_eq!(
        Schedule::parse(
            r#"{"version":1,"min_lead_blocks":100,"cancel_cutoff_blocks":10,"entries":[]}"#
        )
        .unwrap_err()
        .to_string(),
        "the execution schedule has no entries"
    );
}

#[test]
fn each_height_runs_under_the_last_entry_that_started_at_or_below_it() {
    let schedule = upgraded();
    for (height, protocol) in [(0, 1), (1, 1), (199, 1), (200, 2), (201, 2), (u64::MAX, 2)] {
        assert_eq!(schedule.protocol_at(height), protocol, "height {height}");
    }
}

#[test]
fn an_approved_upgrade_needs_the_minimum_lead_and_a_higher_protocol() {
    let schedule = launch();
    assert_eq!(
        schedule.admit(50, upgrade(149, &TEST_P2, 7)).unwrap_err().to_string(),
        "protocol 2 would activate 99 blocks after its approval at height 50; the minimum lead is 100 blocks"
    );
    let admitted = schedule.admit(50, upgrade(150, &TEST_P2, 7)).unwrap();
    assert_eq!(admitted.entries().len(), 2);
    assert_eq!(admitted.entries()[1], upgrade(150, &TEST_P2, 7));
    assert_eq!(
        schedule
            .admit(50, upgrade(150, &P1, 7))
            .unwrap_err()
            .to_string(),
        "protocol 1 must be above protocol 1 that runs now"
    );
    let unproposed = Entry {
        proposal_id: None,
        ..upgrade(150, &TEST_P2, 7)
    };
    assert_eq!(
        schedule.admit(50, unproposed).unwrap_err().to_string(),
        "a governed schedule entry needs its proposal id"
    );
    let mut bad = upgrade(150, &TEST_P2, 7);
    bad.components.state_root = String::new();
    assert_eq!(
        schedule.admit(50, bad).unwrap_err().to_string(),
        "invalid schedule component state_root"
    );
}

#[test]
fn only_one_upgrade_waits_at_a_time() {
    let schedule = upgraded();
    let third = Entry {
        protocol: 3,
        ..upgrade(400, &TEST_P2, 8)
    };
    assert_eq!(
        schedule.admit(199, third.clone()).unwrap_err().to_string(),
        "an upgrade to protocol 2 is already scheduled at height 200"
    );
    // Once block 200 committed under protocol 2, the next may be admitted.
    assert_eq!(schedule.admit(200, third).unwrap().entries().len(), 3);
}

#[test]
fn admitting_does_not_depend_on_what_this_build_supports() {
    let unknown = Entry {
        protocol: 900,
        components: Components {
            execution_revision: "xvm-execution-99".into(),
            ..components(&P1)
        },
        ..upgrade(150, &TEST_P2, 7)
    };
    let admitted = launch().admit(50, unknown.clone()).unwrap();
    assert_eq!(admitted.entries()[1], unknown);
    // A known protocol with other components is admitted too; using it stops.
    let mislabelled = Entry {
        components: components(&P1),
        ..upgrade(150, &TEST_P2, 7)
    };
    assert!(launch().admit(50, mislabelled).is_ok());
}

#[test]
fn a_cancel_removes_the_waiting_upgrade_until_the_cutoff() {
    let schedule = upgraded();
    let (cancelled, removed) = schedule.cancel(190, 2).unwrap();
    assert_eq!(cancelled, launch());
    assert_eq!(removed, upgrade(200, &TEST_P2, 7));
    assert_eq!(
        schedule.cancel(191, 2).unwrap_err().to_string(),
        "the upgrade to protocol 2 at height 200 can no longer be cancelled after height 190"
    );
    assert_eq!(
        schedule.cancel(100, 3).unwrap_err().to_string(),
        "no upgrade to protocol 3 is scheduled"
    );
    assert_eq!(
        schedule.cancel(200, 2).unwrap_err().to_string(),
        "no upgrade to protocol 2 is scheduled"
    );
    assert_eq!(
        launch().cancel(0, 1).unwrap_err().to_string(),
        "no upgrade to protocol 1 is scheduled"
    );
}

#[test]
fn a_build_runs_a_height_only_under_a_protocol_it_implements_exactly() {
    let schedule = upgraded();
    assert_eq!(schedule.protocol_in(199, TABLE).unwrap().id, 1);
    assert_eq!(schedule.protocol_in(200, TABLE).unwrap().id, 2);
    assert_eq!(
        schedule.protocol_in(200, &[&P1]).unwrap_err().to_string(),
        "the chain runs protocol 2 from height 200; this build supports protocols 1; \
         install a release that supports protocol 2"
    );
    let mislabelled = launch()
        .admit(
            50,
            Entry {
                components: components(&P1),
                ..upgrade(200, &TEST_P2, 7)
            },
        )
        .unwrap();
    assert_eq!(
        mislabelled.protocol_in(200, TABLE).unwrap_err().to_string(),
        "the chain runs protocol 2 from height 200 with components this build does not \
         implement; this build has its own components for protocols 1, 2; install the release \
         this chain was made for"
    );
    assert_eq!(
        schedule
            .protocol_in(199, &[&TEST_P2])
            .unwrap_err()
            .to_string(),
        "the chain runs protocol 1 at height 199, below this build's replay floor; this build \
         supports protocols 2; restore a certified snapshot taken at protocol 2 or later, or use \
         a release that supports protocol 1"
    );
}

#[test]
fn the_status_says_when_to_stop() {
    let schedule = upgraded();
    let old = schedule.status_in(198, &[&P1]);
    assert_eq!(old.next_height, 199);
    assert_eq!(old.protocol, 1);
    assert!(old.supported);
    assert!(old.upgrade_required);
    assert_eq!(old.stop, None);
    let upgrade = old.next_upgrade.unwrap();
    assert_eq!(
        (
            upgrade.from_height,
            upgrade.protocol,
            upgrade.supported,
            upgrade.proposal_id
        ),
        (200, 2, false, Some(7))
    );
    // After committing H-1 the old build stops; startup at H-1 says the same.
    let stop = schedule.status_in(199, &[&P1]);
    assert!(!stop.supported);
    assert_eq!(
        stop.stop.as_deref(),
        Some(
            "the chain runs protocol 2 from height 200; this build supports protocols 1; \
             install a release that supports protocol 2"
        )
    );
    let new = schedule.status_in(199, TABLE);
    assert!(new.supported && !new.upgrade_required && new.stop.is_none());
    let after = schedule.status_in(200, TABLE);
    assert_eq!((after.protocol, after.next_upgrade), (2, None));
    let json = serde_json::to_value(schedule.status_in(198, &[&P1])).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "committed_height": 198, "next_height": 199, "protocol": 1, "supported": true,
            "next_upgrade": {"from_height": 200, "protocol": 2, "supported": false, "proposal_id": 7},
            "upgrade_required": true, "stop": null, "supported_protocols": [1]
        })
    );
}

#[test]
fn a_new_chain_starts_with_one_supported_entry() {
    assert!(launch().check_genesis_in(false, TABLE).is_ok());
    assert_eq!(
        upgraded()
            .check_genesis_in(false, TABLE)
            .unwrap_err()
            .to_string(),
        "a new chain's execution schedule must have exactly one entry"
    );
    assert!(upgraded().check_genesis_in(true, TABLE).is_ok());
    let test_chain = Schedule::genesis(&TEST_P2, 100, 10).unwrap();
    assert!(test_chain.check_genesis_in(false, &[&P1]).is_err());
    assert!(Schedule::genesis(&P1, 100, 100).is_err());
}

#[test]
fn a_record_names_its_components_in_any_field_order() {
    let mut fields: Vec<(String, serde_json::Value)> = serde_json::to_value(&TEST_P2.components)
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .collect();
    fields.reverse();
    let mut upgrade = record(UPGRADE_KIND, "approved", 2, 200);
    upgrade["components"] = serde_json::Value::Object(fields.into_iter().collect());
    assert_eq!(
        launch().apply_governance(50, vec![(7, upgrade)]).schedule,
        upgraded()
    );
}

#[test]
fn this_builds_table_decides_support() {
    let schedule = launch();
    assert_eq!(schedule.protocol_for(1).unwrap().id, 1);
    assert_eq!(schedule.status(0).stop, None);
    assert!(schedule.check_genesis(false).is_ok());
    assert_eq!(
        protocol_ids(|_| true),
        schedule.status(0).supported_protocols
    );
}

#[test]
fn the_stored_value_of_the_schedule_is_its_canonical_text() {
    let schedule = upgraded();
    let value = schedule.to_value();
    let stored = crate::stored_value_encoder::encode_stored_value(&value).unwrap();
    assert_eq!(String::from_utf8(stored).unwrap(), schedule.encode());
    assert_eq!(Schedule::from_value(&value).unwrap(), schedule);
}

fn record(kind: &str, status: &str, protocol: u32, activation_height: u64) -> serde_json::Value {
    serde_json::json!({
        "kind": kind, "status": status, "protocol": protocol,
        "activation_height": activation_height,
        "components": serde_json::to_value(&TEST_P2.components).unwrap(),
    })
}

#[test]
fn approved_governance_records_change_the_schedule_in_proposal_order() {
    let applied = launch().apply_governance(
        50,
        vec![
            (9, record(UPGRADE_KIND, "approved", 3, 300)),
            (7, record(UPGRADE_KIND, "approved", 2, 200)),
            (8, record(UPGRADE_KIND, "pending", 2, 200)),
            (6, record("state_patch", "approved", 2, 200)),
        ],
    );
    assert_eq!(applied.schedule, upgraded());
    assert_eq!(
        applied.statuses,
        [
            (7, STATUS_SCHEDULED.to_owned()),
            (9, STATUS_REFUSED.to_owned())
        ]
    );
    assert_eq!(
        applied.refusals,
        [(
            9,
            "an upgrade to protocol 2 is already scheduled at height 200".to_owned()
        )]
    );
}

#[test]
fn an_approved_cancel_marks_both_proposals() {
    let cancel = serde_json::json!({"kind": CANCEL_KIND, "status": "approved", "protocol": 2});
    let applied = upgraded().apply_governance(190, vec![(11, cancel.clone())]);
    assert_eq!(applied.schedule, launch());
    assert_eq!(
        applied.statuses,
        [
            (11, STATUS_APPLIED.to_owned()),
            (7, STATUS_CANCELLED.to_owned())
        ]
    );
    let late = upgraded().apply_governance(191, vec![(11, cancel)]);
    assert_eq!(late.schedule, upgraded());
    assert_eq!(late.statuses, [(11, STATUS_REFUSED.to_owned())]);
}

#[test]
fn a_malformed_approved_record_is_refused_not_fatal() {
    let mut broken = record(UPGRADE_KIND, "approved", 2, 200);
    broken["components"] = serde_json::json!({"execution_revision": "x"});
    let missing = serde_json::json!({"kind": UPGRADE_KIND, "status": "approved"});
    let applied = launch().apply_governance(50, vec![(7, broken), (8, missing)]);
    assert_eq!(applied.schedule, launch());
    assert_eq!(
        applied.statuses,
        [
            (7, STATUS_REFUSED.to_owned()),
            (8, STATUS_REFUSED.to_owned())
        ]
    );
    assert!(applied.refusals[1]
        .1
        .starts_with("invalid protocol_upgrade record"));
}
