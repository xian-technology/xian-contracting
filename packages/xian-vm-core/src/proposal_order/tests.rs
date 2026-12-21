use super::*;

fn include(order: &mut ProposalOrder<u64>, sender: &str, nonce: u64, compact: bool) -> bool {
    order
        .try_include(sender, nonce, compact, Gap::Allow, nonce, |_| {
            Ok::<_, ()>(None)
        })
        .unwrap()
}

#[test]
fn sorts_only_contiguous_compact_spends() {
    let mut order = ProposalOrder::default();
    for (sender, nonce, compact) in [
        ("a", 9, true),
        ("a", 4, true),
        ("b", 3, true),
        ("a", 10, true),
        ("a", 11, false),
        ("a", 14, true),
        ("a", 12, true),
    ] {
        assert!(include(&mut order, sender, nonce, compact));
    }
    assert_eq!(order.finish(), [4, 9, 3, 10, 11, 12, 14]);
}

#[test]
fn failed_boundary_still_closes_the_run() {
    for (sender, compact) in [("a", false), ("b", true)] {
        let mut order = ProposalOrder::default();
        assert!(include(&mut order, "a", 9, true));
        assert!(!include(&mut order, sender, 2000, compact));
        assert!(!include(&mut order, "a", 8, true));
        assert!(include(&mut order, "a", 10, false));
        assert!(!include(&mut order, "a", 10, false));
        assert_eq!(order.finish(), [9, 10]);
    }
}

#[test]
fn each_jump_is_bounded_and_insertion_preserves_the_original_transaction() {
    let mut order = ProposalOrder::default();
    let mut reads = 0;
    for (nonce, raw, expected) in [
        (1027, "too far", false),
        (1026, "one", true),
        (2, "committed", false),
        (0, "stale", false),
        (3, "two", true),
        (3, "duplicate", false),
        (1026, "duplicate high", false),
        (2051, "too far", false),
        (2050, "three", true),
    ] {
        let result = order.try_include("a", nonce, true, Gap::Allow, raw, |sender| {
            assert_eq!(sender, "a");
            reads += 1;
            Ok::<_, ()>(Some(2))
        });
        assert_eq!(result, Ok(expected), "{raw}");
    }
    assert_eq!(reads, 1);
    assert_eq!(order.finish(), ["two", "one", "three"]);
}

#[test]
fn failed_parent_read_is_propagated_and_never_cached() {
    let mut order = ProposalOrder::default();
    assert_eq!(
        order.try_include("a", 0, true, Gap::Allow, 0, |_| Err("offline")),
        Err("offline")
    );
    assert!(include(&mut order, "a", 1, true));
    assert!(include(&mut order, "a", 0, true));
    assert_eq!(order.finish(), [0, 1]);
}

fn offer(order: &mut ProposalOrder<u64>, nonce: u64, compact: bool, gap: Gap) -> bool {
    order
        .try_include("a", nonce, compact, gap, nonce, |_| Ok::<_, ()>(Some(4)))
        .unwrap()
}

#[test]
fn a_held_transaction_waits_for_the_missing_nonce() {
    for compact in [false, true] {
        let mut order = ProposalOrder::default();
        assert!(!offer(&mut order, 6, compact, Gap::Hold));
        assert!(offer(&mut order, 5, compact, Gap::Hold));
        assert!(offer(&mut order, 6, compact, Gap::Hold));
        assert!(!offer(&mut order, 8, compact, Gap::Hold));
        assert!(offer(&mut order, 8, compact, Gap::Allow));
        // Below an included gap is not a new gap.
        assert!(offer(&mut order, 7, compact, Gap::Hold) == compact);
        assert!(!offer(&mut order, 8, compact, Gap::Hold));
        assert!(offer(&mut order, 9, compact, Gap::Hold));
    }
}

#[test]
fn a_held_first_nonce_is_zero() {
    let mut order = ProposalOrder::default();
    let mut first = |nonce, gap| {
        order
            .try_include("new", nonce, false, gap, nonce, |_| Ok::<_, ()>(None))
            .unwrap()
    };
    assert!(!first(1, Gap::Hold));
    assert!(first(0, Gap::Hold));
    assert!(first(1, Gap::Hold));
}
