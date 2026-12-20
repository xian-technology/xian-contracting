use super::*;

fn include(order: &mut ProposalOrder<u64>, sender: &str, nonce: u64, compact: bool) -> bool {
    order
        .try_include(sender, nonce, compact, nonce, |_| Ok::<_, ()>(None))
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
        let result = order.try_include("a", nonce, true, raw, |sender| {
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
        order.try_include("a", 0, true, 0, |_| Err("offline")),
        Err("offline")
    );
    assert!(include(&mut order, "a", 1, true));
    assert!(include(&mut order, "a", 0, true));
    assert_eq!(order.finish(), [0, 1]);
}
