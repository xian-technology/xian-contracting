"""Preparing a pending BlockState must not persist it or consume writes."""

import pytest
from xian_vm_core import BlockState, StateRootTree, state_root_leaf_hash


def tree_of(values):
    return StateRootTree.from_leaves(
        [(key, state_root_leaf_hash(key, value)) for key, value in values.items()]
    )


def test_staged_overlay_replaces_the_prior_block_and_preserves_exact_bytes():
    initial = {"keep": b"0", "mutate": b"0", "gone": b"1", "null": b"2"}
    tree = tree_of(initial)
    overlay = BlockState()
    for key, value in [
        ("__ignore", b"1"),
        ("__include", b"2"),
        ("__prefix.member", b"3"),
        ("__prefix", b"4"),
        ("keep", b"0"),
        ("null", b"null"),
        ("gone", None),
        ("mutate", b"1"),
        ("mutate", b"\x00\xff"),
        ("new", b'"null"'),
    ]:
        overlay.write(key, value)
    pending = overlay.items()
    expected = tree_of(
        {
            "keep": b"0",
            "mutate": b"\x00\xff",
            "new": b'"null"',
            "__include": b"2",
            "__prefix.member": b"3",
        }
    )

    def prepare():
        return tree.prepare_overlay(overlay, ["__include"], ["__prefix."])

    assert prepare() == expected.root_hash
    assert len(tree) == len(expected)
    assert overlay.items() == pending
    assert tree.prepare_overlay(BlockState(), [], []) == tree_of(initial).root_hash
    assert prepare() == expected.root_hash
    tree.rollback()
    tree.rollback()
    assert tree.root_hash == tree_of(initial).root_hash
    assert prepare() == expected.root_hash
    tree.commit()
    tree.rollback()
    assert tree.root_hash == expected.root_hash


def test_invalid_local_key_discards_previous_stage_before_validating_replacement():
    tree = StateRootTree()
    original = tree.root_hash
    overlay = BlockState()
    overlay.write("a", b"1")
    assert tree.prepare_overlay(overlay, [], []) != original
    overlay.write("__" + "é" * 255, b"0")
    with pytest.raises(ValueError, match=r"512 bytes.*Max is 511"):
        tree.prepare_overlay(overlay, [], [])
    assert tree.root_hash == original
    assert len(tree) == 0


@pytest.mark.parametrize("value", [b"1", None])
def test_root_rejects_an_empty_storage_key_before_commit(value):
    tree = StateRootTree()
    original = tree.root_hash
    overlay = BlockState()
    overlay.write("", value)
    with pytest.raises(ValueError, match="Storage key must not be empty"):
        tree.prepare_overlay(overlay, [], [])
    assert tree.root_hash == original
