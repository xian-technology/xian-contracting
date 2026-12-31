"""The driver keeps the block's pending writes in a Rust ``BlockState``.

Pending values are held as the bytes LMDB will store, so every read decodes a
fresh copy equal to what was written, a commit writes them unchanged, and the
VM reads them in Rust like committed state.
"""

import pickle
from datetime import datetime, timedelta

import pytest
from xian_runtime_types.collections import ContractingSet
from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.encoding import encode
from xian_runtime_types.time import Datetime, Timedelta

from contracting.storage.driver import Driver

VALUES = {
    "con_a.decimal": ContractingDecimal("12.5"),
    "con_a.big": 2**80,
    "con_a.when": Datetime(2026, 1, 2, 3, 4, 5),
    "con_a.delta": Timedelta(days=2, seconds=7),
    "con_a.bytes": b"\x00\xff",
    "con_a.set": ContractingSet({3, 1, 2}),
    "con_a.nested": {"z": [1, {"y": "ü"}], "a": None},
}


@pytest.fixture
def driver(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        yield driver


def test_pending_values_read_back_equal_and_in_their_dict_order(driver):
    for key, value in VALUES.items():
        driver.set(key, value)

    for key, value in VALUES.items():
        assert driver.get(key) == value
    assert list(driver.get("con_a.nested")) == ["z", "a"]


def test_transaction_writes_use_the_same_native_values_as_pending_state(driver):
    value = datetime(2026, 1, 2, 3, 4, 5, 6)
    key = "con_a.when"

    driver.set(key, value, is_txn_write=True)

    assert driver.transaction_writes[key] == driver.get(key) == Datetime(2026, 1, 2, 3, 4, 5, 6)


@pytest.mark.parametrize("profile", ["xian_vm_v1", "xian_vm_v2"])
def test_reusing_an_input_cannot_change_a_transaction_snapshot(tmp_path, profile):
    with Driver(storage_home=tmp_path, vm_profile=profile) as driver:
        key = "con_a.members"
        members = {"active": ["alice"]}
        driver.set(key, members, is_txn_write=True)
        members["active"].append("bob")

        snapshot = driver.snapshot_state()
        driver.rollback()
        driver.restore_state(snapshot)
        assert driver.transaction_writes[key] == driver.get(key) == {"active": ["alice"]}


def test_reusing_an_event_in_a_preview_cannot_change_the_original(driver):
    event = {"event": "Note", "data": {"payload": bytearray(b"kept")}}
    driver.set_event(event)
    before = driver.snapshot_state()
    with driver.discarding_changes():
        event["data"]["payload"].extend(b"-preview")
        driver.set_event(event)
        assert driver.log_events[-1]["data"]["payload"] == b"kept-preview"
    assert driver.snapshot_state() == before


@pytest.mark.parametrize(
    ("duration", "seconds"),
    [
        (timedelta(days=2, seconds=7), 172_807),
        (timedelta(seconds=-7), -7),
        (timedelta(microseconds=-1), -1),
        (Timedelta(days=-2, seconds=7), -172_793),
    ],
)
def test_stored_timedeltas_preserve_signed_total_seconds(driver, duration, seconds):
    key = "con_a.delta"

    driver.set(key, duration)
    driver.commit()

    assert driver.get(key) == Timedelta(seconds=seconds)


def test_committed_values_equal_the_pending_ones(driver):
    for key, value in VALUES.items():
        driver.set(key, value)
    pending = dict(driver.pending_items())

    driver.commit()

    assert driver.pending_items() == []
    assert {key: driver.get(key) for key in VALUES} == pending == VALUES


def test_pending_items_are_in_key_order_with_deletions_as_none(driver):
    driver.set("con_b.x", 1)
    driver.set("con_a.y", 2)
    driver.delete("con_a.x")

    assert driver.pending_items() == [("con_a.x", None), ("con_a.y", 2), ("con_b.x", 1)]


def test_pending_stored_items_are_the_bytes_the_commit_writes(driver):
    # The state root hashes these bytes before Commit; LMDB must end up with
    # exactly them.
    for key, value in VALUES.items():
        driver.set(key, value)
    driver.delete("con_a.gone")
    pending = driver.pending_stored_items()
    assert [key for key, _ in pending] == sorted([*VALUES, "con_a.gone"])
    assert dict(pending)["con_a.gone"] is None
    assert {key: raw for key, raw in pending if raw is not None} == {
        key: encode(value).encode() for key, value in VALUES.items()
    }

    driver.commit()

    environment = driver.committed_storage()[0]
    for key, raw in pending:
        assert environment.get(key.encode()) == raw
    assert driver.pending_stored_items() == []


def test_a_failed_commit_keeps_the_block_for_a_retry(driver, monkeypatch):
    driver.set("con_a.x", 1)
    store = driver._store
    original = store._run_write

    def fail_once(operation):
        monkeypatch.setattr(store, "_run_write", original)
        raise OSError("disk unavailable")

    monkeypatch.setattr(store, "_run_write", fail_once)
    with pytest.raises(OSError):
        driver.commit()
    assert driver.pending_items() == [("con_a.x", 1)]
    assert driver.value_from_disk("con_a.x") is None

    driver.commit()
    assert driver.pending_items() == []
    assert driver.value_from_disk("con_a.x") == 1


def test_a_discarding_scope_undoes_writes(driver):
    driver.set("con_a.kept", 1)
    driver.get("con_a.read_before")
    before = driver.pending_items()

    with driver.discarding_changes():
        driver.set("con_a.kept", 2)
        driver.set("con_a.new", 3)
        driver.delete("con_a.kept")
        driver.get("con_a.read_inside")
        driver.keys_from_disk("con_c.")

    assert driver.pending_items() == before


def test_a_snapshot_is_plain_data_restorable_more_than_once(driver):
    driver.set("con_a.x", [1, 2])
    driver.get("con_a.read")
    snapshot = pickle.loads(pickle.dumps(driver.snapshot_state()))
    expected = driver.pending_items()

    for _ in range(2):
        driver.set("con_a.x", "junk")
        driver.set("con_a.y", 1)
        driver.restore_state(snapshot)
        assert driver.pending_items() == expected


def test_detached_state_comes_back_and_interim_writes_are_dropped(driver):
    driver.set("con_a.x", 1)
    detached = driver.detach_pending_state()
    assert driver.pending_items() == []

    driver.set("con_a.interim", 2)
    driver.attach_pending_state(detached)

    assert driver.pending_items() == [("con_a.x", 1)]


@pytest.mark.parametrize("detached", [False, True])
def test_incomplete_restore_keeps_the_current_block_until_retry(driver, detached):
    driver.set("con_a.x", 1, is_txn_write=True)
    driver.set_event({"value": 1})
    original = driver.snapshot_state()
    if detached:
        saved = driver.detach_pending_state()
        restore = driver.attach_pending_state
    else:
        saved = original.copy()
        restore = driver.restore_state

    driver.set("con_a.x", 2, is_txn_write=True)
    driver.set_event({"value": 2})
    current = driver.snapshot_state()
    events = saved.pop("log_events")
    with pytest.raises(KeyError, match="log_events"):
        restore(saved)
    assert driver.snapshot_state() == current

    saved["log_events"] = events
    restore(saved)
    assert driver.snapshot_state() == original


def test_deleting_a_contract_forgets_its_pending_writes(driver):
    driver.set("con_a.x", 1, is_txn_write=True)
    driver.set("con_ab.x", 2, is_txn_write=True)
    driver.set("con_a.h:key", None, is_txn_write=True)

    driver.delete_contract("con_a")

    assert driver.pending_items() == [("con_ab.x", 2)]
    assert driver.snapshot_state()["transaction_writes"] == {"con_ab.x": 2}


def test_failed_contract_delete_preserves_the_pending_block(driver, monkeypatch):
    driver.set("con_a.x", 1)
    driver.commit()
    driver.set("con_a.x", 2, is_txn_write=True)
    driver.set("con_ab.y", 3, is_txn_write=True)
    before = driver.snapshot_state()

    def failed_delete(prefix):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(driver._store, "delete_prefix", failed_delete)
        with pytest.raises(OSError, match="disk full"):
            driver.delete_contract("con_a")

    assert driver.snapshot_state() == before
    driver.commit()
    assert driver.value_from_disk("con_a.x") == 2
