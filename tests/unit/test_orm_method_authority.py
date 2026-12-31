"""Trusted host ORM base methods preserve read-only foreign receivers."""

import pytest
from xian_vm_core import MAX_STORAGE_KEY_BYTES

from contracting.constants import MAX_HASH_DIMENSIONS
from contracting.storage.driver import Driver
from contracting.storage.orm import ForeignHash, ForeignVariable, Hash, LogEvent, Variable


def test_trusted_host_base_functions_read_and_write_with_the_supplied_driver(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        value = Variable(contract="owner", name="value", driver=driver)
        Variable.set(value, 7)
        assert Variable.get(value) == 7
        Variable.set(value, 9)
        assert value.get() == 9
        assert driver.get_var("owner", "value") == 9


def test_trusted_host_hash_and_event_base_functions_remain_usable(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        source = Hash(contract="owner", name="source", driver=driver)
        target = Hash(contract="owner", name="target", driver=driver)
        source["alice"] = 8
        Hash.clone_from(target, source)
        assert Hash.all(target) == [8]
        Hash.clear(target)
        assert Hash.all(target) == []
        event = LogEvent("Changed", {"value": int}, contract="owner", driver=driver)
        LogEvent.write_event(event, {"value": 8})
        assert len(driver.log_events) == 1
        assert driver.log_events[0]["data"] == {"value": 8}


@pytest.mark.parametrize("key", [slice(None), slice(1, 4, 2), ("alice", slice(None))])
def test_slice_access_cannot_overwrite_a_literal_hash_key(tmp_path, key):
    with Driver(storage_home=tmp_path) as driver:
        ledger = Hash("owner", "ledger", driver=driver)
        literal = tuple(map(str, key)) if isinstance(key, tuple) else str(key)
        ledger[literal] = 8
        driver.commit()
        with pytest.raises(AssertionError, match="Slices prohibited"):
            ledger[key] = 99
        with pytest.raises(AssertionError, match="Slices prohibited"):
            ledger[key]
        assert ledger[literal] == 8
        assert driver.pending_items() == []
        assert driver.transaction_writes == {}


def test_hash_accepts_the_maximum_number_of_parts_and_full_length_lookup(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        ledger = Hash("owner", "ledger", driver=driver, default_value=0)
        parts = tuple(range(MAX_HASH_DIMENSIONS))
        ledger[parts] = 9
        assert ledger[parts] == 9
        # Both the VM and local reads allow a 511-byte suffix for a missing key.
        assert ledger["x" * MAX_STORAGE_KEY_BYTES] == 0


@pytest.mark.parametrize("profile", ["xian_vm_v1", "xian_vm_v2"])
def test_hash_clone_failure_preserves_target_and_pending_writes(tmp_path, profile):
    with Driver(storage_home=tmp_path, vm_profile=profile) as driver:
        source = Hash("owner", "src", driver=driver)
        target = Hash("owner", "copy", driver=driver)
        # This fits the source key, but not the longer target prefix.
        key = "z" * (MAX_STORAGE_KEY_BYTES - len("owner.src:"))
        source["alice"] = 1
        source[key] = 2
        target["alice"] = 7
        driver.commit()
        target["bob"] = 8
        before = driver.snapshot_state()

        with pytest.raises(ValueError, match="Storage key is too long"):
            target.clone_from(source)

        assert driver.snapshot_state() == before
        driver.commit()
        assert target.all() == [7, 8]

        source[key] = None
        target.clone_from(source)
        assert target.all() == [1]
        assert driver.transaction_writes["owner.copy:alice"] == 1
        assert driver.transaction_writes["owner.copy:bob"] is None


@pytest.mark.parametrize(
    "operation",
    [
        lambda value, ledger: Variable.set(value, 99),
        lambda value, ledger: Variable.append(value, 99),
        lambda value, ledger: Variable.clear(value),
        lambda value, ledger: Hash.clear(ledger),
        lambda value, ledger: Hash.clone_from(ledger, ledger),
    ],
)
def test_foreign_receiver_readonly_even_for_base_functions(tmp_path, operation):
    with Driver(storage_home=tmp_path) as driver:
        driver.set_var("target", "value", value=[1, 2])
        driver.set_var("target", "ledger", value=8, arguments=["alice"])
        value = ForeignVariable("owner", "value", "target", "value", driver=driver)
        ledger = ForeignHash("owner", "ledger", "target", "ledger", driver=driver)
        before = driver.items()
        with pytest.raises(ReferenceError):
            operation(value, ledger)
        assert value.get() == [1, 2]
        assert ledger["alice"] == 8
        assert driver.items() == before
