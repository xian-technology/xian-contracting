"""Compact and detailed projections share the same encoded receipts."""

import json

import pytest
from xian_vm_core import BlockExecutor

from contracting.storage.driver import Driver

SOURCE = """stored = Variable()
Recorded = LogEvent("Recorded", {"value": int})

@export
def record(fail: bool):
    assert not fail, "expected failure"
    stored.set(5)
    Recorded({"value": 5})
    return "x" * 100000
"""


def _receipts(driver, details, profiled):
    env, overlay = driver.committed_storage()
    executor = BlockExecutor(
        env,
        overlay.snapshot(),
        meter_execution=True,
        charge_fees=True,
        distribute_fee_rewards=True,
        protected_keys=[],
        zk_enabled_without_state=False,
        block_meta={"height": 3, "hash": "ab", "chain_id": "local", "nanos": 0},
    )
    for nonce in range(2):
        payload = {
            "sender": "alice",
            "contract": "con_test",
            "function": "record",
            "kwargs": {"fail": nonce == 1},
            "nonce": nonce,
            "chain_id": "local",
            "chi_supplied": 5000,
        }
        tx = {"payload": payload, "metadata": {"signature": "f" * 128}}
        executor.add(json.dumps(tx, sort_keys=True, separators=(",", ":")).encode().hex().encode())

    def failure_text(status, result, exception):
        assert status and result and exception
        return "formatted failure"

    args = (["a" * 64, "b" * 64], details, failure_text)
    if profiled:
        return executor.run_receipts_profiled(*args)[0]
    return executor.run_receipts(*args)


@pytest.mark.parametrize("profiled", [False, True])
def test_compact_receipts_keep_wire_data_and_failure_details(tmp_path, profiled):
    with Driver(storage_home=tmp_path) as driver:
        driver.set_contract_from_source("con_test", SOURCE)
        driver.set("currency.balances:alice", 100000)
        driver.set("chi_cost.S:value", 100)
        driver.set("validators.active_validators", ["validator"])
        driver.set("foundation.owner", "foundation")
        driver.set("rewards.S:value", [1, 0, 0, 0])
        driver.commit()
        full, failure = _receipts(driver, True, profiled)
        compact, compact_failure = _receipts(driver, False, profiled)

    wire, outcome = full
    assert outcome[0] == 0 and outcome[6]
    receipt = json.loads(wire)
    assert receipt["result"] == outcome[1] == "x" * 100000
    assert receipt["rewards"]["validator_reward"]
    assert receipt["events"] == outcome[4] and outcome[4][0]["event"] == "Recorded"
    assert dict(outcome[3])["con_test.stored"] == 5
    assert compact == (wire, (0, None, None, *outcome[3:6], None, *outcome[7:]))
    assert compact_failure == failure
    assert json.loads(failure[0])["result"] == "formatted failure"
