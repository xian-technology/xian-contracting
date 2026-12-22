"""The protocol schedule (``__execution_policy``) as the Python node reads it.

xian-abci and native-app decide every height through the same vm-core
functions; these tests pin what the Python binding gives a node.
"""

import json

import pytest

pytestmark = pytest.mark.optional_native

LAUNCH_COMPONENTS = {
    "execution_revision": "xvm-execution-23",
    "gas_schedule": "xvm-gas-8",
    "bytecode_version": "xvm-2",
    "set_codec": "xian-set-1",
    "compiler_admission_revision": "xian-admission-11",
    "tx_admission_revision": "xian-fastpath-admission-6",
    "account_authorization_revision": "xian-account-authorization-3",
    "state_root": "xian-state-root-v4",
}
STOP = (
    "the chain runs protocol 2 from height 20000; this build supports protocols 1; "
    "install a release that supports protocol 2"
)


def launch(**limits) -> str:
    from xian_vm_core import initial_schedule_json

    return initial_schedule_json(1, **limits)


def record(kind: str, **fields) -> str:
    return json.dumps({"kind": kind, "status": "approved", **fields})


UPGRADE = record(
    "protocol_upgrade",
    protocol=2,
    activation_height=20_000,
    components=dict(LAUNCH_COMPONENTS, gas_schedule="xvm-gas-8-test-2"),
)
CANCEL = record("protocol_cancel", protocol=2)


def upgraded() -> str:
    """Protocol 2 approved by proposal 7 in block 50 for height 20000."""
    from xian_vm_core import schedule_apply_governance

    schedule, statuses, refusals = schedule_apply_governance(
        launch(), height=50, records=[(7, UPGRADE)]
    )
    assert (statuses, refusals) == ([(7, "scheduled")], [])
    return schedule


def test_a_release_build_reports_its_protocols():
    from xian_vm_core import NEWEST_RELEASE_PROTOCOL, protocol_components, runtime_info

    info = runtime_info()
    assert info["supported_protocols"] == [1]
    assert info["test_protocols"] == []
    assert info["newest_release_protocol"] == NEWEST_RELEASE_PROTOCOL == 1
    assert info["protocol_stop_exit_code"] == 86
    assert protocol_components(1) == LAUNCH_COMPONENTS
    with pytest.raises(ValueError, match="this build does not support protocol 2"):
        protocol_components(2)


def test_a_new_chain_starts_with_the_launch_protocol():
    text = launch()
    assert json.loads(text) == {
        "version": 1,
        "min_lead_blocks": 10_000,
        "cancel_cutoff_blocks": 1_000,
        "entries": [{"from_height": 1, "protocol": 1, "components": LAUNCH_COMPONENTS}],
    }
    from xian_vm_core import schedule_check_genesis

    schedule_check_genesis(text)
    assert json.loads(launch(min_lead_blocks=20, cancel_cutoff_blocks=5))["min_lead_blocks"] == 20
    with pytest.raises(ValueError, match="cancel cutoff"):
        launch(min_lead_blocks=20, cancel_cutoff_blocks=20)


def test_the_stored_bytes_of_the_schedule_are_its_text():
    from xian_runtime_types.encoding import encode
    from xian_vm_core import stored_value_bytes

    for text in (launch(), upgraded()):
        value = json.loads(text)
        assert encode(value) == text
        assert stored_value_bytes(value) == text.encode()


def test_a_node_without_the_next_protocol_stops_after_the_height_before_it():
    from xian_vm_core import schedule_protocol_at, schedule_protocol_for, schedule_status

    schedule = upgraded()
    waiting = schedule_status(schedule, 19_998)
    assert waiting == {
        "committed_height": 19_998,
        "next_height": 19_999,
        "protocol": 1,
        "supported": True,
        "next_upgrade": {
            "from_height": 20_000,
            "protocol": 2,
            "supported": False,
            "proposal_id": 7,
        },
        "upgrade_required": True,
        "stop": None,
        "supported_protocols": [1],
    }
    stopped = schedule_status(schedule, 19_999)
    assert (stopped["protocol"], stopped["supported"], stopped["stop"]) == (2, False, STOP)
    assert schedule_protocol_at(schedule, 20_000) == 2
    assert schedule_protocol_for(schedule, 19_999) == 1
    with pytest.raises(ValueError, match="install a release that supports protocol 2"):
        schedule_protocol_for(schedule, 20_000)


def test_upgrades_are_admitted_and_cancelled_by_the_schedule_rules():
    from xian_vm_core import schedule_apply_governance

    third = record(
        "protocol_upgrade", protocol=3, activation_height=40_000, components=LAUNCH_COMPONENTS
    )
    assert schedule_apply_governance(upgraded(), height=60, records=[(8, third)]) == (
        upgraded(),
        [(8, "refused")],
        [(8, "an upgrade to protocol 2 is already scheduled at height 20000")],
    )
    soon = UPGRADE.replace("20000", "10049")
    _, statuses, refusals = schedule_apply_governance(launch(), height=50, records=[(8, soon)])
    assert statuses == [(8, "refused")]
    assert refusals[0][1].endswith("the minimum lead is 10000 blocks")
    assert schedule_apply_governance(upgraded(), height=19_000, records=[(9, CANCEL)]) == (
        launch(),
        [(9, "applied"), (7, "cancelled")],
        [],
    )
    late = schedule_apply_governance(upgraded(), height=19_001, records=[(9, CANCEL)])
    assert late[:2] == (upgraded(), [(9, "refused")])
    assert "after height 19000" in late[2][0][1]
    with pytest.raises(ValueError, match="not in canonical form"):
        schedule_apply_governance(upgraded().replace(",", ", "), height=19_000, records=[])


def test_execution_runs_only_under_a_protocol_this_build_implements():
    from xian_vm_core import BlockExecutor, execute_tx

    from contracting.storage.driver import Driver

    environment, overlay = Driver().committed_storage()
    with pytest.raises(ValueError, match="this build does not support protocol 2"):
        BlockExecutor(
            environment,
            overlay.snapshot(),
            meter_execution=True,
            charge_fees=False,
            distribute_fee_rewards=False,
            protected_keys=[],
            block_meta={"nanos": 1, "height": 1, "hash": "00", "chain_id": "test"},
            protocol=2,
        )
    with pytest.raises(ValueError, match="this build does not support protocol 2"):
        execute_tx(
            environment,
            overlay.snapshot(),
            sender="alice",
            contract_name="currency",
            function_name="transfer",
            kwargs={},
            context={},
            meter=True,
            protocol=2,
        )
