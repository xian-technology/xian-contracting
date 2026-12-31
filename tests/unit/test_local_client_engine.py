"""The local client runs calls with the code a block runs.

``NativeExecutor`` executes through ``xian_vm_core.execute_tx`` over the
driver's environment and pending state; the result dictionary keeps its
shape.
"""

from unittest.mock import Mock

import pytest
import xian_vm_core
from xian_runtime_types.time import Datetime

from contracting.local import ContractingClient

COUNTER = """count = Variable()

@construct
def seed():
    count.set(0)

@export
def bump(by: int):
    count.set(count.get() + by)
    return count.get()

@export
def fail():
    count.set(99)
    assert False, "forced"
"""


@pytest.fixture
def client(tmp_path):
    client = ContractingClient(storage_home=tmp_path, vm_profile="xian_vm_v2")
    client.submit(COUNTER, name="con_counter", owner=None)
    try:
        yield client
    finally:
        client.close()


def _execute(client, function, **kwargs):
    return client.executor.execute(
        sender="sys", contract_name="con_counter", function_name=function, kwargs=kwargs
    )


def test_a_call_runs_in_rust_and_stages_its_writes(client, monkeypatch):
    routes = []
    real = xian_vm_core.execute_tx

    def recorded(*args, **kwargs):
        routes.append(run := real(*args, **kwargs))
        return run

    monkeypatch.setattr(xian_vm_core, "execute_tx", recorded)
    output = _execute(client, "bump", by=3)

    assert [type(run) for run in routes] == [xian_vm_core.TxRun]
    assert output["status_code"] == 0
    assert output["result"] == 3
    assert output["writes"] == {"con_counter.count": 3}
    assert output["error_class"] == "success"
    assert output["contract_costs"]["con_counter"] > 0
    assert client.get_var("con_counter", "count") == 3


def test_a_failed_call_raises_its_exception_and_keeps_no_writes(client):
    contract = client.get_contract_proxy("con_counter")

    with pytest.raises(AssertionError, match="forced"):
        contract.fail()
    assert client.get_var("con_counter", "count") == 0


def test_call_time_overrides_the_client_clock_for_only_one_call(tmp_path):
    source = """\
@export
def context():
    return [now.year, chain_id]

@export
def echo(now: int):
    return now
"""
    defaults = {"now": Datetime(2020, 1, 1), "chain_id": "local"}
    later = Datetime(2026, 1, 1)
    with ContractingClient(storage_home=tmp_path, environment=defaults) as client:
        client.submit(source, name="con_clock")
        contract = client.get_contract_proxy("con_clock")
        assert contract.context(now=later) == [2026, "local"]
        contract.now = Mock(side_effect=AssertionError("unexpected clock read"))
        assert contract.context() == [2020, "local"]
        assert contract.context(now=later, environment={"chain_id": "other"}) == [2026, "other"]
        assert contract.context(now=later, environment=defaults) == [2020, "local"]
        assert contract.echo(now=7) == 7
        assert defaults["now"].year == 2020
