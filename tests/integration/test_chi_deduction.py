"""Native execution reports deterministic costs; node fee policy owns token fees."""

import pytest

from contracting.constants import TRANSACTION_BASE_CHI
from contracting.local import ContractingClient

SOURCE = """value = Variable(default_value=0)
@export
def transfer(amount: int):
    value.set(value.get() + amount)
    return value.get()
@export
def forever():
    value.set(999)
    while True:
        pass
@export
def text(length: int):
    return 'a' * length
"""


@pytest.fixture
def client(tmp_path):
    with ContractingClient(storage_home=tmp_path, metering=True) as client:
        client.submit(SOURCE, name="con_metering", metering=False)
        client.raw_driver.set("currency.balances:alice", 1000)
        client.raw_driver.commit()
        yield client


def test_success_reports_cost_without_applying_node_currency_fees(client):
    output = client.executor.execute(
        sender="alice",
        contract_name="con_metering",
        function_name="transfer",
        kwargs={"amount": 7},
        auto_commit=True,
    )
    assert output["status_code"] == 0, output
    assert output["result"] == 7
    assert output["chi_used"] > 0
    assert output["contract_costs"]["con_metering"] > 0
    assert output["writes"] == {"con_metering.value": 7}
    assert client.raw_driver.get("currency.balances:alice") == 1000


def test_nested_calls_attribute_each_cost_once(client):
    for contract, target in [("con_middle", "con_metering"), ("con_outer", "con_middle")]:
        client.submit(
            f"import {target}\n@export\ndef transfer(amount: int):\n"
            f"    return {target}.transfer(amount=amount)\n",
            name=contract,
            metering=False,
        )
    output = client.executor.execute(
        sender="alice",
        contract_name="con_outer",
        function_name="transfer",
        kwargs={"amount": 7},
    )
    assert output["status_code"] == 0, output
    assert output["result"] == 7
    costs = output["contract_costs"]
    assert set(costs) == {"con_outer", "con_middle", "con_metering"}
    assert TRANSACTION_BASE_CHI + sum(costs.values()) // 1000 == output["chi_used"]


def test_exhausted_budget_rolls_back_writes_but_retains_cost(client):
    output = client.executor.execute(
        sender="alice",
        contract_name="con_metering",
        function_name="forever",
        kwargs={},
        chi=1,
        auto_commit=True,
    )
    assert output["status_code"] == 1, output
    assert output["chi_used"] == 1
    assert "chi" in str(output["result"]).lower() or "budget" in str(output["result"]).lower()
    assert output["writes"] == {}
    assert output["events"] == []
    assert client.raw_driver.get_var("con_metering", "value") is None
    assert client.raw_driver.get("currency.balances:alice") == 1000


def test_pending_native_writes_are_applied_before_explicit_commit(client):
    output = client.executor.execute(
        sender="alice",
        contract_name="con_metering",
        function_name="transfer",
        kwargs={"amount": 11},
        auto_commit=False,
    )
    assert output["status_code"] == 0, output
    assert client.raw_driver.pending_items() == [("con_metering.value", 11)]
    client.raw_driver.commit()
    assert client.raw_driver.get_var("con_metering", "value") == 11


def test_larger_return_values_cost_more_chi(client):
    outputs = [
        client.executor.execute(
            sender="alice",
            contract_name="con_metering",
            function_name="text",
            kwargs={"length": size},
        )
        for size in (1, 4096)
    ]
    assert [out["status_code"] for out in outputs] == [0, 0]
    assert [len(out["result"]) for out in outputs] == [1, 4096]
    assert outputs[1]["chi_used"] > outputs[0]["chi_used"]


def test_constructor_budget_failure_leaves_no_deployment(client):
    source = """value = Variable()
@construct
def seed():
    value.set(3)
    while True:
        pass
@export
def read():
    return value.get()
"""
    before = client.raw_driver.items()
    output = client.get_contract_proxy("submission").submit_contract(
        name="con_exhausted",
        code=source,
        chi=1,
        return_full_output=True,
    )
    assert output["status_code"] == 1, output
    assert output["chi_used"] > 0
    assert output["writes"] == {}
    assert not client.raw_driver.has_contract("con_exhausted")
    assert client.raw_driver.items() == before


@pytest.mark.parametrize("failure", [None, "factory", "constructor"])
def test_constructor_and_factory_share_transaction_storage(client, failure):
    factory = """import con_metering
import submission
@export
def spawn(code: str, fail: bool):
    first = con_metering.transfer(amount=1)
    submission.submit_contract(name="con_child", code=code)
    last = con_metering.transfer(amount=1)
    assert not fail, "cancel deployment"
    return [first, last]
"""
    child = """import con_metering
seen = Variable()
@construct
def seed():
    seen.set(con_metering.transfer(amount=1))
@export
def read():
    return seen.get()
"""
    if failure == "constructor":
        child = child.replace("@export", '    assert False, "cancel deployment"\n@export')
    client.submit(factory, name="con_factory", metering=False)
    output = client.executor.execute(
        sender="alice",
        contract_name="con_factory",
        function_name="spawn",
        kwargs={"code": child, "fail": failure == "factory"},
        chi=200_000,
        auto_commit=True,
    )
    if failure:
        assert output["status_code"] == 1 and "cancel deployment" in str(output["result"])
        assert output["writes"] == {}
        assert output["events"] == []
        assert 15_000 < output["chi_used"] < 200_000
        assert client.raw_driver.get("con_metering.value") is None
        assert not client.raw_driver.has_contract("con_child")
    else:
        assert output["status_code"] == 0, output
        assert output["result"] == [1, 3]
        assert client.raw_driver.get("con_child.seen") == 2
        assert client.raw_driver.get("con_metering.value") == 3


def test_constructor_cannot_reuse_a_pending_deployment_name(client):
    factory = """import submission
@construct
def seed(name: str, code: str):
    submission.submit_contract(name=name, code=code)
@export
def read():
    return 1
"""
    output = client.get_contract_proxy("submission").submit_contract(
        name="con_factory",
        code=factory,
        constructor_args={"name": "con_factory", "code": "@export\ndef read():\n    return 2\n"},
        chi=200_000,
        return_full_output=True,
    )
    assert output["status_code"] == 1
    assert "Contract already exists" in str(output["result"])
    assert output["writes"] == {}
    assert output["events"] == []
    assert not client.raw_driver.has_contract("con_factory")
