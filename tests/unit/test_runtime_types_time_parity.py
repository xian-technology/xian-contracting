"""Off-chain ``Datetime`` and ``Timedelta`` answer as a V2 contract does.

Each expression runs in a contract and with the SDK types; both must give the
same text, or both must fail. A bool is not a number in either; see
``test_runtime_types_vm_refusals.py``.
"""

import types

import pytest
from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.time import Datetime, Timedelta

from contracting.storage.driver import Driver
from tests.vm_calls import execute_contract

EXPRESSIONS = [
    "str(3 * datetime.timedelta(seconds=5))",
    "str(datetime.timedelta(seconds=5) * 3)",
    "str(-2 * datetime.timedelta(days=1, seconds=7))",
    "str(datetime.timedelta(seconds='5'))",
    "str(datetime.timedelta(seconds=decimal('-1.5')))",
    "str(datetime.datetime(2026, 1, 2, 0, 0, 5) - datetime.datetime(2026, 1, 1, 23))",
    "str(datetime.datetime(2024, 1, 2, 3, 4, 5, 6))",
]


@pytest.fixture(scope="module")
def contract_results(tmp_path_factory):
    source = "".join(
        f"@export\ndef probe_{index}():\n    return {expression}\n"
        for index, expression in enumerate(EXPRESSIONS)
    )
    with Driver(storage_home=tmp_path_factory.mktemp("time")) as driver:
        driver.set_contract_from_source("con_time_parity", source, owner=None)
        driver.commit()
        results = {}
        for index, expression in enumerate(EXPRESSIONS):
            output = execute_contract(
                driver=driver,
                contract_name="con_time_parity",
                function_name=f"probe_{index}",
                context={"caller": "alice", "signer": "alice", "this": "con_time_parity"},
            )
            results[expression] = output.result if output.status_code == 0 else None
        yield results


def sdk_result(expression):
    names = {
        "datetime": types.SimpleNamespace(datetime=Datetime, timedelta=Timedelta),
        "decimal": ContractingDecimal,
    }
    try:
        return eval(expression, names)
    except (TypeError, ValueError):
        return None


@pytest.mark.parametrize("expression", EXPRESSIONS)
def test_sdk_time_values_answer_as_a_contract_does(contract_results, expression):
    assert sdk_result(expression) == contract_results[expression]
