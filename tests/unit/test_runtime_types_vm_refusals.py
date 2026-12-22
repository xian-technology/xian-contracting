"""The SDK refuses what a V2 contract refuses: decimal ``//``, ``%`` and ``**``,
and a bool where a number is expected (a bool is not a number in the VM).

Each expression runs in a contract and with the SDK types. The contract must
refuse it; the SDK must raise ``TypeError`` (or give the contract's answer for
an equality, which never fails).
"""

import types

import pytest
from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.time import Datetime, Timedelta

from contracting.storage.driver import Driver
from tests.vm_calls import execute_contract

REFUSED = [
    "decimal('7.5') // 2",
    "7 // decimal('2.5')",
    "decimal('7.5') // decimal('2')",
    "decimal('7.5') % 2",
    "7 % decimal('2.5')",
    "decimal('7.5') % decimal('2')",
    "decimal('2') ** 2",
    "2 ** decimal('2')",
    "decimal('4') ** decimal('0.5')",
    "pow(decimal('2'), 2)",
    "decimal('1') < True",
    "decimal('1') >= False",
    "datetime.timedelta(seconds=True)",
    "datetime.timedelta(days=False)",
    "datetime.timedelta(weeks=True, seconds=1)",
    "datetime.datetime(2024, True, 1)",
    "datetime.datetime(2024, 1, 1, hour=False)",
    "datetime.timedelta(seconds=5) * True",
    "True * datetime.timedelta(seconds=5)",
    "datetime.timedelta(days=1) - datetime.datetime(2026, 1, 2)",
    "datetime.datetime(2026, 1, 2) - datetime.timedelta(days=1)",
]
ANSWERED = [
    "decimal('1') == True",
    "decimal('0') == False",
    "decimal('1') != True",
    "True == decimal('1')",
    "decimal('1') == 1",
]
EXPRESSIONS = REFUSED + ANSWERED


@pytest.fixture(scope="module")
def contract_results(tmp_path_factory):
    source = "".join(
        f"@export\ndef probe_{index}():\n    return {expression}\n"
        for index, expression in enumerate(EXPRESSIONS)
    )
    with Driver(storage_home=tmp_path_factory.mktemp("refusals")) as driver:
        driver.set_contract_from_source("con_sdk_refusals", source, owner=None)
        driver.commit()
        results = {}
        for index, expression in enumerate(EXPRESSIONS):
            output = execute_contract(
                driver=driver,
                contract_name="con_sdk_refusals",
                function_name=f"probe_{index}",
                context={"caller": "alice", "signer": "alice", "this": "con_sdk_refusals"},
            )
            results[expression] = (output.status_code, output.result)
        yield results


def sdk_eval(expression):
    names = {
        "datetime": types.SimpleNamespace(datetime=Datetime, timedelta=Timedelta),
        "decimal": ContractingDecimal,
    }
    return eval(expression, names)


@pytest.mark.parametrize("expression", REFUSED)
def test_sdk_refuses_what_a_contract_refuses(contract_results, expression):
    status, result = contract_results[expression]
    assert status == 1, result
    with pytest.raises(TypeError):
        sdk_eval(expression)


@pytest.mark.parametrize("expression", ANSWERED)
def test_sdk_compares_with_bools_as_a_contract_does(contract_results, expression):
    status, result = contract_results[expression]
    assert status == 0, result
    assert sdk_eval(expression) is result


@pytest.mark.parametrize(
    ("operation", "message"),
    [
        (lambda: ContractingDecimal("7.5") // 2, "operator 'floordiv' requires integers"),
        (lambda: ContractingDecimal("7.5") % 2, "operator 'mod' requires integers"),
        (lambda: 2 ** ContractingDecimal("2"), "operator 'pow' requires integers"),
        (lambda: Timedelta(seconds=True), "bool is not a number"),
    ],
)
def test_sdk_refusals_say_what_the_vm_says(operation, message):
    with pytest.raises(TypeError, match=message):
        operation()
