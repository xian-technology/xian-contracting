"""Off-chain ``ContractingDecimal`` formatting answers as a V2 contract does.

``format(decimal, spec)`` in a contract truncates discarded digits toward zero,
uses no ambient ``decimal`` context and refuses specs outside its grammar
(``#`` and ``_`` among them). The SDK value must print the same text, or fail
where the contract fails.
"""

from decimal import ROUND_UP, localcontext

import pytest
from xian_runtime_types.decimal import ContractingDecimal

from contracting.storage.driver import Driver
from tests.vm_calls import execute_contract

CASES = [
    ("77.2559", ".2f"),
    ("77.2559", ".3g"),
    ("-77.2559", ".3G"),
    ("0.000000000000000000000000001989", ".0e"),
    ("-1.999", ".0e"),
    ("1.999", ".1%"),
    ("2.5", ".0f"),
    ("-2.5", ".0f"),
    ("0.125", ".2f"),
    ("1234.5678", ",.2f"),
    ("1234.5678", "010,.1f"),
    ("-0.001", "z.2f"),
    ("1234.5678", "n"),
    ("1234.5678", ".2n"),
    ("1.5", "*^12.3e"),
    ("1.23", ""),
    ("1.23", ">8"),
    ("0.0000001", ">10"),
    ("1.5", "#.0f"),
    ("1.5", "#e"),
    ("1234.5", "_.2f"),
    ("1234.5", ",n"),
    ("1.5", "d"),
    ("1.5", ".f"),
    ("1.5", "\u0661f"),
    ("-0.001", "*>010.2f"),
    ("-0.5", "0= z12,.1E"),
    ("1234.5", "0=12,.1f"),
    ("1234.5", "<<z012,.1f"),
    ("-1234.5", "*=12,.1f"),
    ("-1234.5", "0<12,.1f"),
]

SOURCE = "@export\ndef probe(value: decimal, spec: str):\n    return format(value, spec)\n"


@pytest.fixture(scope="module")
def contract_format(tmp_path_factory):
    with Driver(storage_home=tmp_path_factory.mktemp("format")) as driver:
        driver.set_contract_from_source("con_decimal_format", SOURCE, owner=None)
        driver.commit()

        def run(value, spec):
            output = execute_contract(
                driver=driver,
                contract_name="con_decimal_format",
                function_name="probe",
                kwargs={"value": value, "spec": spec},
                context={"caller": "alice", "signer": "alice", "this": "con_decimal_format"},
            )
            return output.result if output.status_code == 0 else None

        yield run


def sdk_format(value, spec):
    try:
        return format(value, spec)
    except ValueError:
        return None


@pytest.mark.parametrize("literal, spec", CASES)
def test_sdk_formats_decimals_as_a_contract_does(contract_format, literal, spec):
    value = ContractingDecimal(literal)
    assert sdk_format(value, spec) == contract_format(value, spec)


@pytest.mark.parametrize("literal, spec", CASES)
def test_ambient_decimal_context_does_not_change_sdk_formatting(literal, spec):
    value = ContractingDecimal(literal)
    expected = sdk_format(value, spec)
    with localcontext() as context:
        context.rounding = ROUND_UP
        context.prec = 3
        assert sdk_format(value, spec) == expected
