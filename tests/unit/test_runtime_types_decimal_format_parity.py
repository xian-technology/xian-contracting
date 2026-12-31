"""Off-chain ``ContractingDecimal`` formatting answers as a V2 contract does.

``format(decimal, spec)`` in a contract truncates discarded digits toward zero,
uses no ambient ``decimal`` context and refuses specs outside its grammar
(``#`` and ``_`` among them). The SDK value must print the same text, or fail
where the contract fails.
"""

import locale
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


def test_numeric_locale_does_not_change_sdk_formatting(contract_format):
    previous = locale.setlocale(locale.LC_NUMERIC)
    try:
        for language in ("de_DE.UTF-8", "fr_FR.UTF-8", "en_US.UTF-8"):
            try:
                locale.setlocale(locale.LC_NUMERIC, language)
                break
            except locale.Error:
                continue
        else:
            pytest.skip("No grouping locale installed")
        value = ContractingDecimal("1234.5")
        for spec in ("n", ".2n", "010n", "0=10n"):
            assert format(value, spec) == contract_format(value, spec)
    finally:
        locale.setlocale(locale.LC_NUMERIC, previous)


@pytest.mark.parametrize(
    "literal, spec",
    [
        ("1", "131073f"),
        ("1", "🦊>32769f"),
        ("1", "0131072,.0f"),
        ("1", ".131056g"),
        ("9" * 61, ".131010f"),
        ("9" * 61, ".131010%"),
    ],
)
def test_sdk_refuses_oversized_decimal_formats(contract_format, literal, spec):
    value = ContractingDecimal(literal)
    assert contract_format(value, spec) is None
    with pytest.raises(ValueError):
        format(value, spec)


@pytest.mark.parametrize(
    "literal, spec",
    [("1", "131072f"), ("1", ".131055g"), ("9" * 61, ".131009f")],
)
def test_sdk_allows_decimal_formats_at_the_limits(contract_format, literal, spec):
    value = ContractingDecimal(literal)
    assert format(value, spec) == contract_format(value, spec)


def test_decimal_format_limits_count_spec_bytes_and_numeric_width(contract_format):
    value = ContractingDecimal("1")
    spec = "0" * (131072 - 2) + "2f"
    assert format(value, spec) == contract_format(value, spec) == "01"
    assert contract_format(value, "0" + spec) is None
    with pytest.raises(ValueError):
        format(value, "0" + spec)
