"""Exported ``*args: T`` / ``**kwargs: T`` check each element against ``T``.

The local client (the Python SDK) and a contract-to-contract call reach the
same VM rule; compiler-core (and so the linter) admits these signatures.
"""

from decimal import Decimal

import pytest
import xian_compiler_core

from contracting.local import ContractingClient

STAR = """
@export
def priced(**prices: decimal):
    return prices

@export
def total(*amounts: int):
    return sum(amounts)

@export
def rows(*rows: list[int], **columns: dict[str, decimal]):
    return [len(rows), columns]
"""

CALLER = """
import con_star

@export
def total_of(a: int, b: int):
    return con_star.total(a, b, 3)

@export
def total_with_text():
    return con_star.total(1, "2")

@export
def no_amounts():
    return con_star.total()
"""


@pytest.fixture
def client():
    client = ContractingClient(signer="stu")
    client.flush()
    client.submit(STAR, name="con_star")
    client.submit(CALLER, name="con_caller")
    yield client
    client.flush()
    client.close()


def test_the_compiler_and_linter_admit_annotated_star_parameters():
    for source in (STAR, CALLER.replace("con_star", "con_other")):
        assert (
            xian_compiler_core.diagnose_contract("con_star", source, vm_profile="xian_vm_v2") == []
        )


def test_each_keyword_extra_is_promoted_and_checked(client):
    star = client.get_contract_proxy("con_star")
    assert star.priced(a=1, b=Decimal("0.5")) == {"a": Decimal("1"), "b": Decimal("0.5")}
    assert star.priced() == {}
    with pytest.raises(TypeError, match=r"must be <class 'decimal'>, got str"):
        star.priced(a="1")


def test_each_positional_extra_is_checked_across_contracts(client):
    caller = client.get_contract_proxy("con_caller")
    assert caller.total_of(a=1, b=2) == 6
    assert caller.no_amounts() == 0
    with pytest.raises(TypeError, match=r"must be <class 'int'>, got str"):
        caller.total_with_text()


def test_nested_annotations_apply_to_each_element(client):
    star = client.get_contract_proxy("con_star")
    assert star.rows(x={"p": 1}) == [0, {"x": {"p": Decimal("1")}}]
    with pytest.raises(TypeError, match="got str"):
        star.rows(x={"p": "1"})
