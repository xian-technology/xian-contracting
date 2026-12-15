"""Contract-visible keys and resets must agree before and after commit."""

import pytest

from contracting.storage.driver import Driver
from tests.vm_calls import execute_contract

CONTRACT = "con_storage"
SOURCE = """
counter = Variable(default_value=7)
local = Hash()
foreign = ForeignVariable(foreign_contract="con_storage", foreign_name="counter")

@export
def reset():
    counter.set(15)
    counter.set(None)
    return read()

@export
def read():
    return [counter.get(), foreign.get()]

@export
def probe(action: str):
    marker = "<value exceeds rendering limit>"
    local[marker] = 1
    local[marker, 2] = 2
    key = ["a" * 70000] * 2
    if action == "read":
        return local[key]
    if action == "write":
        local[key] = 3
    if action == "scan":
        return local.all(key)
    if action == "clear":
        local.clear(key)
    return local.all()
"""


@pytest.fixture
def driver(tmp_path):
    with Driver(storage_home=tmp_path / "state") as driver:
        driver.set_contract_from_source(CONTRACT, SOURCE, owner=None)
        driver.set(f"{CONTRACT}.counter", 10)
        driver.commit()
        yield driver


def execute(driver, function, **kwargs):
    return execute_contract(
        driver=driver,
        contract_name=CONTRACT,
        function_name=function,
        kwargs=kwargs,
        context={"caller": "alice", "signer": "alice"},
        meter=True,
    )


def test_deletion_restores_local_default_and_leaves_foreign_value_absent(driver):
    assert execute(driver, "read").result == [10, 10]
    reset = execute(driver, "reset")
    assert reset.status_code == 0
    assert reset.writes == {f"{CONTRACT}.counter": None}
    driver.apply_writes(reset.writes)
    driver.commit()
    driver.flush_cache()
    assert execute(driver, "read").result == [7, None]
    assert reset.result == [7, None]


@pytest.mark.parametrize("action", ["read", "write", "scan", "clear"])
def test_failed_key_rendering_never_selects_a_diagnostic_as_a_key(driver, action):
    outcome = execute(driver, "probe", action=action)
    assert outcome.status_code == 1
    assert "rendered value exceeds allocation limit" in str(outcome.result)
    assert outcome.writes == {}
