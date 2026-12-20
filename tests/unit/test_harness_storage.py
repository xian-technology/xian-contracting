"""Test processes and the code they spawn must share only their own test state."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from contracting.local import ContractingClient
from contracting.storage.driver import Driver


def test_default_storage_is_visible_to_a_fresh_process():
    with Driver() as driver:
        driver.set("con_isolation.value", 42)
        driver.commit()
        child = subprocess.run(
            [
                sys.executable,
                "-c",
                """
import sys
from pathlib import Path
from contracting import constants
from contracting.storage.driver import Driver

assert constants.STORAGE_HOME == Path(sys.argv[1]), constants.STORAGE_HOME
with Driver() as driver:
    assert driver.get("con_isolation.value") == 42
""",
                str(driver.storage_home),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    assert child.returncode == 0, child.stderr


def test_home_files_can_be_written_without_leaking_to_another_test():
    marker = Path.home() / f"pytest-isolation-{os.getpid()}"
    marker.write_text("belongs to this test")
    assert marker.read_text() == "belongs to this test"


def test_home_files_from_another_test_are_absent():
    marker = Path.home() / f"pytest-isolation-{os.getpid()}"
    try:
        assert not marker.exists(), f"another test leaked its home into {marker.parent}"
    finally:
        marker.unlink(missing_ok=True)


def test_default_local_client_can_bootstrap_an_empty_store():
    with ContractingClient() as local:
        assert local.get_contracts() == ["submission"]


@pytest.fixture
def node_store():
    with Driver() as node:
        node.set("__execution_policy", {"execution_revision": "xvm-execution-21"})
        node.set("currency.balances:alice", 42)
        node.commit()
        return node.storage_home


def test_default_local_client_cannot_flush_node_state(node_store):
    with pytest.raises(ValueError, match="storage_home"):
        with ContractingClient() as local:
            local.flush()

    with Driver(storage_home=node_store) as reopened:
        assert reopened.get("currency.balances:alice") == 42
        assert not reopened.has_contract("submission")


def test_node_can_open_its_explicit_storage_home(node_store):
    with ContractingClient(storage_home=node_store) as client:
        assert client.raw_driver.has_contract("submission")


def test_explicit_node_driver_is_not_treated_as_implicit_storage(node_store):
    with Driver(storage_home=node_store) as node:
        with ContractingClient(driver=node) as client:
            assert client.raw_driver is node
        assert node.has_contract("submission")
