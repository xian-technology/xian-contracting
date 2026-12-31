"""Native artifact tooling does not expose a CPython execution pipeline."""

import ast
import builtins
import json

import pytest

from contracting.artifacts import compile_contract_source
from contracting.compilation.compiler import ContractingCompiler
from contracting.local import ContractingClient
from contracting.storage.driver import Driver


@pytest.mark.parametrize("method", ["parse", "compile", "parse_legacy_runtime"])
def test_compiler_has_no_python_ast_or_bytecode_entrypoint(method):
    with pytest.raises(AttributeError):
        getattr(ContractingCompiler(), method)


def test_storage_has_no_executable_python_runtime_surface():
    with pytest.raises(AttributeError):
        getattr(Driver, "get_local_contract_runtime")


def test_archival_v1_storage_compiles_ir_without_generating_python_bytecode(monkeypatch):
    python_compile = builtins.compile

    def analysis_only(source, filename, mode, flags=0, *args, **kwargs):
        assert flags & ast.PyCF_ONLY_AST, "artifact storage attempted executable Python compilation"
        return python_compile(source, filename, mode, flags, *args, **kwargs)

    with Driver(vm_profile="xian_vm_v1") as driver:
        with monkeypatch.context() as patch:
            patch.setattr(builtins, "compile", analysis_only)
            driver.set_contract_from_source("con_archive", "@export\ndef read():\n    return 7")
        assert "def read" in driver.get_contract_source("con_archive")
        module = json.loads(driver.get_contract_ir("con_archive"))
        assert module["vm_profile"] == "xian_vm_v1"
        assert module["functions"][0]["body"][0]["value"]["value"] == 7


@pytest.mark.parametrize(
    ("artifacts", "error", "message"),
    [
        ({}, TypeError, "at least one contract artifact"),
        ({"source": 7}, TypeError, "source must be a string"),
        ({"vm_ir_json": "[]"}, ValueError, "IR must target xian_vm_v2"),
        ({"vm_ir_json": '{"vm_profile":"xian_vm_v1"}'}, ValueError, "IR must target xian_vm_v2"),
    ],
)
def test_storage_rejects_invalid_artifact_shapes_before_staging(artifacts, error, message):
    with Driver() as driver:
        with pytest.raises(error, match=message):
            driver.set_contract("con_invalid", **artifacts)
        assert not driver.has_contract("con_invalid")


def test_v2_source_storage_derives_ir_before_staging():
    with Driver() as driver:
        driver.set_contract("con_native", source="@export\ndef read():\n    return 11")
        module = json.loads(driver.get_contract_ir("con_native"))
        assert module["vm_profile"] == "xian_vm_v2"
        assert module["functions"][0]["body"][0]["value"]["value"] == 11


def test_storage_rejects_json_bytes_as_contract_ir():
    name = "con_native"
    source = "@export\ndef read():\n    return 11"
    artifacts = compile_contract_source(module_name=name, source=source)
    with Driver() as driver:
        with pytest.raises(TypeError, match="Contract IR must be a string"):
            driver.set_contract(name, source=source, vm_ir_json=artifacts["vm_ir_json"].encode())
        assert not driver.has_contract(name)
        assert driver.pending_items() == []


@pytest.mark.parametrize("is_txn_write", [False, True])
@pytest.mark.parametrize(
    ("profile", "encoding_error"),
    [("xian_vm_v1", TypeError), ("xian_vm_v2", ValueError)],
)
def test_invalid_metadata_does_not_partially_replace_a_contract(
    profile, encoding_error, is_txn_write
):
    source = "@export\ndef read():\n    return 7"
    with Driver(vm_profile=profile) as driver:
        driver.set_contract("con_state", source=source, owner="alice", is_txn_write=is_txn_write)
        before = driver.snapshot_state()

        with pytest.raises(encoding_error):
            driver.set_contract(
                "con_state",
                source=source.replace("7", "8"),
                owner="bob",
                initiator=object(),
                overwrite=True,
                is_txn_write=is_txn_write,
            )

        assert driver.snapshot_state() == before


def test_archival_source_storage_preserves_pre_ir_source_without_executing_it():
    with Driver(vm_profile="xian_vm_v1") as driver:
        source = "@export\ndef read():\n    return 7"
        driver.set_contract("con_archive", source=source)
        assert driver.get_contract_source("con_archive") == source
        assert driver.get_contract_ir("con_archive") is None


@pytest.mark.parametrize("is_txn_write", [False, True])
def test_ir_only_overwrite_never_reports_source_of_previous_contract(tmp_path, is_txn_write):
    name = "con_answer"
    original = "@export\ndef read():\n    return 7"
    replacement = compile_contract_source(module_name=name, source=original.replace("7", "8"))
    with ContractingClient(storage_home=tmp_path) as client:
        driver = client.raw_driver
        client.submit(original, name=name)
        driver.commit()
        assert client.get_contract_proxy(name).read() == 7
        driver.set_contract(name, vm_ir_json=replacement["vm_ir_json"])
        assert driver.pending_items() == []

        def replace():
            driver.set_contract(
                name,
                vm_ir_json=replacement["vm_ir_json"],
                overwrite=True,
                is_txn_write=is_txn_write,
            )

        with driver.discarding_changes():
            replace()
            assert client.get_contract_ir(name) == replacement["vm_ir_json"]
            assert client.get_contract_source(name) is None

        assert "return 7" in client.get_contract_source(name)
        assert client.get_contract_proxy(name).read() == 7
        replace()
        assert client.get_contract_proxy(name).read() == 8
        if is_txn_write:
            assert driver.transaction_writes[f"{name}.__source__"] is None
        driver.commit()

    with ContractingClient(storage_home=tmp_path) as reopened:
        assert reopened.get_contract_proxy(name).read() == 8
        assert reopened.get_contract_source(name) is None


def test_archival_source_overwrite_drops_previous_ir(tmp_path):
    source = "@export\ndef read():\n    return 7"
    with Driver(storage_home=tmp_path, vm_profile="xian_vm_v1") as driver:
        driver.set_contract_from_source("con_archive", source)
        assert driver.get_contract_ir("con_archive") is not None
        driver.set_contract("con_archive", source=source.replace("7", "8"), overwrite=True)
        assert driver.get_contract_ir("con_archive") is None
        assert "return 8" in driver.get_contract_source("con_archive")
