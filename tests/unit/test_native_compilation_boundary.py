"""Native artifact tooling does not expose a CPython execution pipeline."""

import ast
import builtins
import json

import pytest

from contracting.artifacts import compile_contract_source
from contracting.compilation.compiler import ContractingCompiler
from contracting.storage.contract import Contract
from contracting.storage.driver import Driver


@pytest.mark.parametrize("method", ["parse", "compile", "parse_legacy_runtime"])
def test_compiler_has_no_python_ast_or_bytecode_entrypoint(method):
    with pytest.raises(AttributeError):
        getattr(ContractingCompiler(), method)


def test_storage_has_no_executable_python_runtime_surface():
    for owner, method in [
        (Driver, "get_local_contract_runtime"),
        (Contract, "deploy"),
        (Contract, "submit"),
    ]:
        with pytest.raises(AttributeError):
            getattr(owner, method)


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
