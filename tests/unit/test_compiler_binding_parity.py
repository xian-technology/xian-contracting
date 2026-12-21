from __future__ import annotations

import json
from pathlib import Path

import pytest
import xian_compiler_core

FIXTURE_DIR = (
    Path(__file__).resolve().parents[2] / "packages" / "xian-compiler-core" / "tests" / "fixtures"
)


@pytest.mark.parametrize("fixture_path", sorted(FIXTURE_DIR.glob("*.json")))
def test_python_binding_matches_shared_compiler_fixture(fixture_path: Path) -> None:
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    diagnostics = xian_compiler_core.diagnose_contract(
        fixture["module_name"],
        fixture["input_source"],
        vm_profile=fixture["vm_profile"],
    )
    assert diagnostics == fixture["diagnostics"]

    if fixture["expected"]["accepted"]:
        artifact = xian_compiler_core.compile_contract_artifact(
            fixture["module_name"],
            fixture["input_source"],
            vm_profile=fixture["vm_profile"],
        )
        assert artifact == fixture["artifact"]
        assert xian_compiler_core.compile_contract_source(
            fixture["module_name"],
            fixture["input_source"],
            vm_profile=fixture["vm_profile"],
        ) == {"source": artifact["source"], "vm_ir_json": artifact["vm_ir_json"]}
        assert xian_compiler_core.validate_contract_artifact(
            fixture["module_name"],
            artifact,
            input_source=fixture["input_source"],
            vm_profile=fixture["vm_profile"],
        ) == {"source": artifact["source"], "vm_ir_json": artifact["vm_ir_json"]}
        other_profile = next(
            profile
            for profile in xian_compiler_core.SUPPORTED_VM_PROFILES
            if profile != fixture["vm_profile"]
        )
        with pytest.raises(xian_compiler_core.CompilerError, match="artifact.vm_profile"):
            xian_compiler_core.validate_contract_artifact(
                fixture["module_name"], artifact, vm_profile=other_profile
            )
    else:
        with pytest.raises(xian_compiler_core.CompilerError):
            xian_compiler_core.compile_contract_artifact(
                fixture["module_name"],
                fixture["input_source"],
                vm_profile=fixture["vm_profile"],
            )
        with pytest.raises(
            xian_compiler_core.CompilerError, match=fixture["diagnostics"][0]["code"]
        ):
            xian_compiler_core.compile_contract_source(
                fixture["module_name"],
                fixture["input_source"],
                vm_profile=fixture["vm_profile"],
            )


def _limits() -> dict[str, int]:
    return xian_compiler_core.compiler_version()["limits"]


def _diagnostic_code(source: str) -> str:
    diagnostics = xian_compiler_core.diagnose_contract("con_limit", source)
    assert len(diagnostics) == 1
    return diagnostics[0]["code"]


def test_python_binding_enforces_source_byte_limit() -> None:
    assert _diagnostic_code("a" * (_limits()["max_source_bytes"] + 1)) == (
        "xian.limit.source_bytes"
    )


def test_python_binding_enforces_total_token_limit() -> None:
    source = "a=0\n" * ((_limits()["max_tokens"] // 4) + 1)
    assert _diagnostic_code(source) == "xian.limit.tokens"


def test_python_binding_enforces_logical_line_token_limit() -> None:
    source = f"value = {'not ' * _limits()['max_logical_line_tokens']}True\n"
    assert _diagnostic_code(source) == "xian.limit.logical_line_tokens"


def test_python_binding_enforces_syntax_node_limit() -> None:
    source = "a=0\n" * ((_limits()["max_syntax_nodes"] // 3) + 1)
    assert _diagnostic_code(source) == "xian.limit.syntax_nodes"


def test_python_binding_enforces_syntax_depth_limit() -> None:
    source = (
        "@export\ndef value():\n    return " + ("not " * _limits()["max_syntax_depth"]) + "True\n"
    )
    assert _diagnostic_code(source) == "xian.limit.syntax_depth"


def test_omitted_profile_uses_exact_native_compiler():
    name = "con_numeric_default"
    value = "9007199254740993.125"
    source = f"@export\ndef amount(x: decimal):\n    return x + {value}"
    assert xian_compiler_core.compiler_version()["vm_profile"] == "xian_vm_v2"
    assert xian_compiler_core.diagnose_contract(name, source) == []
    assert value in xian_compiler_core.normalize_source(name, source)
    ir = json.loads(xian_compiler_core.lower_source_to_ir_json(name, source))
    assert ir["vm_profile"] == "xian_vm_v2" and value in json.dumps(ir)
    artifact = xian_compiler_core.compile_contract_artifact(name, source)
    assert artifact["vm_profile"] == "xian_vm_v2"
    assert xian_compiler_core.diagnose_contract(name, source.replace("decimal", "float"))


def test_python_binding_exports_the_compiler_profile_constants():
    version = xian_compiler_core.compiler_version()
    assert xian_compiler_core.SUPPORTED_VM_PROFILES == ("xian_vm_v1", "xian_vm_v2")
    assert list(xian_compiler_core.SUPPORTED_VM_PROFILES) == version["supported_vm_profiles"]
    assert xian_compiler_core.XIAN_VM_V1_PROFILE == "xian_vm_v1"
    assert xian_compiler_core.XIAN_VM_V2_PROFILE == "xian_vm_v2"
    assert xian_compiler_core.DEFAULT_VM_PROFILE == version["vm_profile"] == "xian_vm_v2"
    assert xian_compiler_core.CONTRACT_ARTIFACT_FORMAT_V1 == version["artifact_format"]


@pytest.mark.parametrize(
    "call",
    [
        xian_compiler_core.diagnose_contract,
        xian_compiler_core.normalize_source,
        xian_compiler_core.lower_source_to_ir_json,
        xian_compiler_core.compile_contract_artifact,
        xian_compiler_core.compile_contract_source,
    ],
)
def test_python_binding_has_no_lint_option(call):
    source = "@export\ndef ping():\n    return 1\n"
    call("con_ping", source)
    with pytest.raises(TypeError, match="lint"):
        call("con_ping", source, lint=True)


@pytest.mark.parametrize("member", ["verify_groth16", "verify_groth16_bn254", "has_verifying_key"])
def test_retired_proof_verifier_is_absent_from_compiled_artifacts(member):
    from contracting.compilation.ir import HOST_BINDINGS

    source = f"@export\ndef probe():\n    return zk.{member}\n"
    diagnostics = xian_compiler_core.diagnose_contract(
        "con_retired_verifier", source, vm_profile="xian_vm_v2"
    )
    assert "implicit zk host module has been retired" in diagnostics[0]["message"]
    assert f"zk.{member}" not in {spec["binding"] for spec in HOST_BINDINGS}


@pytest.mark.parametrize(
    "source",
    [
        "@export\ndef probe(zk: dict):\n    return zk.get('value')\n",
        "import con_demo as zk\n@export\ndef probe():\n    return zk.value()\n",
    ],
)
def test_explicit_user_binding_named_zk_remains_valid(source):
    assert xian_compiler_core.diagnose_contract("con_named", source, vm_profile="xian_vm_v2") == []


def test_public_module_exports_are_the_compiler_core_catalog_members() -> None:
    from contracting.stdlib.manifest import PUBLIC_ENV_SURFACE

    assert PUBLIC_ENV_SURFACE["crypto"]["exports"] == [
        "key_is_valid",
        "verify",
        "verify_account",
        "verify_ml_dsa_65",
    ]
    # Direct members only: `datetime.datetime.strptime` is not a module export.
    assert PUBLIC_ENV_SURFACE["datetime"]["exports"] == [
        "DAYS",
        "HOURS",
        "MINUTES",
        "SECONDS",
        "WEEKS",
        "datetime",
        "timedelta",
    ]


def test_python_binding_exposes_the_contract_language_lists() -> None:
    callables = xian_compiler_core.VM_BUILTIN_CALLABLES
    assert isinstance(callables, tuple)
    assert {"len", "Exception", "sqrt", "mul_div_ceil"} <= set(callables)
    assert not {"float", "print", "True", "import"} & set(callables)

    v2 = xian_compiler_core.allowed_annotation_types()
    assert v2 == xian_compiler_core.allowed_annotation_types(xian_compiler_core.XIAN_VM_V2_PROFILE)
    assert "decimal" in v2 and "float" not in v2 and list(v2) == sorted(v2)
    v1 = xian_compiler_core.allowed_annotation_types(xian_compiler_core.XIAN_VM_V1_PROFILE)
    assert "float" in v1 and "decimal" not in v1
    with pytest.raises(ValueError, match="unsupported profile"):
        xian_compiler_core.allowed_annotation_types("xian_vm_v9")
