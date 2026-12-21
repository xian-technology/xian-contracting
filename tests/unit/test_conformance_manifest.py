import importlib
import json

import pytest
import xian_compiler_core

from contracting.compilation.conformance import (
    CONFORMANCE_BUILTIN_EXCLUSIONS,
    CONFORMANCE_ENV_EXCLUSIONS,
    CONTRACT_LANGUAGE_CONFORMANCE_CASES,
    CONTRACT_LANGUAGE_MANIFEST,
    CONTRACT_LANGUAGE_MANIFEST_VERSION,
    covered_conformance_surface,
)


def test_contract_language_manifest_is_json_serializable():
    payload = json.dumps(CONTRACT_LANGUAGE_MANIFEST, sort_keys=True)
    decoded = json.loads(payload)

    assert decoded["manifest_version"] == CONTRACT_LANGUAGE_MANIFEST_VERSION


def test_manifest_tracks_public_contract_surface_only():
    python_surface = CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["public_env_surface"]
    vm_surface = CONTRACT_LANGUAGE_MANIFEST["xian_vm_v1"]

    assert "Variable" in python_surface
    assert "Hash" in python_surface
    assert "Contract" in python_surface
    assert "rt" not in python_surface
    assert "__export" not in python_surface
    assert "Exception" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_builtins"]
    assert "bytes" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_builtins"]
    assert "bytearray" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_builtins"]
    assert "set" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_builtins"]
    assert "frozenset" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_builtins"]
    assert "bytes" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_annotations"]
    assert "bytearray" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_annotations"]
    assert "set" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_annotations"]
    assert "frozenset" in CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_annotations"]
    assert "crypto.verify_account" in {
        binding["binding"] for binding in vm_surface["host_bindings"]
    }


def test_manifest_language_lists_come_from_compiler_core():
    surface = CONTRACT_LANGUAGE_MANIFEST["python_contracting"]

    assert surface["allowed_builtins"] == sorted(xian_compiler_core.VM_BUILTIN_CALLABLES)
    assert surface["allowed_annotations"] == list(xian_compiler_core.allowed_annotation_types())
    assert "illegal_ast_nodes" not in surface
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("contracting.compilation.whitelists")


def test_conformance_case_ids_are_unique():
    case_ids = [case["id"] for case in CONTRACT_LANGUAGE_CONFORMANCE_CASES]

    assert len(case_ids) == len(set(case_ids))


def test_callable_builtin_surface_is_covered_or_explicitly_excluded():
    covered = covered_conformance_surface()["builtins"]
    required = set(CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["allowed_builtins"])
    missing = sorted(required - covered - set(CONFORMANCE_BUILTIN_EXCLUSIONS))

    assert missing == []


def test_public_env_surface_is_covered_or_explicitly_excluded():
    covered = covered_conformance_surface()["env"]
    required = set(CONTRACT_LANGUAGE_MANIFEST["python_contracting"]["public_env_surface"])
    missing = sorted(required - covered - set(CONFORMANCE_ENV_EXCLUSIONS))

    assert missing == []
