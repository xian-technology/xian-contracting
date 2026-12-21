"""Every workspace contract recompiles from its canonical source to the same artifact."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.audit_canonical_recompile import audit_compile

REPO_ROOT = Path(__file__).resolve().parents[2]
GRAMMAR_CASES = [
    case
    for case in json.loads((REPO_ROOT / "tests/compatibility/cases.json").read_text())
    if case["id"].startswith(("module_", "starred_"))
]


@pytest.mark.parametrize("profile", ["xian_vm_v1", "xian_vm_v2"])
def test_workspace_contract_corpus_recompiles_from_its_canonical_source(profile) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "scripts/audit_canonical_recompile.py",
            "--profile",
            profile,
            "--fail-on-mismatch",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    # This repository alone holds about 75 contracts; sibling checkouts add more.
    assert json.loads(result.stdout)["matched"] > 50


@pytest.mark.parametrize("case", GRAMMAR_CASES, ids=lambda case: case["id"])
def test_compatibility_grammar_recompiles_from_its_canonical_source(case):
    record = audit_compile(
        module_name="con_grammar", source=case["source"], vm_profile="xian_vm_v1"
    )
    assert record["status"] in {"matched", "rejected"}, record


def test_a_canonical_source_that_compiles_differently_is_reported(monkeypatch):
    import xian_compiler_core

    compile_artifact = xian_compiler_core.compile_contract_artifact

    def drifting(module_name, source, *, vm_profile):
        artifact = compile_artifact(module_name, source, vm_profile=vm_profile)
        if "# drift" not in source:
            artifact["source"] += "\n# drift"
        return artifact

    monkeypatch.setattr(xian_compiler_core, "compile_contract_artifact", drifting)
    record = audit_compile(
        module_name="con_drift", source="@export\ndef f():\n    return 1\n", vm_profile="xian_vm_v2"
    )
    assert record == {"status": "mismatch", "mismatches": ["source"]}
