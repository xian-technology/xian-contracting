#!/usr/bin/env python3
"""Check that every corpus contract recompiles from its canonical source.

compiler-core compiles a source into its canonical (normalized) source and IR.
Compiling that canonical source again must give the same source and IR: the
normalizer is a fixed point and the IR does not depend on authoring style.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import xian_compiler_core

from contracting.compilation.vm import XIAN_VM_V2_PROFILE
from contracting.compiler.fixtures import infer_module_name

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent

DEFAULT_ROOTS = (
    REPO_ROOT / "src/contracting/contracts",
    REPO_ROOT / "tests/integration/test_contracts",
    REPO_ROOT / "tests/performance/test_contracts",
    REPO_ROOT / "tests/security/contracts",
    REPO_ROOT / "tests/unit/contracts",
    REPO_ROOT / "tests/unit/test_sys_contracts",
    REPO_ROOT / "packages/xian-compiler-core/tests/sources",
    WORKSPACE_ROOT / "xian-abci/tests/integration/contracts",
    WORKSPACE_ROOT / "xian-configs/contracts",
    WORKSPACE_ROOT / "xian-configs/templates",
    WORKSPACE_ROOT / "xian-contracts/contracts",
    WORKSPACE_ROOT / "xian-dex/src",
    WORKSPACE_ROOT / "xian-nft/contracts",
    WORKSPACE_ROOT / "xian-py/examples",
    WORKSPACE_ROOT / "xian-stable-protocol/contracts",
    WORKSPACE_ROOT / "xian-stack/workloads",
    WORKSPACE_ROOT / "xian-tg-bot/plg",
)

EXCLUDED_PARTS = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "site-packages",
        "target",
    }
)


@dataclass(frozen=True, slots=True)
class CompileResult:
    ok: bool
    artifact: dict[str, Any] | None = None
    error_type: str | None = None
    error_message: str | None = None


def _is_contract_source(path: Path) -> bool:
    name = path.name
    return name.endswith(".s.py") or (name.startswith("con_") and name.endswith(".py"))


def _is_excluded(path: Path) -> bool:
    return bool(EXCLUDED_PARTS.intersection(path.parts))


def discover_contract_sources(paths: list[Path]) -> list[Path]:
    discovered: list[Path] = []
    seen: set[Path] = set()
    for root in paths:
        root = root.resolve()
        if not root.exists() or _is_excluded(root):
            continue
        candidates = [root] if root.is_file() else sorted(root.rglob("*.py"))
        for candidate in candidates:
            if _is_excluded(candidate) or not _is_contract_source(candidate):
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            discovered.append(candidate)
    return discovered


def compile_source(*, module_name: str, source: str, vm_profile: str) -> CompileResult:
    try:
        artifact = xian_compiler_core.compile_contract_artifact(
            module_name, source, vm_profile=vm_profile
        )
    except xian_compiler_core.CompilerError as exc:
        return CompileResult(ok=False, error_type=type(exc).__name__, error_message=str(exc))
    return CompileResult(ok=True, artifact=artifact)


# The input hash differs by design: the second compile reads the canonical source.
_RECOMPILED_FIELDS = ("format", "module_name", "vm_profile", "source", "vm_ir_json")


def recompile_mismatches(artifact: dict[str, Any], recompiled: dict[str, Any]) -> list[str]:
    mismatches = [field for field in _RECOMPILED_FIELDS if artifact[field] != recompiled[field]]
    for field in ("source_sha256", "vm_ir_sha256"):
        if artifact["hashes"][field] != recompiled["hashes"][field]:
            mismatches.append(f"hashes.{field}")
    return mismatches


def audit_compile(*, module_name: str, source: str, vm_profile: str) -> dict[str, Any]:
    first = compile_source(module_name=module_name, source=source, vm_profile=vm_profile)
    if not first.ok:
        return {"status": "rejected", "error_type": first.error_type}
    assert first.artifact is not None
    second = compile_source(
        module_name=module_name, source=first.artifact["source"], vm_profile=vm_profile
    )
    if not second.ok:
        return {
            "status": "mismatch",
            "mismatches": ["canonical source rejected"],
            "error_message": second.error_message,
        }
    assert second.artifact is not None
    mismatches = recompile_mismatches(first.artifact, second.artifact)
    if mismatches:
        return {"status": "mismatch", "mismatches": mismatches}
    return {"status": "matched"}


def relative_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(WORKSPACE_ROOT))
    except ValueError:
        return str(path)


def audit_source(path: Path, *, vm_profile: str) -> dict[str, Any]:
    module_name = infer_module_name(path)
    record = audit_compile(
        module_name=module_name,
        source=path.read_text(encoding="utf-8"),
        vm_profile=vm_profile,
    )
    return {"path": relative_path(path), "module_name": module_name, **record}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check that corpus contracts recompile from their canonical source.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="contract source files or directories to audit",
    )
    parser.add_argument(
        "--profile",
        default=XIAN_VM_V2_PROFILE,
        help="VM profile to compile for",
    )
    parser.add_argument(
        "--fail-on-mismatch",
        action="store_true",
        help="exit with status 1 if any mismatch is found",
    )
    parser.add_argument(
        "--show-all",
        action="store_true",
        help="include matched records in output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    roots = args.paths or list(DEFAULT_ROOTS)
    source_paths = discover_contract_sources(roots)

    records: list[dict[str, Any]] = []
    for source_path in source_paths:
        records.append(
            audit_source(
                source_path,
                vm_profile=args.profile,
            )
        )

    mismatches = [record for record in records if record["status"] == "mismatch"]
    rejected = [record for record in records if record["status"] == "rejected"]
    output_records = records if args.show_all else mismatches + rejected

    print(
        json.dumps(
            {
                "schema": "xian.canonical_recompile.v1",
                "profile": args.profile,
                "sources": len(source_paths),
                "comparisons": len(records),
                "matched": sum(1 for record in records if record["status"] == "matched"),
                "rejected": len(rejected),
                "mismatches": len(mismatches),
                "records": output_records,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if args.fail_on_mismatch and mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
