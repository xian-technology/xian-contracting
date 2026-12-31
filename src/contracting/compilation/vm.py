"""VM-profile compatibility checks for Xian contracts."""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import xian_compiler_core
from xian_compiler_core import (
    DEFAULT_VM_PROFILE,
    SUPPORTED_VM_PROFILES,
)
from xian_compiler_core import (  # re-exports
    XIAN_VM_V1_PROFILE as XIAN_VM_V1_PROFILE,
)
from xian_compiler_core import (
    XIAN_VM_V2_PROFILE as XIAN_VM_V2_PROFILE,
)

_TRACKED_CALL_FEATURES = {
    "all",
    "any",
    "dict",
    "len",
    "list",
    "map",
    "max",
    "min",
    "range",
    "reversed",
    "sorted",
    "sum",
    "filter",
    "set",
    "frozenset",
    "zip",
}
_DISALLOWED_CALLS: set[str] = set()
XIAN_VM_V1_TRACKED_CALL_FEATURES = frozenset(_TRACKED_CALL_FEATURES)
XIAN_VM_V1_DISALLOWED_CALLS = frozenset(_DISALLOWED_CALLS)
XIAN_VM_V1_RESTRICTED_SYNTAX = frozenset()


@dataclass(frozen=True, slots=True)
class LintError:
    """One compiler-core error diagnostic; ``code`` is its short code (``E005``)."""

    code: str
    message: str
    line: int
    col: int
    end_line: int
    end_col: int

    def __str__(self) -> str:
        return f"{self.line}:{self.col}: {self.code} {self.message}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "line": self.line,
            "col": self.col,
            "end_line": self.end_line,
            "end_col": self.end_col,
        }


@dataclass(frozen=True, slots=True)
class VmCompatibilityReport:
    profile: str
    errors: tuple[LintError, ...]
    feature_counts: dict[str, int]

    @property
    def compatible(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "compatible": self.compatible,
            "errors": [error.to_dict() for error in self.errors],
            "feature_counts": dict(self.feature_counts),
        }


class _FeatureCounter(ast.NodeVisitor):
    """Counts the language features a contract uses (audit tooling only)."""

    def __init__(self) -> None:
        self.feature_counts: Counter[str] = Counter()

    def visit_While(self, node: ast.While) -> None:
        self.feature_counts["while_loops"] += 1
        self.generic_visit(node)

    def visit_Raise(self, node: ast.Raise) -> None:
        self.feature_counts["raise_statements"] += 1
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        bitwise_names = {
            ast.BitAnd: "bitand_ops",
            ast.BitOr: "bitor_ops",
            ast.BitXor: "bitxor_ops",
            ast.LShift: "lshift_ops",
            ast.RShift: "rshift_ops",
        }
        for operator_type, feature_name in bitwise_names.items():
            if isinstance(node.op, operator_type):
                self.feature_counts[feature_name] += 1
                break
        self.generic_visit(node)

    def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
        if isinstance(node.op, ast.Invert):
            self.feature_counts["invert_ops"] += 1
        self.generic_visit(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self.feature_counts["list_comprehensions"] += 1
        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self.feature_counts["dict_comprehensions"] += 1
        self.generic_visit(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self.feature_counts["set_comprehensions"] += 1
        self.generic_visit(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self.feature_counts["generator_expressions"] += 1
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        self.feature_counts["list_literals"] += 1
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        self.feature_counts["dict_literals"] += 1
        self.generic_visit(node)

    def visit_Set(self, node: ast.Set) -> None:
        self.feature_counts["set_literals"] += 1
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name):
            name = node.func.id
            if name in _TRACKED_CALL_FEATURES:
                self.feature_counts[f"{name}_calls"] += 1
        if any(keyword.arg is None for keyword in node.keywords):
            self.feature_counts["keyword_unpack_calls"] += 1
        self.generic_visit(node)


def _diagnostic_error(diagnostic: dict[str, Any]) -> LintError:
    span = diagnostic.get("range") or {}
    return LintError(
        code=diagnostic["code"].split(".")[-1],
        message=diagnostic["message"],
        line=span.get("start_line", 1),
        col=span.get("start_column", 0),
        end_line=span.get("end_line", 1),
        end_col=span.get("end_column", 0),
    )


def _feature_tree(source: str, profile: str) -> ast.Module:
    try:
        return ast.parse(source)
    except SyntaxError:
        # Already accepted by the compiler. Its normalized text omits a leading
        # byte order mark and escapes literal nulls that ast.parse cannot read.
        normalized = xian_compiler_core.normalize_source("__main__", source, vm_profile=profile)
        return ast.parse(normalized)


class VmCompatibilityChecker:
    """compiler-core's verdict on a source for a VM profile, with feature counts."""

    def check(self, source: str, *, profile: str = DEFAULT_VM_PROFILE) -> VmCompatibilityReport:
        if profile not in SUPPORTED_VM_PROFILES:
            raise ValueError(f"vm profile must be one of {sorted(SUPPORTED_VM_PROFILES)}")
        if not isinstance(source, str):
            raise ValueError("VM compatibility checking requires original source text")
        errors = tuple(
            _diagnostic_error(diagnostic)
            # "__main__" is no contract name, so no import counts as a self-import.
            for diagnostic in xian_compiler_core.diagnose_contract(
                "__main__", source, vm_profile=profile
            )
            if diagnostic["severity"] == "error"
        )
        counter = _FeatureCounter()
        if not errors:
            counter.visit(_feature_tree(source, profile))
        return VmCompatibilityReport(profile, errors, dict(counter.feature_counts))


def iter_contract_sources(paths: list[Path]) -> list[Path]:
    discovered: list[Path] = []
    for path in paths:
        if path.is_file():
            if _is_contract_source(path):
                discovered.append(path)
            continue
        for candidate in sorted(path.rglob("*.py")):
            if _is_contract_source(candidate):
                discovered.append(candidate)
    return discovered


def _is_contract_source(path: Path) -> bool:
    name = path.name
    return name.endswith(".s.py") or (name.startswith("con_") and name.endswith(".py"))
