"""Contract artifacts, compiled by the Rust compiler core (xian_compiler_core).

Artifact assembly, hashing, normalization, the deploy compile pair and artifact
validation live in compiler-core and are shared with its WASM build; this
module delegates to it.
"""

from __future__ import annotations

from functools import lru_cache

import xian_compiler_core
from xian_compiler_core import CONTRACT_ARTIFACT_FORMAT_V1, DEFAULT_VM_PROFILE

__all__ = [
    "CONTRACT_ARTIFACT_FORMAT_V1",
    "build_contract_artifacts",
    "compile_contract_source",
    "diagnose_contract_source",
    "validate_contract_artifacts",
]


def diagnose_contract_source(
    *,
    module_name: str,
    source: str,
    vm_profile: str = DEFAULT_VM_PROFILE,
) -> list[dict[str, object]]:
    """Return authoritative Rust compiler diagnostics for contract source."""

    return xian_compiler_core.diagnose_contract(module_name, source, vm_profile=vm_profile)


def build_contract_artifacts(
    *,
    module_name: str,
    source: str,
    vm_profile: str = DEFAULT_VM_PROFILE,
) -> dict[str, object]:
    """Compile ``source`` into its deployment artifact."""
    return xian_compiler_core.compile_contract_artifact(module_name, source, vm_profile=vm_profile)


@lru_cache(maxsize=256)
def _compile_contract_source(module_name: str, source: str, vm_profile: str) -> tuple[str, str]:
    compiled = xian_compiler_core.compile_contract_source(
        module_name, source, vm_profile=vm_profile
    )
    return compiled["source"], compiled["vm_ir_json"]


def compile_contract_source(
    *,
    module_name: str,
    source: str,
    vm_profile: str = DEFAULT_VM_PROFILE,
) -> dict[str, str]:
    """Return the normalized source and canonical IR a node deploys for source."""

    if not isinstance(source, str) or source == "":
        raise ValueError("contract source must be a non-empty string.")

    canonical_source, vm_ir_json = _compile_contract_source(module_name, source, vm_profile)
    return {
        "source": canonical_source,
        "vm_ir_json": vm_ir_json,
    }


def validate_contract_artifacts(
    *,
    module_name: str,
    artifacts: dict[str, object],
    input_source: str | None = None,
    vm_profile: str = DEFAULT_VM_PROFILE,
) -> dict[str, str]:
    """Validate deployment artifacts; raises ``ValueError`` (``CompilerError``)."""

    if not isinstance(artifacts, dict):
        raise TypeError("deployment_artifacts must be a dictionary.")

    return xian_compiler_core.validate_contract_artifact(
        module_name,
        artifacts,
        input_source=input_source,
        vm_profile=vm_profile,
    )
