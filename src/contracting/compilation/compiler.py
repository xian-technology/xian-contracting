"""Source normalization and IR compilation, by the Rust compiler core.

``xian_compiler_core`` compiles every profile: ``xian_vm_v2`` (current chains)
and ``xian_vm_v1`` (archival tooling). It always lints; a refused source
raises ``xian_compiler_core.CompilerError``.
"""

import json

import xian_compiler_core

from contracting.compilation.vm import XIAN_VM_V2_PROFILE, VmCompatibilityChecker


class ContractingCompiler:
    def __init__(self, module_name="__main__"):
        self.module_name = module_name

    def normalize_source(self, source: str, vm_profile: str | None = XIAN_VM_V2_PROFILE) -> str:
        return xian_compiler_core.normalize_source(
            self.module_name, source, vm_profile=vm_profile or XIAN_VM_V2_PROFILE
        )

    def parse_to_code(self, source, vm_profile: str | None = XIAN_VM_V2_PROFILE):
        """Return normalized authored source; native execution consumes IR."""
        return self.normalize_source(source, vm_profile=vm_profile)

    def check_vm_compatibility(self, source: str, profile: str = XIAN_VM_V2_PROFILE):
        return VmCompatibilityChecker().check(source, profile=profile)

    def lower_to_ir(self, source: str, vm_profile: str | None = XIAN_VM_V2_PROFILE):
        return json.loads(
            xian_compiler_core.lower_source_to_ir_json(
                self.module_name, source, vm_profile=vm_profile or XIAN_VM_V2_PROFILE
            )
        )

    def lower_to_ir_json(
        self,
        source: str,
        vm_profile: str | None = XIAN_VM_V2_PROFILE,
        *,
        indent: int | None = 2,
        sort_keys: bool = True,
    ) -> str:
        return json.dumps(
            self.lower_to_ir(source, vm_profile=vm_profile),
            indent=indent,
            sort_keys=sort_keys,
        )
