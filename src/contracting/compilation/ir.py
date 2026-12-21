"""The contract host-binding catalog: what a contract may call on the host.

compiler-core owns it (``xian_compiler_core.describe_vm_host_surface``); this
module only reads it.
"""

from __future__ import annotations

import xian_compiler_core

_SURFACE = xian_compiler_core.describe_vm_host_surface()

XIAN_VM_HOST_CATALOG_V1 = _SURFACE["catalog_version"]
HOST_BINDINGS = tuple(_SURFACE["bindings"])
