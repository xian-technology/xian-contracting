"""Inert contract-language bindings for compiler and surface tools.

The native VM implements these names. This is protocol metadata, not a Python
execution environment or a catalogue of retired host wrapper classes. A host
module's exports are its members in compiler-core's host-binding catalog.
"""

from contracting.compilation.ir import HOST_BINDINGS


def _module(name: str) -> dict:
    """The host module ``name``: its direct members in the compiler-core catalog."""
    prefix = f"{name}."
    members = {
        spec["binding"][len(prefix) :]
        for spec in HOST_BINDINGS
        if spec["binding"].startswith(prefix)
    }
    return {"exports": sorted(member for member in members if "." not in member), "kind": "module"}


PUBLIC_ENV_SURFACE = {
    "Any": {"kind": "value"},
    "Contract": {"kind": "value"},
    "ForeignHash": {"kind": "value"},
    "ForeignVariable": {"kind": "value"},
    "Hash": {"kind": "value"},
    "LogEvent": {"kind": "value"},
    "Variable": {"kind": "value"},
    "bytearray": {"kind": "value"},
    "bytes": {"kind": "value"},
    "crypto": _module("crypto"),
    "ctx": {"kind": "value"},
    "datetime": _module("datetime"),
    "decimal": {"kind": "value"},
    "filter": {"kind": "value"},
    "format": {"kind": "value"},
    "frozenset": {"kind": "value"},
    "hashlib": _module("hashlib"),
    "importlib": _module("importlib"),
    "indexed": {"kind": "value"},
    "int": {"kind": "value"},
    "map": {"kind": "value"},
    "pow": {"kind": "value"},
    "random": _module("random"),
    "range": {"kind": "value"},
    "round": {"kind": "value"},
    "set": {"kind": "value"},
}
