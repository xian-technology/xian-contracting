"""Inert contract-language bindings for compiler and surface tools.

The native VM implements these names. This is protocol metadata, not a Python
execution environment or a catalogue of retired host wrapper classes.
"""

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
    "crypto": {
        "exports": ["key_is_valid", "verify", "verify_account", "verify_ml_dsa_65"],
        "kind": "module",
    },
    "ctx": {"kind": "value"},
    "datetime": {
        "exports": ["DAYS", "HOURS", "MINUTES", "SECONDS", "WEEKS", "datetime", "timedelta"],
        "kind": "module",
    },
    "decimal": {"kind": "value"},
    "filter": {"kind": "value"},
    "format": {"kind": "value"},
    "frozenset": {"kind": "value"},
    "hashlib": {
        "exports": ["sha256", "sha256_hex", "sha256_text", "sha3", "sha3_hex", "sha3_text"],
        "kind": "module",
    },
    "importlib": {
        "exports": [
            "Func",
            "Var",
            "call",
            "code_hash",
            "contract_info",
            "enforce_interface",
            "exists",
            "has_export",
            "import_module",
            "owner_of",
        ],
        "kind": "module",
    },
    "indexed": {"kind": "value"},
    "int": {"kind": "value"},
    "map": {"kind": "value"},
    "pow": {"kind": "value"},
    "random": {
        "exports": [
            "choice",
            "choices",
            "getrandbits",
            "randint",
            "random",
            "randrange",
            "seed",
            "shuffle",
        ],
        "kind": "module",
    },
    "range": {"kind": "value"},
    "round": {"kind": "value"},
    "set": {"kind": "value"},
}
