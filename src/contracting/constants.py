from pathlib import Path

DELIMITER = ":"
INDEX_SEPARATOR = "."

EXPORT_DECORATOR_STRING = "export"
INIT_DECORATOR_STRING = "construct"
VALID_DECORATORS = {EXPORT_DECORATOR_STRING, INIT_DECORATOR_STRING}

ORM_CLASS_NAMES = {
    "Variable",
    "Hash",
    "ForeignVariable",
    "ForeignHash",
    "LogEvent",
}

MAX_HASH_DIMENSIONS = 16

MAX_SEQUENCE_LENGTH = 1024 * 128
MAX_BINARY_ALLOCATION_BYTES = 1024 * 128
MAX_INTEGER_BITS = MAX_BINARY_ALLOCATION_BYTES * 8
MAX_INT_STRING_CHARS = 8192
MAX_MODULAR_POW_EXPONENT_BITS = 8192
# Raw chi of a deployment, charged before the source is compiled (V2,
# xian-vm-core block_host::deploy): the bounded IR work plus parsing per byte.
DEPLOYMENT_BASE_COST = 15_000_000
DEPLOYMENT_COST_PER_SOURCE_BYTE = 100

# Default budget of a local call. Node fee policies cap a transaction at
# 200,000 chi or less; the largest measured real deployment (a 37 KB contract)
# uses about 36,000 chi (15,000 of it charged before compiling) and a token
# transfer about 250 chi.
DEFAULT_CHI = 100_000
TRANSACTION_BASE_CHI = 5

STORAGE_HOME = Path().home().joinpath(".xian/xian")
