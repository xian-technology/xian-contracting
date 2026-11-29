from pathlib import Path

RECURSION_LIMIT = 1024

DELIMITER = ":"
INDEX_SEPARATOR = "."

SUBMISSION_CONTRACT_NAME = "submission"
PRIVATE_METHOD_PREFIX = "__"
EXPORT_DECORATOR_STRING = "export"
INIT_DECORATOR_STRING = "construct"
INIT_FUNC_NAME = "__{}".format(PRIVATE_METHOD_PREFIX)
VALID_DECORATORS = {EXPORT_DECORATOR_STRING, INIT_DECORATOR_STRING}

ORM_CLASS_NAMES = {
    "Variable",
    "Hash",
    "ForeignVariable",
    "ForeignHash",
    "LogEvent",
}

MAX_HASH_DIMENSIONS = 16
MAX_KEY_SIZE = 1024

READ_COST_PER_BYTE = 1
WRITE_COST_PER_BYTE = 25
# Raw chi per byte `importlib.code_hash` hashes (V2), charged before hashing:
# the SHA3-256 rate of `hashlib.sha3` (xian-vm-core crypto_resources).
CODE_HASH_COST_PER_BYTE = 4
TRANSACTION_BYTES_COST_PER_BYTE = READ_COST_PER_BYTE
RETURN_VALUE_COST_PER_BYTE = READ_COST_PER_BYTE
MAX_SEQUENCE_LENGTH = 1024 * 128
MAX_BINARY_ALLOCATION_BYTES = 1024 * 128
MAX_INTEGER_BITS = MAX_BINARY_ALLOCATION_BYTES * 8
MAX_INT_STRING_CHARS = 8192
MAX_MODULAR_POW_EXPONENT_BITS = 8192
MAX_RETURN_VALUE_SIZE = 1024 * 128
MAX_CONTRACT_SUBMISSION_BYTES = 128 * 1024
# Raw chi of a deployment, charged before the source is compiled (V2,
# xian-vm-core block_host::deploy): the bounded IR work plus parsing per byte.
DEPLOYMENT_BASE_COST = 15_000_000
DEPLOYMENT_COST_PER_SOURCE_BYTE = 100

BLOCK_NUM_DEFAULT = -1
FILENAME_LEN_MAX = 255

# Default budget of a local call. Node fee policies cap a transaction at
# 200,000 chi or less; the largest measured real deployment (a 37 KB contract)
# uses about 36,000 chi (15,000 of it charged before compiling) and a token
# transfer about 250 chi.
DEFAULT_CHI = 100_000
TRANSACTION_BASE_CHI = 5

STORAGE_HOME = Path().home().joinpath(".cometbft/xian")
