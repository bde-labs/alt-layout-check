MAX_BYTES = 1000000
USAGE = "error: expected one argument: JSON_FILE or -"
MAX_TX = 1232
MAX_KEYS = 256
TABLE_META = 56
MAX_ADDRESSES = 256
DEFAULT_LOCK_LIMIT = 64
U64_MAX = 18446744073709551615
SLOT_HASHES_MAX = 512
V0_PREFIX = 128
ID_ORDER = (
    "bad-short-vec", "bad-length", "not-v0", "unknown-version", "too-large", "sanitize",
    "table-size", "table-state", "table-meta", "table-missing", "table-deactivated",
    "table-deactivating", "same-slot-extend", "index-out-of-range", "too-many-locks", "duplicate-key",
)
KEYS = ("tx_hex", "tables", "current_slot", "slot_hashes", "lock_limit")
