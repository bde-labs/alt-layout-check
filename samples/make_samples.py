"""Builds the made-up Solana v0 transactions and lookup tables used by the samples and tests.

Usage: python3 -B samples/make_samples.py NAME > samples/NAME.json
Every key, address, signature and blockhash is a repeated byte. Nothing here is real.
"""
import json
import sys
from typing import Any, Dict, List, Optional, Tuple

U64_MAX = 18446744073709551615
TABLE_KEY = bytes([192]) * 32
STATIC = [bytes([17]) * 32, bytes([34]) * 32, bytes([51]) * 32]
ADDRESSES = [bytes([65 + i]) * 32 for i in range(6)]
Ins = Tuple[int, List[int], int]
Lk = Tuple[bytes, List[int], List[int]]
DEFAULT_INS: List[Ins] = [(2, [0, 1, 3, 4, 5], 4), (2, [0, 1, 6, 7], 9)]
DEFAULT_LK: List[Lk] = [(TABLE_KEY, [0, 1], [2, 3, 4])]


def short_vec(n: int) -> bytes:
    out = bytearray()
    while n > 127:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def message(prefix: int = 128, header: Tuple[int, int, int] = (1, 0, 1), keys: Optional[List[bytes]] = None, instructions: Optional[List[Ins]] = None, lookups: Optional[List[Lk]] = None) -> bytes:
    keys = STATIC if keys is None else keys
    instructions = DEFAULT_INS if instructions is None else instructions
    lookups = DEFAULT_LK if lookups is None else lookups
    out = bytearray([prefix]) + bytes(header) + short_vec(len(keys)) + b"".join(keys) + bytes([153]) * 32 + short_vec(len(instructions))
    for program, accounts, data_len in instructions:
        out += bytes([program]) + short_vec(len(accounts)) + bytes(accounts) + short_vec(data_len) + bytes([7]) * data_len
    out += short_vec(len(lookups))
    for key, writable, readonly in lookups:
        out += key + short_vec(len(writable)) + bytes(writable) + short_vec(len(readonly)) + bytes(readonly)
    return bytes(out)


def tx(msg: Optional[bytes] = None, sigs: int = 1) -> bytes:
    return short_vec(sigs) + bytes([238]) * 64 * sigs + (message() if msg is None else msg)


def table(addresses: Optional[List[bytes]] = None, tag: int = 1, deactivation: int = U64_MAX, last_extended: int = 50, start: int = 3, authority: int = 1) -> bytes:
    addresses = ADDRESSES if addresses is None else addresses
    head = tag.to_bytes(4, "little") + deactivation.to_bytes(8, "little") + last_extended.to_bytes(8, "little") + bytes([start, authority]) + bytes([221]) * 32 + bytes(2)
    return head + b"".join(addresses)


def document(wire: bytes, tables: Optional[List[bytes]] = None, key: bytes = TABLE_KEY, current_slot: Optional[int] = 100, slot_hashes: Optional[List[int]] = None, lock_limit: Optional[int] = None) -> Dict[str, Any]:
    doc: Dict[str, Any] = {"tx_hex": wire.hex()}
    doc["tables"] = [{"key": key.hex(), "data_hex": (table() if tables is None else tables[0]).hex()}] if tables != [] else []
    if current_slot is not None:
        doc["current_slot"] = current_slot
        doc["slot_hashes"] = [99, 98, 97] if slot_hashes is None else slot_hashes
    if lock_limit is not None:
        doc["lock_limit"] = lock_limit
    return doc


def many(count: int) -> List[bytes]:
    return [bytes([i % 256, i // 256]) + bytes([9]) * 30 for i in range(count)]


def build(name: str) -> Dict[str, Any]:
    big = [(2, [0, 1, 3, 4, 5], 4), (2, [0, 1, 6, 7], 1000)]
    over = [(2, [0], 1)]
    cases: Dict[str, Dict[str, Any]] = {
        "valid": document(tx()),
        "no_slots": document(tx(), current_slot=None),
        "legacy": document(tx(message(prefix=1))),
        "unknown_version": document(tx(message(prefix=129))),
        "bad_short_vec": document(bytes([1]) + bytes([238]) * 64 + bytes([128, 1, 0, 1, 128, 128, 4])),
        "truncated": document(tx()[:-5]),
        "trailing": document(tx() + bytes([0, 0, 0])),
        "too_large": document(tx(message(instructions=big))),
        "program_zero": document(tx(message(instructions=[(0, [0, 1], 4), DEFAULT_INS[1]]))),
        "program_loaded": document(tx(message(instructions=[(3, [0, 1], 4), DEFAULT_INS[1]]))),
        "account_past_end": document(tx(message(instructions=[(2, [0, 1, 8], 4), DEFAULT_INS[1]]))),
        "keys_257": document(tx(message(instructions=over, lookups=[(TABLE_KEY, list(range(100)), list(range(100, 254)))])), tables=[table(addresses=many(256), start=0)]),
        "empty_lookup": document(tx(message(instructions=over, lookups=[(TABLE_KEY, [], [])]))),
        "table_55": document(tx(), tables=[table()[:55]]),
        "table_misaligned": document(tx(), tables=[table() + bytes([1, 2, 3])]),
        "table_tag0": document(tx(), tables=[table(tag=0)]),
        "table_missing": document(tx(), key=bytes([193]) * 32),
        "index_past_table": document(tx(message(lookups=[(TABLE_KEY, [0, 1], [2, 3, 6])]))),
        "same_slot": document(tx(), tables=[table(last_extended=100, start=4)]),
        "deactivated": document(tx(), tables=[table(deactivation=40)]),
        "deactivating": document(tx(), tables=[table(deactivation=98)]),
        "duplicate_key": document(tx(), tables=[table(addresses=[STATIC[1]] + ADDRESSES[1:])]),
        "locks_65": document(tx(message(instructions=over, lookups=[(TABLE_KEY, list(range(31)), list(range(31, 62)))])), tables=[table(addresses=many(64), start=0)]),
    }
    return cases[name]


NAMES = ("valid", "no_slots", "legacy", "unknown_version", "bad_short_vec", "truncated", "trailing", "too_large", "program_zero", "program_loaded", "account_past_end", "keys_257", "empty_lookup", "table_55", "table_misaligned", "table_tag0", "table_missing", "index_past_table", "same_slot", "deactivated", "deactivating", "duplicate_key", "locks_65")


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] not in NAMES:
        sys.stderr.write("usage: make_samples.py " + "|".join(NAMES) + chr(10))
        return 2
    sys.stdout.write(json.dumps(build(argv[0]), indent=1) + chr(10))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
