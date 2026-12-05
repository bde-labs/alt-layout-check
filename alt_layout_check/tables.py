from typing import List, NamedTuple, Optional, Tuple

from . import rules
from .model import Finding, short


class Table(NamedTuple):
    key: bytes
    usable: bool
    addresses: List[bytes]
    deactivation: int
    last_extended: int
    start_index: int


def read_table(key: bytes, data: bytes) -> Tuple[Table, List[Finding]]:
    where = "table %s" % short(key)
    found: List[Finding] = []
    if len(data) < rules.TABLE_META:
        found.append(Finding("table-size", "error", "%s: %d bytes is shorter than the %d byte header" % (where, len(data), rules.TABLE_META)))
        return Table(key, False, [], rules.U64_MAX, 0, 0), found
    usable = True
    body = len(data) - rules.TABLE_META
    if body % 32:
        usable = False
        found.append(Finding("table-size", "error", "%s: the address area of %d bytes is not a multiple of 32" % (where, body)))
    addresses = [data[rules.TABLE_META + 32 * i:rules.TABLE_META + 32 * i + 32] for i in range(body // 32)]
    if len(addresses) > rules.MAX_ADDRESSES:
        usable = False
        found.append(Finding("table-size", "error", "%s: %d addresses, the limit is %d" % (where, len(addresses), rules.MAX_ADDRESSES)))
    tag = int.from_bytes(data[0:4], "little")
    if tag != 1:
        usable = False
        found.append(Finding("table-state", "error", "%s: the state tag is %d, an initialized lookup table is 1" % (where, tag)))
    start = data[20]
    if data[21] > 1:
        found.append(Finding("table-meta", "error", "%s: the authority option byte is %d, it must be 0 or 1" % (where, data[21])))
    if start > len(addresses):
        found.append(Finding("table-meta", "error", "%s: last_extended_slot_start_index %d is more than the %d addresses" % (where, start, len(addresses))))
    deactivation = int.from_bytes(data[4:12], "little")
    last = int.from_bytes(data[12:20], "little")
    return Table(key, usable, addresses, deactivation, last, start), found


def status(table: Table, current: int, hashes: Optional[List[int]]) -> Tuple[str, int]:
    if table.deactivation == rules.U64_MAX:
        return "active", 0
    if table.deactivation == current:
        return "deactivating", rules.SLOT_HASHES_MAX + 1
    if hashes is None:
        return "unknown", 0
    if table.deactivation in hashes:
        return "deactivating", rules.SLOT_HASHES_MAX - hashes.index(table.deactivation)
    return "deactivated", 0


def active_count(table: Table, current: Optional[int]) -> int:
    total = len(table.addresses)
    if current is None or current > table.last_extended:
        return total
    return min(table.start_index, total)
