from typing import Dict, List, NamedTuple, Optional

from . import rules
from .model import Finding, short
from .tables import Table, active_count, status
from .wire import Message, parse_tx


class Inputs(NamedTuple):
    tx: bytes
    tables: List[Table]
    table_findings: List[Finding]
    current_slot: Optional[int]
    slot_hashes: Optional[List[int]]
    lock_limit: int


def err(check: str, message: str) -> Finding:
    return Finding(check, "error", message)


def sanitize(msg: Message) -> List[Finding]:
    found: List[Finding] = []
    sigs, ro_signed, ro_unsigned = msg.header
    n_static = len(msg.keys)
    loaded = sum(len(lk.writable) + len(lk.readonly) for lk in msg.lookups)
    total = n_static + loaded
    if sigs + ro_unsigned > n_static:
        found.append(err("sanitize", "required signatures %d plus read-only unsigned accounts %d exceed the %d static keys" % (sigs, ro_unsigned, n_static)))
    if ro_signed >= sigs:
        found.append(err("sanitize", "read-only signed accounts %d must be fewer than required signatures %d, so the fee payer is writable" % (ro_signed, sigs)))
    for i, lk in enumerate(msg.lookups):
        if not lk.writable and not lk.readonly:
            found.append(err("sanitize", "lookup %d loads no indexes" % i))
    if n_static == 0:
        found.append(err("sanitize", "the message has no static account keys"))
    if total > rules.MAX_KEYS:
        found.append(err("sanitize", "%d static and loaded keys are more than %d" % (total, rules.MAX_KEYS)))
    for j, ins in enumerate(msg.instructions):
        if ins.program == 0:
            found.append(err("sanitize", "instruction %d: the program index is 0, the fee payer" % j))
        elif ins.program >= n_static:
            found.append(err("sanitize", "instruction %d: program index %d is not one of the %d static keys" % (j, ins.program, n_static)))
        for a in ins.accounts:
            if a > total - 1:
                found.append(err("sanitize", "instruction %d: account index %d is past the last of %d keys" % (j, a, total)))
    if msg.sig_count != sigs:
        found.append(err("sanitize", "the wire prefix has %d signatures but num_required_signatures is %d" % (msg.sig_count, sigs)))
    return found


def resolve(msg: Message, inp: Inputs) -> List[Finding]:
    found: List[Finding] = []
    by_key: Dict[bytes, Table] = {t.key: t for t in inp.tables}
    writable_keys: List[Optional[bytes]] = []
    readonly_keys: List[Optional[bytes]] = []
    for i, lk in enumerate(msg.lookups):
        table = by_key.get(lk.key)
        if table is None:
            found.append(err("table-missing", "lookup %d: no table with key %s was given" % (i, short(lk.key))))
            writable_keys.extend([None] * len(lk.writable))
            readonly_keys.extend([None] * len(lk.readonly))
            continue
        name = short(table.key)
        if table.usable and inp.current_slot is not None:
            state, remaining = status(table, inp.current_slot, inp.slot_hashes)
            if state == "deactivated":
                found.append(err("table-deactivated", "lookup %d: table %s was deactivated at slot %d, which is no longer in slot_hashes (the runtime reports it as not found)" % (i, name, table.deactivation)))
            elif state == "deactivating":
                found.append(Finding("table-deactivating", "warning", "lookup %d: table %s is deactivating (deactivation slot %d, %d blocks remain)" % (i, name, table.deactivation, remaining)))
        total = len(table.addresses)
        active = active_count(table, inp.current_slot)
        for label, indexes, out in (("writable", lk.writable, writable_keys), ("read-only", lk.readonly, readonly_keys)):
            for idx in indexes:
                out.append(table.addresses[idx] if idx < total and table.usable else None)
                if not table.usable:
                    continue
                if idx >= total:
                    found.append(err("index-out-of-range", "lookup %d: %s index %d is past the end of table %s, which has %d addresses" % (i, label, idx, name, total)))
                elif idx >= active:
                    found.append(err("same-slot-extend", "lookup %d: %s index %d of table %s was added in slot %d and is not usable until a later slot (%d addresses are active)" % (i, label, idx, name, table.last_extended, active)))
    keys: List[Optional[bytes]] = list(msg.keys) + writable_keys + readonly_keys
    if len(keys) > inp.lock_limit:
        found.append(err("too-many-locks", "%d keys are more than the lock limit of %d" % (len(keys), inp.lock_limit)))
    seen: Dict[bytes, List[int]] = {}
    for pos, key in enumerate(keys):
        if key is not None:
            seen.setdefault(key, []).append(pos)
    for key, spots in seen.items():
        if len(spots) > 1:
            found.append(err("duplicate-key", "key %s appears at positions %s" % (short(key), ", ".join(str(s) for s in spots))))
    return found


def run_checks(inp: Inputs) -> List[Finding]:
    msg, found = parse_tx(inp.tx)
    found = list(found)
    if msg is not None:
        found.extend(sanitize(msg))
    found.extend(inp.table_findings)
    if msg is not None:
        found.extend(resolve(msg, inp))
    return found


def notes(inp: Inputs) -> List[str]:
    out: List[str] = []
    if inp.current_slot is None:
        out.append("skipped: slot rules (same-slot-extend and table status), because current_slot is absent")
    elif inp.slot_hashes is None:
        out.append("skipped: deactivation status of tables not deactivated in current_slot, because slot_hashes is absent")
    out.append("lock_limit: %d" % inp.lock_limit)
    return out
