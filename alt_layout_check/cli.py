import json
import sys
from typing import Any, Dict, List, Optional, Tuple

from . import rules
from .checks import Inputs, notes, run_checks
from .model import render, show
from .tables import Table, read_table

HEX = "0123456789abcdefABCDEF"


def fail(line: str) -> int:
    sys.stderr.write(line + chr(10))
    return 2


def read(path: str) -> Optional[bytes]:
    try:
        if path == "-":
            return sys.stdin.buffer.read(rules.MAX_BYTES + 1)
        with open(path, "rb") as fh:
            return fh.read(rules.MAX_BYTES + 1)
    except OSError:
        return None


def no_constant(name: str) -> Any:
    raise ValueError("the constant %s is not allowed" % name)


def hex_bytes(value: Any, what: str) -> bytes:
    if not isinstance(value, str) or len(value) % 2 or any(c not in HEX for c in value):
        raise ValueError("%s must be a string of hex digit pairs" % what)
    return bytes.fromhex(value)


def whole(value: Any, what: str, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < low or value > high:
        raise ValueError("%s must be a whole number from %d to %d" % (what, low, high))
    return value


def parse_input(blob: bytes) -> Tuple[Optional[Inputs], str]:
    try:
        doc = json.loads(blob.decode("utf-8"), parse_constant=no_constant)
        if not isinstance(doc, dict):
            raise ValueError("the top level must be an object")
        for key in doc:
            if key not in rules.KEYS:
                raise ValueError("unknown key %s" % show(str(key)))
        if "tx_hex" not in doc:
            raise ValueError("tx_hex is required")
        tx = hex_bytes(doc["tx_hex"], "tx_hex")
        raw_tables = doc.get("tables", [])
        if not isinstance(raw_tables, list):
            raise ValueError("tables must be a list")
        tables: List[Table] = []
        found = []
        for i, entry in enumerate(raw_tables):
            if not isinstance(entry, dict) or sorted(entry.keys()) != ["data_hex", "key"]:
                raise ValueError("tables[%d] must be an object with key and data_hex" % i)
            key = hex_bytes(entry["key"], "tables[%d].key" % i)
            if len(key) != 32:
                raise ValueError("tables[%d].key must be 64 hex characters" % i)
            if any(t.key == key for t in tables):
                raise ValueError("tables[%d].key repeats an earlier table" % i)
            table, problems = read_table(key, hex_bytes(entry["data_hex"], "tables[%d].data_hex" % i))
            tables.append(table)
            found.extend(problems)
        current = doc.get("current_slot")
        if "current_slot" in doc:
            current = whole(current, "current_slot", 0, rules.U64_MAX)
        hashes = doc.get("slot_hashes")
        if "slot_hashes" in doc:
            if not isinstance(hashes, list):
                raise ValueError("slot_hashes must be a list")
            hashes = [whole(h, "slot_hashes entries", 0, rules.U64_MAX) for h in hashes]
        limit = whole(doc.get("lock_limit", rules.DEFAULT_LOCK_LIMIT), "lock_limit", 1, 1000000)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        return None, "the file is not UTF-8 text" if isinstance(exc, UnicodeDecodeError) else str(exc)
    return Inputs(tx, tables, found, current, hashes, limit), ""


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] == "" or (argv[0].startswith("-") and argv[0] != "-"):
        return fail(rules.USAGE)
    blob = read(argv[0])
    if blob is None:
        return fail("error: %s: cannot read the file" % show(argv[0]))
    if len(blob) > rules.MAX_BYTES:
        return fail("error: %s: the file is too large (limit is %d bytes)" % (show(argv[0]), rules.MAX_BYTES))
    inp, problem = parse_input(blob)
    if inp is None:
        return fail("error: %s: %s" % (show(argv[0]), problem))
    found = run_checks(inp)
    sys.stdout.write(render(found, notes(inp), rules.ID_ORDER))
    return 1 if any(f.severity == "error" for f in found) else 0


def main_cli() -> int:
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
