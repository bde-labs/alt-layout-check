from typing import List, NamedTuple, Optional, Tuple

from . import rules
from .model import Finding


class WireError(Exception):
    def __init__(self, check: str, message: str) -> None:
        Exception.__init__(self, message)
        self.check = check
        self.message = message


class Instruction(NamedTuple):
    program: int
    accounts: List[int]
    data_len: int


class Lookup(NamedTuple):
    key: bytes
    writable: List[int]
    readonly: List[int]


class Message(NamedTuple):
    sig_count: int
    header: Tuple[int, int, int]
    keys: List[bytes]
    instructions: List[Instruction]
    lookups: List[Lookup]


class Cursor:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, count: int, what: str) -> bytes:
        if self.pos + count > len(self.data):
            raise WireError("bad-length", "truncated: %s needs %d bytes at offset %d but only %d are left" % (what, count, self.pos, len(self.data) - self.pos))
        self.pos += count
        return self.data[self.pos - count:self.pos]

    def byte(self, what: str) -> int:
        return self.take(1, what)[0]

    def short_vec(self, what: str) -> int:
        value = 0
        for i in range(3):
            b = self.byte(what + " length")
            if i == 2 and b & 252:
                raise WireError("bad-short-vec", "%s length: the third byte 0x%02x may only use its two low bits" % (what, b))
            value |= (b & 127) << (7 * i)
            if b < 128:
                return value
        raise WireError("bad-short-vec", "%s length does not end in three bytes" % what)

    def index_list(self, what: str) -> List[int]:
        return list(self.take(self.short_vec(what), what))


def read_message(cur: Cursor, sig_count: int) -> Message:
    prefix = cur.byte("version prefix")
    if prefix < rules.V0_PREFIX:
        raise WireError("not-v0", "the message starts with 0x%02x, a legacy message (top bit clear); only v0 is checked" % prefix)
    if prefix != rules.V0_PREFIX:
        raise WireError("unknown-version", "the message starts with 0x%02x, an unknown version (v0 is 0x80)" % prefix)
    head = cur.take(3, "message header")
    count = cur.short_vec("static keys")
    keys = [cur.take(32, "static key %d" % i) for i in range(count)]
    cur.take(32, "blockhash")
    instructions = []
    for i in range(cur.short_vec("instructions")):
        program = cur.byte("instruction %d program index" % i)
        accounts = cur.index_list("instruction %d account indexes" % i)
        data_len = len(cur.take(cur.short_vec("instruction %d data" % i), "instruction %d data" % i))
        instructions.append(Instruction(program, accounts, data_len))
    lookups = []
    for i in range(cur.short_vec("lookups")):
        key = cur.take(32, "lookup %d table key" % i)
        writable = cur.index_list("lookup %d writable indexes" % i)
        readonly = cur.index_list("lookup %d read-only indexes" % i)
        lookups.append(Lookup(key, writable, readonly))
    return Message(sig_count, (head[0], head[1], head[2]), keys, instructions, lookups)


def parse_tx(data: bytes) -> Tuple[Optional[Message], List[Finding]]:
    found: List[Finding] = []
    message: Optional[Message] = None
    cur = Cursor(data)
    try:
        sigs = cur.short_vec("signatures")
        cur.take(64 * sigs, "%d signatures" % sigs)
        message = read_message(cur, sigs)
        if cur.pos != len(data):
            found.append(Finding("bad-length", "error", "%d trailing bytes after the last lookup" % (len(data) - cur.pos)))
    except WireError as exc:
        found.append(Finding(exc.check, "error", exc.message))
    if len(data) > rules.MAX_TX:
        found.append(Finding("too-large", "error", "the transaction is %d bytes, the limit is %d" % (len(data), rules.MAX_TX)))
    return message, found
