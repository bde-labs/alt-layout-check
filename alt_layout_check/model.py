from typing import Dict, List, NamedTuple


class Finding(NamedTuple):
    check: str
    severity: str
    message: str


def show(text: str, limit: int = 40) -> str:
    out = "".join(c if " " <= c <= "~" else "?" for c in text)
    if out == "":
        return "(empty)"
    return out if len(out) <= limit else out[:limit] + "..."


def short(key: bytes) -> str:
    return key.hex()[:8]


def render(found: List[Finding], notes: List[str], order: tuple) -> str:
    lines = ["%s %s: %s" % (f.check, f.severity, f.message) for f in found]
    errors = len([f for f in found if f.severity == "error"])
    counts: Dict[str, int] = {}
    for f in found:
        counts[f.check] = counts.get(f.check, 0) + 1
    detail = ", ".join("%s %d" % (c, counts[c]) for c in order if c in counts)
    lines.append("findings: %d errors, %d warnings%s" % (errors, len(found) - errors, " (" + detail + ")" if detail else ""))
    lines.extend(notes)
    return chr(10).join(lines) + chr(10)
