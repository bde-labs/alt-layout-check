import contextlib
import io
import json
import os
import runpy
import sys
from typing import Any, Dict, List, Optional, Union

from alt_layout_check import rules
from alt_layout_check.cli import main
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = runpy.run_path(os.path.join(ROOT, "samples", "make_samples.py"))
TABLE_KEY = M["TABLE_KEY"]
STATIC = M["STATIC"]
ADDRESSES = M["ADDRESSES"]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


def run(argv: List[str], stdin: Optional[Union[str, bytes]] = None) -> List[Any]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        raw = stdin if isinstance(stdin, bytes) else stdin.encode("utf-8")
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def check(doc: Dict[str, Any]) -> List[Any]:
    return run(["-"], stdin=json.dumps(doc))


def lines(result: List[Any]) -> List[str]:
    return result[1].splitlines()


def doc_of(wire: bytes, **kw: Any) -> Dict[str, Any]:
    return M["document"](wire, **kw)


def with_message(**kw: Any) -> bytes:
    return M["tx"](M["message"](**kw))


def findings(result: List[Any]) -> List[str]:
    return [ln for ln in lines(result) if " error: " in ln or " warning: " in ln]


def bad_input(text: Union[str, bytes]) -> str:
    code, out, err = run(["-"], stdin=text)
    assert code == 2 and out == "", (code, out)
    assert err.startswith("error: -: "), err
    return err[len("error: -: "):].rstrip(chr(10))


class AltLayoutTests(unittest.TestCase):
    def test_valid_sample_is_267_bytes_and_passes(self) -> None:
        self.assertEqual(len(M["tx"]()), 267)
        code, out, err = run([sample("valid.json")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "findings: 0 errors, 0 warnings" + chr(10) + "lock_limit: 64" + chr(10))

    def test_no_slots_sample_notes_skipped_rules(self) -> None:
        code, out, err = run([sample("no_slots.json")])
        self.assertEqual(code, 0)
        self.assertIn("skipped: slot rules (same-slot-extend and table status), because current_slot is absent", out)

    def test_legacy_prefix_is_not_v0(self) -> None:
        result = run([sample("legacy.json")])
        self.assertEqual(result[0], 1)
        self.assertEqual(findings(result), ["not-v0 error: the message starts with 0x01, a legacy message (top bit clear); only v0 is checked"])

    def test_unknown_version_prefix(self) -> None:
        result = run([sample("unknown_version.json")])
        self.assertEqual(findings(result), ["unknown-version error: the message starts with 0x81, an unknown version (v0 is 0x80)"])
        self.assertEqual(result[0], 1)

    def test_third_short_vec_byte_0x04(self) -> None:
        result = run([sample("bad_short_vec.json")])
        self.assertEqual(findings(result), ["bad-short-vec error: static keys length: the third byte 0x04 may only use its two low bits"])
        self.assertIn("(bad-short-vec 1)", result[1])

    def test_truncated_message(self) -> None:
        result = run([sample("truncated.json")])
        self.assertEqual(findings(result), ["bad-length error: truncated: lookup 0 writable indexes needs 2 bytes at offset 261 but only 1 are left"])

    def test_trailing_bytes(self) -> None:
        result = run([sample("trailing.json")])
        self.assertEqual(findings(result), ["bad-length error: 3 trailing bytes after the last lookup"])

    def test_transaction_over_1232_bytes(self) -> None:
        result = run([sample("too_large.json")])
        self.assertEqual(findings(result), ["too-large error: the transaction is 1259 bytes, the limit is 1232"])
        for data_len, want in ((973, 1232), (974, 1233)):
            wire = with_message(instructions=[M["DEFAULT_INS"][0], (2, [0, 1, 6, 7], data_len)])
            self.assertEqual(len(wire), want)
            got = check(doc_of(wire))
            self.assertEqual(got[0], 0 if want == 1232 else 1)
            self.assertEqual(any("too-large" in ln for ln in lines(got)), want == 1233)

    def test_two_byte_short_vec_lengths_parse(self) -> None:
        wire = with_message(instructions=[(2, [0, 1, 3, 4, 5], 300), M["DEFAULT_INS"][1]])
        self.assertEqual(len(wire), 267 - 4 + 300 + 1)
        self.assertEqual(check(doc_of(wire))[0], 0)

    def test_program_index_zero(self) -> None:
        self.assertEqual(findings(run([sample("program_zero.json")])), ["sanitize error: instruction 0: the program index is 0, the fee payer"])

    def test_program_index_at_loaded_key(self) -> None:
        self.assertEqual(findings(run([sample("program_loaded.json")])), ["sanitize error: instruction 0: program index 3 is not one of the 3 static keys"])

    def test_account_index_one_past_end(self) -> None:
        self.assertEqual(findings(run([sample("account_past_end.json")])), ["sanitize error: instruction 0: account index 8 is past the last of 8 keys"])

    def test_257_total_keys(self) -> None:
        result = run([sample("keys_257.json")])
        self.assertEqual(findings(result), ["sanitize error: 257 static and loaded keys are more than 256", "too-many-locks error: 257 keys are more than the lock limit of 64"])
        self.assertIn("(sanitize 1, too-many-locks 1)", result[1])

    def test_empty_lookup(self) -> None:
        self.assertEqual(findings(run([sample("empty_lookup.json")])), ["sanitize error: lookup 0 loads no indexes"])

    def test_table_55_bytes(self) -> None:
        self.assertEqual(findings(run([sample("table_55.json")])), ["table-size error: table c0c0c0c0: 55 bytes is shorter than the 56 byte header"])

    def test_table_address_area_not_multiple_of_32(self) -> None:
        self.assertEqual(findings(run([sample("table_misaligned.json")])), ["table-size error: table c0c0c0c0: the address area of 195 bytes is not a multiple of 32"])

    def test_table_tag_zero(self) -> None:
        self.assertEqual(findings(run([sample("table_tag0.json")])), ["table-state error: table c0c0c0c0: the state tag is 0, an initialized lookup table is 1"])

    def test_missing_table(self) -> None:
        self.assertEqual(findings(run([sample("table_missing.json")])), ["table-missing error: lookup 0: no table with key c0c0c0c0 was given"])
        omitted = doc_of(M["tx"]())
        del omitted["tables"]
        self.assertEqual(findings(check(omitted)), ["table-missing error: lookup 0: no table with key c0c0c0c0 was given"])

    def test_index_past_table_length(self) -> None:
        self.assertEqual(findings(run([sample("index_past_table.json")])), ["index-out-of-range error: lookup 0: read-only index 6 is past the end of table c0c0c0c0, which has 6 addresses"])

    def test_same_slot_extend(self) -> None:
        result = run([sample("same_slot.json")])
        self.assertEqual(findings(result), ["same-slot-extend error: lookup 0: read-only index 4 of table c0c0c0c0 was added in slot 100 and is not usable until a later slot (4 addresses are active)"])
        later = check(doc_of(M["tx"](), tables=[M["table"](last_extended=99, start=4)]))
        self.assertEqual(later[0], 0)

    def test_deactivated_table(self) -> None:
        result = run([sample("deactivated.json")])
        self.assertEqual(result[0], 1)
        self.assertEqual(findings(result), ["table-deactivated error: lookup 0: table c0c0c0c0 was deactivated at slot 40, which is no longer in slot_hashes (the runtime reports it as not found)"])

    def test_deactivating_table_is_a_warning(self) -> None:
        result = run([sample("deactivating.json")])
        self.assertEqual(result[0], 0)
        self.assertEqual(findings(result), ["table-deactivating warning: lookup 0: table c0c0c0c0 is deactivating (deactivation slot 98, 511 blocks remain)"])
        self.assertIn("findings: 0 errors, 1 warnings (table-deactivating 1)", result[1])

    def test_remaining_blocks_come_from_the_slot_hashes_position(self) -> None:
        first = check(doc_of(M["tx"](), tables=[M["table"](deactivation=98)], slot_hashes=[98, 97]))
        self.assertIn("512 blocks remain", first[1])
        second = check(doc_of(M["tx"](), tables=[M["table"](deactivation=98)], slot_hashes=[99, 98]))
        self.assertIn("511 blocks remain", second[1])
        now = check(doc_of(M["tx"](), tables=[M["table"](deactivation=100)], slot_hashes=[]))
        self.assertIn("deactivation slot 100, 513 blocks remain", now[1])
        never = check(doc_of(M["tx"](), tables=[M["table"](deactivation=40)], slot_hashes=[]))
        self.assertEqual(never[0], 1)

    def test_slot_hashes_absent_skips_deactivation_status(self) -> None:
        doc = doc_of(M["tx"](), tables=[M["table"](deactivation=40)])
        del doc["slot_hashes"]
        result = check(doc)
        self.assertEqual(result[0], 0)
        self.assertIn("skipped: deactivation status of tables not deactivated in current_slot, because slot_hashes is absent", result[1])

    def test_loaded_key_equal_to_static_key(self) -> None:
        self.assertEqual(findings(run([sample("duplicate_key.json")])), ["duplicate-key error: key 22222222 appears at positions 1, 3"])

    def test_65_keys_at_default_limit(self) -> None:
        result = run([sample("locks_65.json")])
        self.assertEqual(findings(result), ["too-many-locks error: 65 keys are more than the lock limit of 64"])
        with open(sample("locks_65.json")) as fh:
            doc = json.loads(fh.read())
        doc["lock_limit"] = 65
        self.assertEqual(check(doc)[0], 0)
        self.assertIn("lock_limit: 65", check(doc)[1])

    def test_sanitize_header_rules(self) -> None:
        wire = with_message(header=(3, 3, 1))
        got = findings(check(doc_of(wire)))
        self.assertEqual(got, ["sanitize error: required signatures 3 plus read-only unsigned accounts 1 exceed the 3 static keys", "sanitize error: read-only signed accounts 3 must be fewer than required signatures 3, so the fee payer is writable", "sanitize error: the wire prefix has 1 signatures but num_required_signatures is 3"])
        none = findings(check(doc_of(with_message(header=(1, 0, 0), keys=[], instructions=[], lookups=[]))))
        self.assertIn("sanitize error: the message has no static account keys", none)

    def test_wire_prefix_signature_count_must_match_the_header(self) -> None:
        got = findings(check(doc_of(M["tx"](sigs=2))))
        self.assertEqual(got, ["sanitize error: the wire prefix has 2 signatures but num_required_signatures is 1"])

    def test_table_meta_rules(self) -> None:
        bad_option = findings(check(doc_of(M["tx"](), tables=[M["table"](authority=2)])))
        self.assertEqual(bad_option, ["table-meta error: table c0c0c0c0: the authority option byte is 2, it must be 0 or 1"])
        bad_start = findings(check(doc_of(M["tx"](), tables=[M["table"](start=7)])))
        self.assertEqual(bad_start, ["table-meta error: table c0c0c0c0: last_extended_slot_start_index 7 is more than the 6 addresses"])
        too_many = findings(check(doc_of(M["tx"](), tables=[M["table"](addresses=M["many"](257), start=0)])))
        self.assertEqual(too_many, ["table-size error: table c0c0c0c0: 257 addresses, the limit is 256"])

    def test_unusable_table_is_not_resolved(self) -> None:
        wire = with_message(lookups=[(TABLE_KEY, [0, 1], [2, 3, 9])])
        got = findings(check(doc_of(wire, tables=[M["table"](tag=0)])))
        self.assertEqual(got, ["table-state error: table c0c0c0c0: the state tag is 0, an initialized lookup table is 1"])

    def test_findings_follow_group_order_and_summary_order(self) -> None:
        wire = with_message(instructions=[(0, [0, 1, 3, 4, 5], 4), (2, [0, 1, 6, 7], 1000)], lookups=[(TABLE_KEY, [0, 1], [2, 3, 9])])
        result = check(doc_of(wire, tables=[M["table"](authority=2)]))
        self.assertEqual([ln.split(" ")[0] for ln in findings(result)], ["too-large", "sanitize", "table-meta", "index-out-of-range"])
        self.assertIn("findings: 4 errors, 0 warnings (too-large 1, sanitize 1, table-meta 1, index-out-of-range 1)", result[1])

    def test_input_must_be_a_json_object(self) -> None:
        self.assertEqual(bad_input("[]"), "the top level must be an object")
        self.assertTrue(bad_input("{").startswith("Expecting property name"))
        self.assertEqual(bad_input('{"tx_hex": NaN}'), "the constant NaN is not allowed")
        self.assertEqual(bad_input(bytes([255, 254])), "the file is not UTF-8 text")
        self.assertEqual(bad_input(""), "Expecting value: line 1 column 1 (char 0)")

    def test_hex_must_be_pairs_of_hex_digits(self) -> None:
        self.assertEqual(bad_input("{}"), "tx_hex is required")
        for value in ("abc", "zz", "ab cd", 12):
            self.assertEqual(bad_input(json.dumps({"tx_hex": value})), "tx_hex must be a string of hex digit pairs")
        self.assertEqual(check({"tx_hex": ""})[0], 1)

    def test_table_entries_are_checked(self) -> None:
        good = {"key": TABLE_KEY.hex(), "data_hex": M["table"]().hex()}
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "tables": {}})), "tables must be a list")
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "tables": [{"key": "00"}]})), "tables[0] must be an object with key and data_hex")
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "tables": [{"key": "00", "data_hex": ""}]})), "tables[0].key must be 64 hex characters")
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "tables": [good, good]})), "tables[1].key repeats an earlier table")
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "tables": [dict(good, data_hex="xyz")]})), "tables[0].data_hex must be a string of hex digit pairs")

    def test_numbers_are_checked(self) -> None:
        slot = "current_slot must be a whole number from 0 to 18446744073709551615"
        for value in (True, 1.5, -1, 2 ** 64, None):
            self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "current_slot": value})), slot)
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "slot_hashes": {}})), "slot_hashes must be a list")
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "slot_hashes": [1, "2"]})), "slot_hashes entries must be a whole number from 0 to 18446744073709551615")
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "lock_limit": 0})), "lock_limit must be a whole number from 1 to 1000000")

    def test_unknown_key_is_rejected(self) -> None:
        self.assertEqual(bad_input(json.dumps({"tx_hex": "00", "slot_hash": []})), "unknown key slot_hash")

    def test_stdin_and_file_agree(self) -> None:
        with open(sample("same_slot.json")) as fh:
            text = fh.read()
        self.assertEqual(run([sample("same_slot.json")]), run(["-"], stdin=text))

    def test_usage_and_unreadable_file_exit_2(self) -> None:
        for argv in ([], ["a", "b"], ["--bogus"], [""]):
            self.assertEqual(run(argv), [2, "", rules.USAGE + chr(10)])
        code, out, err = run(["no" + chr(233) + "/missing.json"])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: no?/missing.json: cannot read the file" + chr(10))

    def test_oversized_input_exits_2(self) -> None:
        code, out, err = run(["-"], stdin=" " * (rules.MAX_BYTES + 1))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: -: the file is too large (limit is 1000000 bytes)" + chr(10))

    def test_non_json_sample_exits_2(self) -> None:
        code, out, err = run([sample("not_json.txt")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: "))
        self.assertTrue(err.endswith(": Expecting value: line 1 column 1 (char 0)" + chr(10)))

    def test_samples_match_the_generator(self) -> None:
        for name in M["NAMES"]:
            with open(sample(name + ".json")) as fh:
                self.assertEqual(fh.read(), json.dumps(M["build"](name), indent=1) + chr(10), name)
        want = sorted([n + ".json" for n in M["NAMES"]] + ["make_samples.py", "not_json.txt"])
        self.assertEqual(sorted(os.listdir(os.path.join(ROOT, "samples"))), want)


if __name__ == "__main__":
    unittest.main()
