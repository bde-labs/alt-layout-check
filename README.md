# alt-layout-check

Offline structure check for synthetic Solana v0 transactions and address lookup tables.

[![Checks](https://github.com/bde-labs/alt-layout-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/alt-layout-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own file
uvx --from git+https://github.com/bde-labs/alt-layout-check alt-layout-check path/to/tx.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/alt-layout-check
alt-layout-check path/to/tx.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/alt-layout-check.git && cd alt-layout-check
python3 -B -m alt_layout_check samples/valid.json
```

The bundled sample exits 0:

```
findings: 0 errors, 0 warnings
lock_limit: 64
```

The command is `python3 -B -m alt_layout_check JSON_FILE` (use `-` to read standard input). `--bogus`, a missing path, or no path exits 2. Exit 1 when any finding is an error.

A small offline tool that reads one JSON file holding a made-up Solana v0 transaction (as hex bytes) plus the made-up address lookup tables it points at (also hex), and lists what is wrong with it: a malformed length, a transaction over 1,232 bytes, an account index that points nowhere, a program loaded from a lookup table, a table with a broken header, or an address added to a table in the same slot it is used. It only reads the file. It never uses a network, a key or a price, and it needs nothing outside the Python standard library.

## What a clean result means

- This checks bytes and rules read from public source: `anza-xyz/solana-sdk` at `7b382f65da053cb91e7debc912aaf969a01a5859` (message layout, `v0::Message::sanitize`, short-vec, lookup table state, the 1,232 byte packet size), `anza-xyz/agave` at `06581d008a5686238bdb230c618617696bc41d61` (account lock limit and lookup resolution) and `solana-program/address-lookup-table` at `307d8d194f85bee51100531772db593de4be8aac`. The parser was written independently and no code was copied.
- It does not verify signatures, does not fetch accounts, and does not know the current network limits or feature gates. A clean result does not mean a transaction will land.
- The lock limit of 64 keys is the Agave default and a runtime may override it. Set `lock_limit` in the file to test another value.
- The byte layout comes from struct order and the short-vec documentation; no SDK-serialized fixture was produced. Short-vec values written in a longer form than needed (for example `0x80 0x00` for 0) are not rejected. Transaction v1 and legacy messages are not parsed beyond the version report.
- Every key, address, signature and blockhash in the samples is a repeated byte. Nothing in this folder is a real key, address or account.

## Run

From this folder: `python3 -B -m alt_layout_check JSON_FILE` (use `-` to read standard input). `bash check` runs the unit tests and the committed samples, offline. To regenerate a sample: `python3 -B samples/make_samples.py NAME > samples/NAME.json`.

## Input

A JSON object of at most 1,000,000 bytes. Unknown keys are an error.

| Key | Meaning |
|---|---|
| `tx_hex` | Required. The full wire transaction in hex: a short-vec count of 64-byte signatures, then the message. |
| `tables` | Optional list of `{"key": "<64 hex characters>", "data_hex": "<hex>"}`. A key may appear once. |
| `current_slot` | Optional whole number. Without it the slot rules are skipped and the output says so. |
| `slot_hashes` | Optional list of slots, newest first. Without it, a table deactivated before `current_slot` cannot be classified and is skipped. |
| `lock_limit` | Optional, default 64. |

A file that is not JSON, not an object, has bad hex, a wrong key length, a repeated table key or a number out of range exits 2 with one line on standard error. So does a file over 1,000,000 bytes, an unreadable file and a bad command line.

## Output and exit codes

One line per finding, `CHECK-ID SEVERITY: message`, then `findings: E errors, W warnings (ID count, ...)` and a few note lines (`skipped: ...` and `lock_limit: N`). Exit 1 if any finding is an error, 0 otherwise, 2 for unusable input. Findings come in this order: wire parse, sanitize, tables, lookups.

## Checks

| Check id | Severity | Meaning |
|---|---|---|
| `bad-short-vec` | error | A length is not a valid short-vec: the third byte may only use its two low bits. Parsing stops. |
| `bad-length` | error | The data ends too early (parsing stops) or bytes remain after the last lookup. |
| `not-v0` | error | The first message byte has its top bit clear: a legacy message. Parsing stops. |
| `unknown-version` | error | The prefix has the top bit set but is not `0x80`. Parsing stops. |
| `too-large` | error | The whole transaction is more than 1,232 bytes. Always checked. |
| `sanitize` | error | A rule of `v0::Message::sanitize`: signatures plus read-only unsigned accounts within the static keys; read-only signed accounts fewer than signatures; every lookup loads an index; at least one static key; at most 256 keys in all; program index not 0 and a static key; account index within the key count. Also the wire signature count against `num_required_signatures`. |
| `table-size` | error | A table under 56 bytes, an address area that is not a multiple of 32, or more than 256 addresses. |
| `table-state` | error | The state tag is not 1 (initialized). |
| `table-meta` | error | The authority option byte is not 0 or 1, or `last_extended_slot_start_index` is more than the address count. |
| `table-missing` | error | A lookup names a table that was not given. |
| `table-deactivated` | error | The deactivation slot is no longer in `slot_hashes`; the runtime reports such a table as not found. |
| `table-deactivating` | warning | The table is deactivating (deactivation slot is `current_slot` or in `slot_hashes`) and still usable; the blocks remaining are `512` minus its position in `slot_hashes`, or 513 in `current_slot`. |
| `same-slot-extend` | error | A lookup index is below the address count but the address was added in `current_slot` (only the first `last_extended_slot_start_index` addresses are active then). |
| `index-out-of-range` | error | A lookup index is at or beyond the address count of its table. |
| `too-many-locks` | error | Static plus loaded keys are more than `lock_limit`. |
| `duplicate-key` | error | A key appears twice among the static and loaded keys. |

A table with `table-size` or `table-state` problems is not used to resolve lookups, to avoid noise. Table keys in messages are shown as their first 8 hex characters.

## Contributing

Bug reports and sanitized transaction fixtures are welcome. Open an [issue](https://github.com/bde-labs/alt-layout-check/issues) or start a [discussion](https://github.com/bde-labs/alt-layout-check/discussions). Run `bash check` from the repository root to verify all tests offline.
