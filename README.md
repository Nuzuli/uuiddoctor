# uuiddoctor

Inspect and diagnose UUIDs in **plain language** — not just valid/invalid, but
*why*: which version and variant it is, when it was created (for the versions
that embed a timestamp), what machine made it (v1/v6 node), and exactly what
to fix when a UUID is malformed. It also generates fresh UUIDs, including
v6/v7 on Python versions that don't have them yet.

Zero dependencies (Python standard library only). Reports in English or
Bahasa Indonesia, timestamps in UTC, WIB, WITA and WIT.

## Install

```bash
pip install uuiddoctor
```

## Usage

```bash
uuiddoctor 017f22e2-79b0-7cc3-98c4-dc0c0c07398f   # inspect one
uuiddoctor <uuid1> <uuid2> --lang id              # laporan Bahasa Indonesia
cat ids.txt | uuiddoctor                          # batch from stdin
uuiddoctor --file ids.txt --check                 # exit 1 if any invalid (CI)
uuiddoctor <uuid> --json                          # machine-readable output
uuiddoctor new                                    # generate a v4 (random)
uuiddoctor new --v7 -n 5                          # 5 time-ordered v7 UUIDs
uuiddoctor new --v6                               # time-ordered, v1-style fields
uuiddoctor new --v1                               # embeds timestamp + node
```

Example output:

```text
017f22e2-79b0-7cc3-98c4-dc0c0c07398f
  VALID
  Canonical: 017f22e2-79b0-7cc3-98c4-dc0c0c07398f
  Version 7 - Unix-epoch milliseconds + random, sorts by time (RFC 9562)
  Variant: RFC 9562 (standard)
  Created: 2022-02-22 19:22:22 UTC | 2022-02-23 02:22:22 WIB | 2022-02-23 03:22:22 WITA | 2022-02-23 04:22:22 WIT

f47ac10b5-8cc-4372-a567-0e02b2c3d479
  INVALID
  Problem: 32 hex digits, but the hyphens are in the wrong places (must group 8-4-4-4-12). Strict parsers reject this; use the fixed form below.
  Fixed form: f47ac10b-58cc-4372-a567-0e02b2c3d479

Summary: 1 valid, 1 invalid, 2 checked.
```

## What it tells you

- **Valid or not, and why** — wrong length, non-hex characters (named),
  hyphens in the wrong places, unbalanced braces, non-UUID URNs
- **Version 1-8** (RFC 9562, including v6/v7/v8) and **variant**, explained
  in one plain sentence each
- **Embedded timestamp** for v1/v6/v7, converted to UTC, WIB (UTC+7),
  WITA (UTC+8) and WIT (UTC+9); future or pre-UUID-era timestamps are
  flagged (a classic sign of swapped v1/v6 time fields)
- **Clock sequence and node** for v1/v6 — with a plain warning when the
  node looks like a real MAC address, i.e. the UUID reveals which machine
  created it
- **Name-based v3/v5** explained (same input → same UUID, cannot be
  reversed), **random v4**, **custom v8**
- **Nil and Max UUIDs** called out for what they are: sentinels, not real
  identifiers
- **Harmless quirks accepted and noted**: no hyphens (.NET `N` format),
  `{braces}`, `urn:uuid:` prefix, uppercase, surrounding quotes/spaces —
  always with the canonical form, plus upper/braced/URN forms
- **Batch mode** from arguments, stdin or `--file`, with a valid/invalid
  summary count
- **Generation**: v4 by default, `--v7`/`--v6`/`--v1`, `-n N` at a time.
  v6/v7 are built by hand with the standard library (`time` + `secrets`),
  so they work on Python 3.10+ even though `uuid.uuid7` needs 3.14

## Exit codes

- `0` — ran fine (and with `--check`: every UUID is valid)
- `1` — with `--check`: at least one UUID is invalid
- `2` — usage error: no input, unreadable `--file`, or `-n` below 1

## License

MIT
