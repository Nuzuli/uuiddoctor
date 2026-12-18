# Changelog

## 0.1.0 — 2026-12-18

First release.

- Inspect one or more UUIDs (arguments, stdin, or `--file`) in plain
  language: valid/invalid with the reason, version 1-8 (RFC 9562, incl.
  v6/v7/v8), variant, canonical/upper/braced/URN forms, Nil/Max detection.
- Embedded timestamps extracted for v1/v6/v7 and shown in UTC, WIB, WITA
  and WIT; clock sequence and node for v1/v6, with a plain warning when
  the node looks like a real MAC address. Name-based v3/v5 and random v4
  explained.
- Common mistakes diagnosed with the fix: missing hyphens, hyphens in the
  wrong places, wrong length, non-hex characters, uppercase, braces,
  `urn:uuid:` prefix, quotes, swapped v1/v6 time fields.
- `uuiddoctor new` generates v4 (default), `--v7`, `--v6` or `--v1`,
  `-n N` for several at once. v7/v6 built by hand with the standard
  library, so they work on Python versions without `uuid.uuid7`.
- Batch summary counts, English and Indonesian (`--lang id`) reports,
  `--json` output, `--check` CI-friendly exit codes.
- Zero dependencies.
