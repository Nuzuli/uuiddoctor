"""Command-line interface for uuiddoctor."""

from __future__ import annotations

import argparse
import json
import sys

from uuiddoctor import __version__
from uuiddoctor.core import generate, inspect, render_batch


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uuiddoctor",
        description="Inspect and diagnose UUIDs in plain language: valid or not "
        "and why, version and variant, embedded timestamp (UTC/WIB/WITA/WIT), "
        "and the fix for common mistakes. English/Indonesian reports, --json output. "
        "Use 'uuiddoctor new' to generate fresh UUIDs.",
    )
    parser.add_argument(
        "uuids",
        nargs="*",
        metavar="UUID",
        help="one or more UUIDs to inspect (none, or -, reads lines from stdin)",
    )
    parser.add_argument(
        "-f",
        "--file",
        metavar="PATH",
        help="read UUIDs from a file, one per line (blank lines and # comments skipped)",
    )
    parser.add_argument(
        "--lang",
        choices=["en", "id"],
        default="en",
        help="report language: en (default) or id (Bahasa Indonesia)",
    )
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 when any UUID is invalid (CI-friendly), 0 when all are valid",
    )
    parser.add_argument("--version", action="version", version=f"uuiddoctor {__version__}")
    return parser


def build_new_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uuiddoctor new",
        description="Generate fresh UUIDs, one per line.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--v1", action="store_const", const=1, dest="version",
                       help="time-based, embeds timestamp + node (MAC)")
    group.add_argument("--v4", action="store_const", const=4, dest="version",
                       help="random (default)")
    group.add_argument("--v6", action="store_const", const=6, dest="version",
                       help="time-based, sorts by creation time")
    group.add_argument("--v7", action="store_const", const=7, dest="version",
                       help="Unix-ms timestamp + random, sorts by creation time")
    parser.add_argument("-n", "--count", type=int, default=1, metavar="N",
                        help="how many to generate (default 1)")
    parser.set_defaults(version=4)
    return parser


def _collect_inputs(args: argparse.Namespace) -> list[str]:
    inputs: list[str] = []
    for value in args.uuids:
        if value == "-":
            inputs.extend(line.strip() for line in sys.stdin if line.strip())
        else:
            inputs.append(value)
    if args.file:
        with open(args.file, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    inputs.append(stripped)
    if not inputs and not args.uuids and not args.file:
        inputs.extend(line.strip() for line in sys.stdin if line.strip())
    return inputs


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "new":
        args = build_new_parser().parse_args(argv[1:])
        if args.count < 1:
            print("uuiddoctor: -n must be at least 1", file=sys.stderr)
            return 2
        for _ in range(args.count):
            print(generate(args.version))
        return 0

    args = build_parser().parse_args(argv)
    try:
        inputs = _collect_inputs(args)
    except OSError as exc:
        print(f"uuiddoctor: {exc}", file=sys.stderr)
        return 2
    if not inputs:
        print("uuiddoctor: no UUID given (pass one as an argument, via stdin, "
              "or --file; or run 'uuiddoctor new')", file=sys.stderr)
        return 2

    reports = [inspect(value) for value in inputs]
    if args.json:
        valid = sum(1 for r in reports if r.valid)
        print(json.dumps(
            {
                "results": [r.to_dict() for r in reports],
                "summary": {"valid": valid, "invalid": len(reports) - valid,
                            "total": len(reports)},
            },
            indent=2,
            ensure_ascii=False,
        ))
    else:
        print(render_batch(reports, lang=args.lang))
    if args.check and not all(r.valid for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
