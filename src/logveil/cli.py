"""Command-line interface for logveil."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Iterable, TextIO

from .masker import redact


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logveil",
        description="Strip ANSI escapes and redact common credentials from local logs.",
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="files to read; reads stdin when omitted",
    )
    parser.add_argument(
        "-r",
        "--replacement",
        default="[REDACTED]",
        help="text used in place of matched values (default: [REDACTED])",
    )
    return parser


def _transform(stream: TextIO, replacement: str) -> str:
    return redact(stream.read(), replacement=replacement)


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.files:
        sys.stdout.write(_transform(sys.stdin, args.replacement))
        return 0

    for path in args.files:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as stream:
                sys.stdout.write(_transform(stream, args.replacement))
        except OSError as exc:
            print(f"logveil: {path}: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
