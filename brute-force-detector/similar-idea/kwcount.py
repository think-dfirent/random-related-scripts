"""Worked example for #8 (NOT bfd): count lines containing a keyword.

    kwcount ERROR app.log app.log.1 --min-hits 3 [--json]

Same CLI shape as bfd: argparse with a custom type=, main(argv) -> int,
stdout = results only, stderr = summary/errors, exit 0 / 2.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FileHits:
    path: str
    hits: int
    lines: int


def positive_int(value: str) -> int:
    """argparse type=: turn the raw string into an int > 0, or reject it."""
    try:
        number = int(value)
    except ValueError:
        # Re-raise as ArgumentTypeError so argparse shows OUR message.
        raise argparse.ArgumentTypeError(f"{value!r} is not an integer") from None
    if number <= 0:
        raise argparse.ArgumentTypeError(f"{value!r} must be a positive integer")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kwcount", description=__doc__)
    parser.add_argument("keyword")
    parser.add_argument("files", nargs="+")
    parser.add_argument("--min-hits", type=positive_int, default=1)
    parser.add_argument("--json", action="store_true", help="JSON Lines output")
    return parser


def count_file(path: str, keyword: str) -> FileHits:
    """Pure-ish core: may raise OSError; main() decides what that means."""
    hits = lines = 0
    with open(path, encoding="utf-8", errors="backslashreplace") as file:
        for line in file:
            lines += 1
            if keyword in line:
                hits += 1
    return FileHits(path=path, hits=hits, lines=lines)


def format_text(result: FileHits) -> str:
    return f"{result.hits:>6}  {result.path}"


def main(argv: Sequence[str] | None = None) -> int:
    # argv=None -> argparse reads sys.argv[1:] (real run);
    # a list -> tests pass arguments directly (no subprocess).
    breakpoint()
    args = build_parser().parse_args(argv)  # bad args: SystemExit(2)

    # 1) Read EVERYTHING first: an error in file 2 leaves stdout empty.
    try:
        results: list[FileHits] = [
            count_file(path, args.keyword) for path in args.files
        ]
    except OSError as error:
        print(f"kwcount: {error.filename}: {error.strerror}", file=sys.stderr)
        return 2

    # 2) Decide, 3) print. stdout = results only.
    matches = [r for r in results if r.hits >= args.min_hits]
    for result in matches:
        if args.json:
            print(json.dumps({"path": result.path, "hits": result.hits}))
        else:
            print(format_text(result))

    total_lines = sum(r.lines for r in results)
    print(
        f"Processed {total_lines:,} lines in {len(results)} file(s) "
        f"-> {len(matches)} match(es)",
        file=sys.stderr,
    )
    return 0  # found or not found: the run succeeded


if __name__ == "__main__":
    sys.exit(main())
