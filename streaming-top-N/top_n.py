"""
Streaming CSV top n extractor
"""

import argparse
import csv
import heapq
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass

Row = dict[str, str]

_INT_RE = re.compile(r"[+]?[0-9]+")


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid int value: {value!r}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {parsed}")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="topn", description=__doc__)
    parser.add_argument("file")
    parser.add_argument("--top", type=positive_int, default=5)
    parser.add_argument("--where", help="Filter condition as col=val")
    parser.add_argument("--max-keys", type=positive_int, default=1_000_000)

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--field", help="Count top N values in this column")
    mode.add_argument("--value", help="Rank top N rows by this integer column")

    return parser


@dataclass
class Stats:
    rows_read: int = 0
    empty: int = 0
    malformed: int = 0
    filtered: int = 0
    aggregated: int = 0


class TooManyKeysError(Exception):
    """Raised when the number of distinct keys exceeds max_keys."""


def read_header(records: Iterator[list[str]]) -> list[str]:
    header = next(records, None)
    if header is None:
        raise ValueError("Empty file")
    if not header:
        raise ValueError("Blank header detected")
    cleaned_header = [col.strip() for col in header]
    if any(col == "" for col in cleaned_header):
        raise ValueError("Empty column name in header")
    duplicates = [col for col, count in Counter(cleaned_header).items() if count > 1]
    if duplicates:
        raise ValueError(f"Header has duplicate columns: {', '.join(duplicates)}")
    return cleaned_header


def iter_rows(
    records: Iterator[list[str]], header: list[str], stats: Stats
) -> Iterator[Row]:
    while True:
        try:
            row = next(records)
        except StopIteration:
            break
        except csv.Error:
            stats.rows_read += 1
            stats.malformed += 1
            continue
        stats.rows_read += 1
        if not row:
            stats.empty += 1
            continue
        if len(header) != len(row):
            stats.malformed += 1
            continue
        yield dict(zip(header, row, strict=True))


def filter_rows(
    rows: Iterable[Row], column: str, value: str, stats: Stats
) -> Iterator[Row]:
    target = value.strip().casefold()
    for row in rows:
        cell = row[column].strip().casefold()
        if cell == target:
            yield row
        else:
            stats.filtered += 1


def iter_keys(rows: Iterable[Row], field: str, stats: Stats) -> Iterator[str]:
    for row in rows:
        cell = row[field].strip()
        if not cell:
            stats.malformed += 1
        else:
            stats.aggregated += 1
            yield cell


def iter_values(
    rows: Iterable[Row], field: str, stats: Stats
) -> Iterator[tuple[Row, int]]:
    for row in rows:
        cell = row[field].strip()
        if not _INT_RE.fullmatch(cell):
            stats.malformed += 1
        else:
            stats.aggregated += 1
            yield (row, int(cell))


def top_by_count(
    keys: Iterable[str], n: int, max_keys: int = 1_000_000
) -> list[tuple[str, int]]:
    if n < 0:
        raise ValueError(f"Invalid argument: n must be >= 0, got {n}")
    if max_keys <= 0:
        raise ValueError(f"Invalid argument: max_keys must be > 0, got {max_keys} ")
    if n == 0:
        return []
    counts: Counter[str] = Counter()
    for key in keys:
        if key not in counts and len(counts) >= max_keys:
            raise TooManyKeysError(f"Exceeded max_keys limit of {max_keys}")
        counts[key] += 1

    top_n = heapq.nsmallest(n, counts.items(), key=lambda item: (-item[1], item[0]))
    return top_n


def top_by_value[T](items: Iterable[T], n: int, key: Callable[[T], int]) -> list[T]:
    if n < 0:
        raise ValueError(f"Invalid argument: n must be >= 0, got {n}")
    if n == 0:
        return []
    return heapq.nlargest(n, items, key=key)


def parse_where(argument: str) -> tuple[str, str]:
    if "=" not in argument:
        raise ValueError(
            f"Invalid --where syntax {argument!r}: expected 'column=value'"
        )
    col, val = argument.split("=", 1)
    col = col.strip()
    val = val.strip()
    if not col:
        raise ValueError(
            f"Invalid --where syntax {argument!r}: column name cannot be empty"
        )
    return col, val


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stats = Stats()
    try:
        where_filter = parse_where(args.where) if args.where is not None else None
        with open(
            args.file, "r", encoding="utf-8-sig", errors="backslashreplace", newline=""
        ) as file:
            reader = csv.reader(file)
            header = read_header(reader)
            rows = iter_rows(reader, header, stats)
            if where_filter is not None:
                col, val = where_filter
                if col not in header:
                    raise ValueError(f"The file has no column: {col}")
                rows = filter_rows(rows, col, val, stats)
            if args.field is not None:
                field = args.field
                if field not in header:
                    raise ValueError(f"The file has no column: {field}")
                keys = iter_keys(rows, field, stats)
                count_result = top_by_count(keys, n=args.top, max_keys=args.max_keys)
            elif args.value is not None:
                field = args.value
                if field not in header:
                    raise ValueError(f"The file has no column: {field}")
                value = iter_values(rows, field, stats)
                value_result = top_by_value(value, args.top, key=lambda x: x[1])
            if args.field is not None:
                writer = csv.writer(sys.stdout, lineterminator="\n")
                writer.writerows(count_result)
            else:
                if value_result:
                    writer = csv.DictWriter(
                        sys.stdout, fieldnames=header, lineterminator="\n"
                    )
                    writer.writeheader()
                    for row, _ in value_result:
                        writer.writerow(row)
            print(
                f"rows_read={stats.rows_read}\n"
                f"aggregated={stats.aggregated}\n"
                f"filtered={stats.filtered}\n"
                f"empty={stats.empty}\n"
                f"malformed={stats.malformed}\n",
                file=sys.stderr,
            )
            return 0
    except ValueError as error:
        print(f"topn: {error}", file=sys.stderr)
        return 2
    except FileNotFoundError as error:
        print(f"topn: {error.filename}: {error.strerror}", file=sys.stderr)
        return 2
    except TooManyKeysError as error:
        print(
            f"topn: {error}. Filter with --where or raise --max-keys.", file=sys.stderr
        )
        return 1
    except OSError as error:
        print(f"topn: {error.filename}: {error.strerror}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
