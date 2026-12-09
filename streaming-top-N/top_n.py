import argparse
import heapq
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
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
    for row in records:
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
    target = value.casefold()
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
        raise ValueError(f"Invalid arguments: n must be >= 0, got {n}")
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
