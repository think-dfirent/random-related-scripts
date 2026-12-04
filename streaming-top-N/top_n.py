from dataclasses import dataclass
from collections.abc import Callable, Iterator, Iterable

# from typing import TypeVar
Row = dict[str, str]
# T = TypeVar("T")


@dataclass
class Stats:
    rows_read: int = 0
    empty: int = 0
    malformed: int = 0
    filtered: int = 0
    aggregated: int = 0


class TooManyKeysError(Exception): ...


def read_header(records: Iterator[list[str]]) -> list[str]:
    raise NotImplementedError


def iter_rows(
    records: Iterator[list[str]], header: list[str], stats: Stats
) -> Iterator[Row]:
    raise NotImplementedError


def filter_rows(
    rows: Iterable[Row], column: str, value: str, stats: Stats
) -> Iterator[Row]:
    raise NotImplementedError


def iter_keys(rows: Iterable[Row], field: str, stats: Stats) -> Iterator[str]:
    raise NotImplementedError


def iter_values(
    rows: Iterable[Row], field: str, stats: Stats
) -> Iterator[tuple[Row, int]]:
    raise NotImplementedError


def top_by_count(
    keys: Iterable[str], n: int, max_keys: int = 1_000_000
) -> list[tuple[str, int]]:
    raise NotImplementedError


def top_by_value[T](items: Iterable[T], n: int, key: Callable[[T], int]) -> list[T]:
    raise NotImplementedError
