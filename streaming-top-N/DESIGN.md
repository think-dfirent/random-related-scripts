# Design note: streaming top-N CSV aggregator (#5)

## 1. Scope

Plain-Python CLI that streams a large CSV log (firewall/DNS export) one row at a time and prints either:

- **Top-N by count**: most frequent values in a column (e.g. top 10 `src_ip` with `--where action=deny`).
- **Top-N by value**: rows with the largest integer in a column (e.g. 10 largest transfers by `bytes`).

Out of scope: pandas, SQLite, multiprocessing, approximate algorithms (Space-Saving / Count-Min).

## 2. Input

- **Generic columns via flags**, not a fixed firewall schema: column names differ across sources (FortiGate `srcip`, Palo Alto `Source address`, DNS `client_ip`). `Row = dict[str, str]`.
- **Open:** `open(path, encoding="utf-8-sig", errors="backslashreplace", newline="")`
  - `utf-8-sig`: strips the BOM that Excel/SIEM exports add, so the first column name matches.
  - `backslashreplace` (reused from #8): bad bytes never crash the stream; such rows are valid, not malformed.
  - `newline=""`: required by `csv` for quoted fields with embedded newlines.
- **Parser:** `csv.reader`, not `DictReader`, because `DictReader` silently skips blank lines.
- **Header** = first row, read up front by `read_header()` (see §6), before any data row:
  - 0-byte file, blank first line, or duplicate column names → exit 2.
  - A requested column (`--field`, `--value`, `--where` column) not in the header → exit 2.
  - Header-only file → valid: empty result, summary on stderr, exit 0.
  - A file with no header is only detected indirectly: its first data row becomes the header, so the requested column is "missing" → exit 2.

## 3. Filter (`--where col=val`)

- One optional equality filter, parsed with `split("=", 1)` so values may contain `=`.
- Case-insensitive (`casefold()` on both sides), exact match. Both the cell and the filter value are stripped, so `--where "action=deny "` matches `deny`: a stray space in a shell argument should not silently return zero rows.
- Bad syntax or unknown column → exit 2.
- Non-matching rows → `stats.filtered` (not malformed). The summary shows `filtered`, so a filter that matches nothing (e.g. `--where action=denied` on logs that say `deny`) is visible as `aggregated=0, filtered=N`.

## 4. Memory model

"Constant memory" = independent of the number of rows M.

| Mode           | Memory                  | Why                                                         |
| -------------- | ----------------------- | ----------------------------------------------------------- |
| Top-N by value | O(N)                    | bounded heap (`heapq.nlargest`) keeps only N items          |
| Top-N by count | O(U), U = distinct keys | `Counter` must keep every key; a count-1 key may grow later |

**Attack:** a flood of spoofed source IPs / random subdomains drives U toward M → OOM in count mode.

**v1 mitigation: `--max-keys` (default 1,000,000), fail fast.** Up to `max_keys` distinct keys is fine. Key number `max_keys + 1` → stop, nothing on stdout, actionable error on stderr (use `--where` or raise `--max-keys`), exit 1.
Rejected: "ignore new keys after the cap". An attacker floods 1M IPs early, a real scanner arriving later is never counted, and the analyst gets a confident but wrong top 10.

## 5. Bad rows

| Case                                                       | Action | Counter     |
| ---------------------------------------------------------- | ------ | ----------- |
| Blank line (`[]`)                                          | skip   | `empty`     |
| Short row / extra columns (`len(row) != len(header)`)      | skip   | `malformed` |
| Empty/whitespace target cell (key or value column)         | skip   | `malformed` |
| Non-numeric value in value mode                            | skip   | `malformed` |
| Empty cell in an unused column                             | keep   | —           |
| Row not matching `--where`                                 | skip   | `filtered`  |
| Unparseable record (`csv.Error`, e.g. a field over 128 KB) | skip   | `malformed` |

- Key and value cells are stripped, so `" 1.2.3.4"` and `"1.2.3.4"` are one key.
- Order: structure check → filter → key/value validation. A row filtered out is never also counted as malformed.
- Values are parsed with `int()`; fractional values are malformed (v1 targets integer counters; `float` would admit NaN/inf, which break heap ordering).
- **`csv.Error` → malformed, keep going.** `iter_rows` pulls records with `next()` inside `try/except csv.Error` (a `for` loop cannot catch an error raised by the iterator itself). The bad record is counted in `rows_read` and `malformed`, and parsing resumes at the next record.
  - Why not stop with exit 2: one oversized field (long User-Agent, URL, DNS query) would abort the analysis of the whole file. An attacker who can write one such field could blind the tool.
  - Why not raise `csv.field_size_limit()`: the limit is what bounds memory per field. Raising or removing it lets a single row consume arbitrary memory.
- **Invariant (tested):** `rows_read == empty + malformed + filtered + aggregated`. Nothing disappears without a counter.

## 6. Interface and pipeline

```
main: open → csv.reader → read_header → iter_rows → [filter_rows] → iter_keys | iter_values → top_by_count | top_by_value → stdout/stderr
```

The header is read **eagerly** in a separate function. A generator's body only runs at the first `next()`, so header errors inside `iter_rows` would surface late, deep inside aggregation. `main` also needs the header up front to validate the requested columns and to give `DictWriter` its `fieldnames`.

```python
Row = dict[str, str]

@dataclass
class Stats:
    rows_read: int = 0
    empty: int = 0
    malformed: int = 0
    filtered: int = 0
    aggregated: int = 0

class TooManyKeysError(Exception): ...

def read_header(records: Iterator[list[str]]) -> list[str]  # raises ValueError: empty / blank / duplicate
def iter_rows(records: Iterator[list[str]], header: list[str], stats: Stats) -> Iterator[Row]
def filter_rows(rows: Iterable[Row], column: str, value: str, stats: Stats) -> Iterator[Row]
def iter_keys(rows: Iterable[Row], field: str, stats: Stats) -> Iterator[str]
def iter_values(rows: Iterable[Row], field: str, stats: Stats) -> Iterator[tuple[Row, int]]
def top_by_count(keys: Iterable[str], n: int, max_keys: int = 1_000_000) -> list[tuple[str, int]]
def top_by_value(items: Iterable[T], n: int, key: Callable[[T], int]) -> list[T]
```

- Only `main()` calls `open()` / `print()` and returns exit codes. Everything else is pure and testable with `iter([...])`.
- `n < 0` → `ValueError` in the core (argparse rejects it first → exit 2). `n == 0` → `[]`.
- `Stats` is final only after the pipeline is fully consumed. `main` prints the summary after aggregation.
- `top_by_count` / `top_by_value` take the counters they need from `main` (e.g. `stats.aggregated`). Exact placement is decided at the checkpoint.

## 7. Output and exit codes

- **stdout** (results only, safe to pipe):
  - count mode: `key,count` CSV rows
  - value mode: full CSV rows with the header, via `csv.DictWriter`, so the analyst keeps context (timestamp, dst_ip, dst_port…)
- **stderr:** summary (`rows_read, aggregated, filtered, empty, malformed`) and errors.
- **Exit codes:** 0 success (incl. header-only or 0 matches); 1 runtime limit (`--max-keys`) or read error; 2 usage, missing/empty file, bad header, missing column.

## 8. Ties (deterministic, for stable tests and diffable reports)

- **Count mode:** count descending, then key **ascending**, lexical (same as `sort -k1,1nr -k2,2`; note `"10.0.0.1" < "192.168.1.1" < "9.0.0.1"`).
  `heapq.nsmallest(n, counts.items(), key=lambda kv: (-kv[1], kv[0]))`
- **Value mode:** value descending, then first-seen row wins (`heapq.nlargest` is stable; key = the int, never the dict).

## 9. Tests

**Proving streaming**

- One-shot generator into the core functions: catches `len()` / indexing (`TypeError`) and, through output assertions, a second loop over an exhausted generator. Does **not** catch `list(...)` inside the function; the two tests below do.
- Lazy trap: records = header, 1 valid row, then `raise RuntimeError`. `next(iter_rows(...))` returns row 1 without hitting the error.
- Relative memory (`tracemalloc`): `top_by_value(n=10)` on 10k vs 100k generated rows; assert `peak_100k < 2 * peak_10k`.

**Edge cases**

- `n = 0` returns [] immediately instead of iterating through the file; `n < 0` raises ValueError, `n` > distinct keys / rows returns top `distinct keys` values.
- 0-byte file, blank first line, duplicate header, header-only, missing requested column
- ties exactly at position N (both modes)
- `--max-keys`: exactly `max_keys` passes, `max_keys + 1` → exit 1, empty stdout
- `--where` filtering:
  - Case-insensitive match via `casefold()` on both sides (`"Deny"` and `"DENY"` match `"deny"`).
  - Cell value and filter value are both stripped before comparison (`" deny "` matches `"deny "`).
  - Non-matching rows increment `stats.filtered`; if all rows are filtered out, exit `0` with empty `stdout` and the `filtered` count on `stderr`.
- mixed file (short, extra, blank, empty target, non-numeric) → correct result, invariant holds
- BOM header; invalid UTF-8 bytes → processed, not malformed
- oversized field (200 KB) → that record is malformed, records before and after are still processed

## 10. `--top` / `n=0` Contract

- **Core (`top_by_count`):** Accepts `n >= 0`. When `n == 0`, it short-circuits and returns `[]` without consuming `keys`.
- **CLI (`--top`):** Requires `n >= 1` via `argparse` (exits with code `2` on `<= 0`). Because the CLI always prints a `Stats` summary to `stderr`, allowing `--top 0` would bypass the pipeline and mislead the user with `rows_read: 0` on non-empty files.

## 11. Known limitations

- **A stray quote swallows the rest of the file.** CSV allows quoted fields to span lines, and DESIGN keeps `newline=""` to support them. So one unclosed `"` in any cell makes `csv.reader` read every following line into that single field, up to the 128 KB field limit. Observed: a stray quote followed by 5,000 normal rows gives `rows_read=1, malformed=0`. The invariant still holds because it counts records, not physical lines, so the loss is silent. An attacker who can put a `"` into a logged field could hide what is logged after it.
  - Not fixed in v1: rejecting multi-line fields would break legitimate exports.
  - Possible mitigation: report physical lines (`reader.line_num`) as `lines_read` in the summary, so `lines_read=5002, rows_read=1` exposes the problem.
- **Count mode memory is O(distinct keys)**, capped by `--max-keys` (§4). Approximate algorithms (Space-Saving, Count-Min) are out of scope.
- **Values are ASCII digits only.** Negative, fractional, Unicode-digit and thousands-separated values are malformed by design (§5).
