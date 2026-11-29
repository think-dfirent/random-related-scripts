# bfd CLI + packaging (#8) — design note v1

Goal: an analyst runs one command, no Python:

    bfd C:\logs\auth.log C:\logs\auth.log.1 --threshold 5

`bfd_cli.py` is a thin glue layer:
files -> `ssh_log_parser.summarize()` -> `brute_force.detect()` -> stdout/stderr.
`brute_force.py` stays pure detection logic (no argparse, no file I/O, no print).

Out of scope for v1: stdin, `.gz` input, config files, subcommands,
typer/click, PyPI, Docker.

## Input

- One or more files (`nargs="+"`). Reason: log rotation produces
  `auth.log`, `auth.log.1`, ... and accepting several is cheap.
- File order does not matter: `detect()` sorts events by timestamp, so
  rotated files given out of order produce the same alerts.
- No stdin in v1. Reason: it needs special-case error handling and file
  names, and analysts almost always point `bfd` at files on disk.
- Files are opened with `encoding="utf-8", errors="backslashreplace"`.
  Reason: real syslog files can contain stray non-UTF-8 bytes (e.g. garbage
  usernames). With the default `errors="strict"`, `UnicodeDecodeError` is
  raised while reading, before #1's parser ever sees the line, and one bad
  byte would abort a 100k-line run. `backslashreplace` keeps the raw byte
  visible as `\xNN` evidence instead of hiding it.

## Errors

- Catch `OSError` (missing file, folder, permission denied), print
  `bfd: {filename}: {strerror}` to stderr, exit `2`, no traceback.
  Reason for catching the parent class: on Windows, opening a folder raises
  `PermissionError`, not `IsADirectoryError`.
- Stop on the first bad file instead of skipping it. Reason: if an analyst
  typos `auth.log.1`, silently skipping it returns the wrong number of
  alerts and nobody notices.
- Execution order: read and parse ALL files -> `detect()` -> print.
  A bad path in file #2 aborts before anything is written to stdout, so
  output is never partial.

## Options

| Option             | Type             | Default | Meaning                                    |
| ------------------ | ---------------- | ------- | ------------------------------------------ |
| `--threshold`      | positive int     | 5       | failures (a count)                         |
| `--window`         | positive int (s) | 60      | seconds the failures must fall within      |
| `--success-window` | positive int (s) | 60      | seconds after the last failure for success |
| `--json`           | flag             | off     | JSON Lines output instead of text          |

Defaults match `detect()`. The CLI converts seconds to `timedelta`.

- Validation: `positive_int(value: str) -> int` passed as `type=` to
  `add_argument()`. It converts to `int` and rejects `<= 0` with
  `argparse.ArgumentTypeError("must be a positive integer")`.
- Reason for `type=` instead of checking after `parse_args()`: argparse
  prints a consistent usage message to stderr and exits `2`, with no extra
  code.

## Output (stdout)

stdout carries alerts only. With 0 alerts, stdout is empty.

### Text (default)

    [T1110.001] Brute-force from 203.0.113.5 -> web01 (5 failures)
      users_tried:  root
      failures:     2026-11-25T10:00:00+00:00 .. 2026-11-25T10:00:40+00:00
      success:      2026-11-25T10:00:50+00:00 user=root host=web01

- Technique first: it is the first thing a SOC analyst wants to see.
- Timestamps use `isoformat()` (`+00:00`), the same as JSON.
- `users_tried` is truncated after 5 users in text mode:
  `admin, guest, root, test, user (+45 more)`. JSON always lists all users.
- Failure fields describe the qualifying window only (see
  DESIGN-brute-force.md), not the whole attack.

### JSON Lines (`--json`)

One JSON object per alert per line (NDJSON), not one JSON array.
Reason: SIEM shippers (Vector, Filebeat) and `jq` read streams line by line,
and 0 alerts leaves stdout empty instead of printing `[]`.

Serialization: `alert_to_dict(alert)` in `bfd_cli.py`, so `brute_force.py`
stays free of output/schema concerns. It:

- converts `datetime` with `.isoformat()`,
- converts `frozenset` with `sorted(...)` for deterministic output,
- includes `technique` explicitly (`dataclasses.asdict()` drops properties).

Field names are a contract with whatever consumes the output: renaming one
later is a breaking change.

## Diagnostics (stderr)

- One run summary line from #1's `Summary` totals:
  `Processed 1,204 lines (3 malformed, 40 ignored) -> 2 alerts`.
  Never call #1's `print_summary()` (it writes to stdout) and never print
  per-line parse errors (a big log would flood the terminal).
- Reason for showing the counts: if the log format changes (e.g. after an
  OS upgrade), lines become malformed and the detector silently finds
  nothing. The counts make that visible.
- Wrong-file warning: if `non_blank > 0 and malformed > non_blank / 2`,
  print `warning: >50% of lines were malformed (wrong file or compressed?)`.
  This catches `.gz`/binary files (almost all lines malformed) without
  false alarms on valid cron/sudo-only rotations (lines are `ignored`,
  not `malformed`).
- Error messages: `OSError` lines and argparse usage errors.

## Exit codes

| Code | Meaning                                                       |
| ---- | ------------------------------------------------------------- |
| 0    | Run completed: alerts found, no alerts, or wrong-file warning |
| 2    | Usage error (argparse) or file error (`OSError`)              |

Reason for `0` with or without alerts: scheduled jobs (Task Scheduler, cron)
treat non-zero as "the job crashed". Finding alerts, or scanning a quiet
rotation, is a successful run.
Trade-off: no grep-style `if bfd auth.log; then ...`. A script that needs to
know whether alerts were found checks whether stdout is non-empty.

## Packaging

Two packages, `ssh-log-parser/` and `brute-force-detector/`.
Trade-off: #1 and #2 stay independent modules (clear for the portfolio, #1
reusable by later detectors), at the cost of a local dependency to install.

`brute-force-detector/pyproject.toml`:

    [project]
    dependencies = ["ssh-log-parser"]

    [project.scripts]
    bfd = "bfd_cli:main"

    [tool.setuptools]
    py-modules = ["brute_force", "bfd_cli"]

- `py-modules` is explicit so setuptools' flat-layout auto-discovery does not
  fail on `similar-idea/` and the test files.
- `main()` lives in `bfd_cli.py`, not `cli.py`: a top-level module named
  `cli` would collide with other installed packages.
- The console-script wrapper calls `sys.exit(main())`, which is why `main()`
  returns an int.

Install (documented in README.md), both packages in one command:

    pip install -e .\ssh-log-parser -e .\brute-force-detector

Reason: `ssh-log-parser` is not on PyPI. Installing the detector alone makes
pip look the name up on public PyPI, where anyone could register a
malicious `ssh-log-parser` (dependency confusion). One combined command
makes pip resolve both locally.

## Testing

- `main(argv: list[str] | None = None) -> int` is called directly from
  pytest: `tmp_path` for log files, `capsys` to assert stdout and stderr
  separately. No subprocess per case: faster, and `breakpoint()` works.
- One subprocess smoke test (`bfd --help`) proves `[project.scripts]` wired
  up the `bfd` command.

Test table (written before code; exit code, stdout, stderr per row):

| Case                                  | Exit | stdout                                       | stderr                           |
| ------------------------------------- | ---- | -------------------------------------------- | -------------------------------- |
| 1 burst + success                     | 0    | 1 alert                                      | summary                          |
| no burst                              | 0    | empty                                        | summary                          |
| missing file                          | 2    | empty                                        | `bfd: <path>: ...`, no traceback |
| folder instead of file                | 2    | empty                                        | `bfd: <path>: ...`, no traceback |
| `--threshold 0` / `-5` / `abc`        | 2    | empty                                        | usage error                      |
| `--json`                              | 0    | each line `json.loads`-able, has `technique` | summary                          |
| malformed + non-UTF-8 lines + 1 burst | 0    | 1 alert                                      | summary with counts              |
| two rotated files, out of order       | 0    | same alerts as one merged file               | summary                          |
| garbage / `.gz` file                  | 0    | empty                                        | summary + wrong-file warning     |

## Known gaps

- No stdin, no `.gz` support (decompress first).
- Whole input held in memory (fine for single-host log files).
- Text output format is for humans and may change; JSON field names are the
  stable interface.
