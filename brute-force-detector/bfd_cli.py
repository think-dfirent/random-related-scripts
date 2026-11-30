"""bfd: brute-force detector CLI (#8). Design: DESIGN-cli.md.

Thin glue: files -> ssh_log_parser.summarize() -> brute_force.detect()
-> stdout (alerts) / stderr (summary, warnings, errors).
"""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from brute_force import Alert, detect  # noqa: F401  (used once you fill main)
from ssh_log_parser import SshEvent, summarize  # noqa: F401

MAX_USERS_IN_TEXT = 5


@dataclass(frozen=True, slots=True)
class RunStats:
    """Totals across ALL input files, for the stderr summary and warning."""

    lines: int
    non_blank: int
    malformed: int
    ignored: int


def positive_int(value: str) -> int:
    """argparse type=: int > 0, else ArgumentTypeError (see kwcount)."""
    try:
        num = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} must be a number") from None
    if num <= 0:
        raise argparse.ArgumentTypeError(f"{num} must be a positive number")
    return num


def build_parser() -> argparse.ArgumentParser:
    """files (nargs="+"), --threshold, --window, --success-window, --json."""
    parser = argparse.ArgumentParser(prog="bfd", description=__doc__)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--threshold", type=positive_int, default=5)
    parser.add_argument("--window", type=positive_int, default=60)
    parser.add_argument("--success-window", type=positive_int, default=60)
    parser.add_argument("--json", action="store_true")
    return parser


def load_events(paths: Sequence[str]) -> tuple[list[SshEvent], RunStats]:
    """Read and parse every file; return all events + totals.

    Raises OSError on the first unreadable path. Does NOT print anything:
    main() decides what an error means.
    Hint: call summarize() once per file, then add up the counts.
    """
    ignored, malformed, lines, non_blank = 0, 0, 0, 0
    events: list[SshEvent] = []
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="backslashreplace") as file:
            summary = summarize(file)
            ignored += len(summary.ignored)
            malformed += len(summary.malformed)
            lines += summary.lines_read
            non_blank += summary.lines_read - summary.blank_lines
            events.extend(summary.events)

    return (
        events,
        RunStats(
            lines=lines, non_blank=non_blank, malformed=malformed, ignored=ignored
        ),
    )


def is_probably_wrong_file(stats: RunStats) -> bool:
    """True when more than half of the non-blank lines are malformed."""
    return stats.non_blank > 0 and stats.non_blank / 2 < stats.malformed


def alert_to_dict(alert: Alert) -> dict[str, Any]:
    """JSON-safe dict: isoformat() datetimes, sorted lists, + technique."""
    hostnames: frozenset[str] = alert.hostnames
    user_tried: frozenset[str] = alert.users_tried
    sorted_hostnames: list[str] = sorted(hostnames)
    sorted_user_tried: list[str] = sorted(user_tried)

    return {
        "src_ip": alert.src_ip,
        "first_failure": alert.first_failure.isoformat(),
        "last_failure": alert.last_failure.isoformat(),
        "failure_count": alert.failure_count,
        "users_tried": sorted_user_tried,
        "hostnames": sorted_hostnames,
        "success_time": alert.success_time.isoformat(),
        "success_user": alert.success_user,
        "success_hostname": alert.success_hostname,
        "technique": alert.technique,
    }


def format_alert(alert: Alert) -> str:
    """The 4-line text block from DESIGN-cli.md (no trailing newline)."""
    hosts_text = ", ".join(sorted(alert.hostnames))
    sorted_users = sorted(alert.users_tried)
    if len(sorted_users) > MAX_USERS_IN_TEXT:
        shown = ", ".join(sorted_users[:MAX_USERS_IN_TEXT])
        extra = len(sorted_users) - MAX_USERS_IN_TEXT
        users_text = f"{shown} (+{extra} more)"
    else:
        users_text = ", ".join(sorted_users)

    return "\n".join(
        [
            f"[{alert.technique}] Brute-force from {alert.src_ip} -> {alert.success_hostname} ({alert.failure_count} failures)",
            f"  users_tried:  {users_text}",
            f"  failures:     {alert.first_failure.isoformat()} .. {alert.last_failure.isoformat()}",
            f"  success:      {alert.success_time.isoformat()} user={alert.success_user} host={alert.success_hostname}",
        ]
    )


def main(argv: Sequence[str] | None = None) -> int:
    """1) parse args  2) load ALL files (OSError -> stderr, return 2)
    3) detect()  4) alerts -> stdout  5) summary (+ warning) -> stderr
    6) return 0
    """
    args = build_parser().parse_args(argv)
    try:
        ssh_events, stats = load_events(args.files)
    except OSError as error:
        print(f"bfd: {error.filename}: {error.strerror}", file=sys.stderr)
        return 2

    alerts: list[Alert] = detect(
        ssh_events,
        threshold=args.threshold,
        window=timedelta(seconds=args.window),
        success_window=timedelta(seconds=args.success_window),
    )
    for alert in alerts:
        if args.json:
            print(json.dumps(alert_to_dict(alert)))
        else:
            print(format_alert(alert))
    alert_string = "alert" if len(alerts) == 1 else "alerts"
    print(
        f"Processed {stats.lines} lines ({stats.malformed} malformed, {stats.ignored} ignored) -> {len(alerts)} {alert_string}",
        file=sys.stderr,
    )
    if is_probably_wrong_file(stats):
        print(
            "bfd: warning: over 50% of non-blank lines are malformed (wrong file format?)",
            file=sys.stderr,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
