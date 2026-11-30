# brute-force-detector

Finds SSH password brute force that **succeeded**: a burst of failed
password logins from one source IP, followed by a successful login from
that IP. Practice problems #2 (detection) and #8 (CLI) of a SOC detection
track; it consumes [`ssh-log-parser`](../ssh-log-parser) (#1) as a library.

Design decisions and their reasons:
[DESIGN-brute-force.md](DESIGN-brute-force.md) (detection rule) and
[DESIGN-cli.md](DESIGN-cli.md) (CLI and packaging).

## Rule (defaults)

At least 5 failed `password`/`keyboard-interactive` logins from one `src_ip`
within 60 s, then a successful login from the same `src_ip` within 60 s of
the last failure. publickey failures are ignored. One alert per burst.
ATT&CK: T1110.001 (one user tried) or T1110.003 (several), then T1078.

## Install (PowerShell)

```powershell
cd random-related-scripts
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .\ssh-log-parser -e .\brute-force-detector
```

Install both packages **in one command**. `ssh-log-parser` is not on PyPI:
installing `brute-force-detector` alone makes pip look that name up on
public PyPI, where anyone could publish a malicious package with the same
name (dependency confusion). One command makes pip resolve both locally.

This also puts a `bfd` command on your PATH while the venv is active.

## Usage

```powershell
bfd C:\logs\auth.log C:\logs\auth.log.1
bfd C:\logs\auth.log --threshold 10 --window 120 --json > alerts.jsonl
bfd --help
```

| Option             | Default | Meaning                                                  |
| ------------------ | ------- | -------------------------------------------------------- |
| `FILE ...`         |         | one or more log files, any order (rotated logs are fine) |
| `--threshold`      | 5       | failed logins needed (positive integer)                  |
| `--window`         | 60      | seconds the failures must fall within                    |
| `--success-window` | 60      | seconds after the last failure for the success           |
| `--json`           | off     | one JSON object per alert per line (JSON Lines)          |

Example on the bundled sample (`bfd ..\ssh-log-parser\ssh_log_sample.txt`):

```text
[T1110.001] Brute-force from 203.0.113.50 -> web01, web02 (5 failures)
  users_tried:  root
  failures:     2025-03-07T15:50:01+00:00 .. 2025-03-07T15:50:33+00:00
  success:      2025-03-07T15:50:42+00:00 user=root host=web02
[T1110.003] Brute-force from 198.51.100.77 -> app01 (7 failures)
  users_tried:  admin, backup, deploy, guest, oracle (+2 more)
  failures:     2025-03-07T15:52:00+00:00 .. 2025-03-07T15:52:30+00:00
  success:      2025-03-07T15:52:38+00:00 user=deploy host=app01
Processed 36 lines (1 malformed, 10 ignored) -> 2 alerts
```

**stdout carries alerts only** (empty when there are none), so
`--json` output can go straight to `jq` or a log shipper. The summary line,
warnings and errors go to **stderr**. Failure counts and times describe the
qualifying window only, not the whole attack: pivot to your SIEM/EDR for that.

If more than half of the non-blank lines are malformed, `bfd` warns on
stderr (wrong file, a compressed `.gz` log, or a different syslog
timestamp format). `.gz` files are not supported: decompress them first.

### Exit codes

| Code | Meaning                                                                               |
| ---- | ------------------------------------------------------------------------------------- |
| 0    | Run completed, whether alerts were found or not                                       |
| 2    | Bad option (e.g. `--threshold 0`) or unreadable file (missing, folder, no permission) |

Finding alerts is a successful run, not a failure, so scheduled jobs
(Task Scheduler, cron) don't report it as a crash. To check for alerts in a
script, test whether stdout is empty.

## Run the tests

```powershell
python -m pytest brute-force-detector
```

`test_smoke` runs the real `bfd` command, so it needs the install step above.

## Use it as a library

```python
from pathlib import Path

from brute_force import detect
from ssh_log_parser import parse_line

lines = Path("auth.log").read_text(encoding="utf-8").splitlines()
events = [event for line in lines for event in parse_line(line).events]

for alert in detect(events, threshold=5):
    print(alert.src_ip, alert.technique, alert.success_user, alert.success_time)
```

## Known gaps

- Distributed brute force (many IPs -> one user), low-and-slow spraying,
  and window-only alert fields: see [DESIGN-brute-force.md](DESIGN-brute-force.md).
- No stdin and no `.gz` input; the whole input is held in memory
  (fine for one host's logs): see [DESIGN-cli.md](DESIGN-cli.md).
- `ssh-log-parser` only accepts timestamps with 6 microsecond digits
  (rsyslog high-precision format); other formats show up as malformed.
