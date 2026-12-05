import gzip
import json
import subprocess
from pathlib import Path

import pytest

from bfd_cli import main

# Real sshd line shape that ssh_log_parser accepts.
LINE = (
    "2026-11-25T10:00:{sec:02d}.000000+00:00 {host} sshd[1000]: "
    "{result} password for {user} from {ip} port 50000 ssh2"
)


def auth_line(
    sec: int,
    result: str = "Failed",
    *,
    host: str = "web01",
    user: str = "root",
    ip: str = "203.0.113.5",
) -> str:
    """One sshd auth line at 10:00:<sec>. result: "Failed" or "Accepted"."""
    return LINE.format(sec=sec, result=result, host=host, user=user, ip=ip)


def burst_lines() -> list[str]:
    """5 failures (0..40 s) + success at 50 s: the default rule alerts once."""
    return [auth_line(s) for s in (0, 10, 20, 30, 40)] + [auth_line(50, "Accepted")]


def write_log(tmp_path: Path, name: str, lines: list[str]) -> str:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_one_burst_prints_one_alert_to_stdout(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines())

    code = main([log])

    out, err = capsys.readouterr()
    assert code == 0
    assert out.startswith("[T1110.001] Brute-force from 203.0.113.5 -> web01")
    assert out.count("[T1110") == 1
    assert "Processed 6 lines" in err


def test_no_burst_leaves_stdout_empty(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines()[1:])  # only 4 failures

    code = main([log])

    out, err = capsys.readouterr()
    assert code == 0
    assert out == ""
    assert "-> 0 alerts" in err


def test_valid_file_with_missing_file(tmp_path, capsys):
    good = write_log(tmp_path, "auth.log", burst_lines())
    missing = str(tmp_path / "missing.log")

    code = main([good, missing])
    out, err = capsys.readouterr()
    assert out == ""
    assert err.strip().startswith(f"bfd: {missing}")
    assert code == 2


def test_pass_a_folder_to_args(tmp_path, capsys):
    folder = str(tmp_path)
    code = main([folder])
    assert code == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith(f"bfd: {folder}:")


@pytest.mark.parametrize("bad", ["0", "-5", "abc"])
def test_threshold_bad_values(tmp_path, capsys, bad):
    log = write_log(tmp_path, "auth.log", burst_lines())
    with pytest.raises(SystemExit) as exc:
        main([log, "--threshold", bad])
    out, err = capsys.readouterr()
    assert exc.value.code == 2
    assert out == ""
    assert "must be" in err


def test_json_output(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines())
    code = main([log, "--json"])
    out, err = capsys.readouterr()
    lines = out.splitlines()
    assert code == 0
    records = [json.loads(line) for line in lines]
    assert len(records) == 1
    assert records[0]["src_ip"] == "203.0.113.5"
    assert records[0]["technique"] == "T1110.001"
    assert "Processed 6 lines" in err


def test_malformed_and_non_utf8_lines(tmp_path, capsys):
    raw_lines: list[bytes] = [
        *(line.encode("utf-8") for line in burst_lines()),
        b"not a syslog line at all",
        (auth_line(25, user="BADUSER"))
        .encode("utf-8")
        .replace(b"BADUSER", b"ro\xffot"),
    ]
    path = tmp_path / "auth.log"
    path.write_bytes(b"\n".join(raw_lines) + b"\n")
    code = main([str(path)])
    assert code == 0
    out, err = capsys.readouterr()
    assert out.count("[T1110") == 1
    assert "Processed 8 lines (1 malformed, 1 ignored)" in err


def test_rotated_files_in_reverse_order(tmp_path, capsys):
    older_lines = [auth_line(s) for s in (0, 10, 20)]
    newer_lines = [auth_line(s) for s in (30, 40)] + [auth_line(50, "Accepted")]

    older = write_log(tmp_path, "auth.log.1", older_lines)
    newer = write_log(tmp_path, "auth.log", newer_lines)
    combined = write_log(tmp_path, "combined.log", older_lines + newer_lines)

    split_code = main([newer, older])
    split_out, split_err = capsys.readouterr()

    merged_code = main([combined])
    merged_out, merged_err = capsys.readouterr()

    assert split_code == 0
    assert merged_code == 0
    assert split_out.count("[T1110") == 1
    assert split_out == merged_out
    assert split_err == merged_err


def test_garbage_file(tmp_path, capsys):
    path = tmp_path / "auth.log.gz"
    path.write_bytes(gzip.compress(("\n".join(burst_lines()) + "\n").encode("utf-8")))
    code = main([str(path)])
    out, err = capsys.readouterr()
    assert code == 0
    assert out == ""
    assert "bfd: warning" in err


def test_multi_host_alert_header(tmp_path, capsys):
    log = write_log(
        tmp_path,
        "auth.log",
        [auth_line(s) for s in (0, 10, 20, 30)]
        + [
            auth_line(40, host="web02"),
            auth_line(50, result="Accepted", host="web02"),
        ],
    )
    code = main([log])
    assert code == 0
    out, err = capsys.readouterr()
    assert "1 alert" in err
    assert out.count("web01, web02") == 1


def test_smoke():
    result = subprocess.run(["bfd", "--help"], capture_output=True, text=True)
    assert result.returncode == 0
    assert "usage: bfd" in result.stdout
    assert "--threshold" in result.stdout
    assert "--window" in result.stdout
    assert "--success-window" in result.stdout
    assert "--json" in result.stdout
    assert result.stderr == ""


def test_mutate_threshold(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines())
    code = main([log, "--threshold", "6"])
    out, err = capsys.readouterr()
    assert code == 0
    assert "0 alert" in err
    assert out == ""


def test_mutate_window(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines())
    code = main([log, "--window", "39"])
    out, err = capsys.readouterr()
    assert code == 0
    assert "0 alert" in err
    assert out == ""


def test_mutate_success_window(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines())
    code = main([log, "--success-window", "5"])
    out, err = capsys.readouterr()
    assert code == 0
    assert "0 alerts" in err
    assert out == ""


def test_mutate_malformed(tmp_path, capsys):
    log = write_log(
        tmp_path,
        "auth.log",
        burst_lines()
        + ["malformed auth log line"]
        + [
            "2025-03-07T15:47:19.552010+00:00 example-server sshd[2492205]: Invalid user oracle from 203.0.113.195 port 60112"
        ],
    )
    code = main([log])
    err = capsys.readouterr().err
    assert code == 0
    assert "bfd: warning:" not in err


def test_ignored_lines(tmp_path, capsys):
    log = write_log(
        tmp_path,
        "auth.log",
        [
            "2025-03-07T15:36:18.630644+00:00 example-server systemd-logind[808]: New session 36872 of user root."
        ]
        + [
            "2025-03-07T15:47:19.552010+00:00 example-server sshd[2492205]: Invalid user oracle from 203.0.113.195 port 60112"
        ],
    )
    code = main([log])
    err = capsys.readouterr().err
    assert code == 0
    assert "2 ignored" in err
    assert "bfd: warning:" not in err


def test_alert_with_more_than_5_users(tmp_path, capsys):
    events = [
        auth_line(10, user="root"),
        auth_line(20, user="nam"),
        auth_line(30, user="b"),
        auth_line(40, user="c"),
        auth_line(50, user="d"),
        auth_line(51, user="e"),
        auth_line(55, user="taylor", result="Accepted"),
    ]

    log = write_log(tmp_path, "auth.log", events)
    code = main([log])
    out = capsys.readouterr().out
    assert code == 0
    assert "T1110.003" in out
    assert "+1 more" in out
    assert "root" not in out


@pytest.mark.parametrize(
    ("events", "expected_alert_num", "expected_alert_word"),
    [
        pytest.param(burst_lines(), 1, "alert", id="one alert triggered"),
        pytest.param(
            burst_lines()
            + [auth_line(s) for s in (51, 52, 53, 54, 55)]
            + [auth_line(56, "Accepted")],
            2,
            "alerts",
            id="two alerts triggered",
        ),
    ],
)
def test_single_plural_alert(
    tmp_path, capsys, events, expected_alert_num, expected_alert_word
):
    log = write_log(tmp_path, "auth.log", events)
    code = main([log])
    assert code == 0
    assert capsys.readouterr().err.endswith(
        f"{expected_alert_num} {expected_alert_word}\n"
    )


def test_first_last_failure(tmp_path, capsys):
    log = write_log(tmp_path, "auth.log", burst_lines())
    code = main([log])
    out = capsys.readouterr().out
    assert code == 0
    assert "2026-11-25T10:00:00" in out
    assert "2026-11-25T10:00:40" in out
