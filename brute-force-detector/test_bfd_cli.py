import gzip
import json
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
    assert "Processed 8 lines (1 malformed" in err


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
