import json
from pathlib import Path

import pytest

from kwcount import main


def write_log(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_match_goes_to_stdout_summary_to_stderr(tmp_path, capsys):
    log = write_log(tmp_path, "app.log", "ERROR a\nok\nERROR b\n")

    code = main(["ERROR", log])

    out, err = capsys.readouterr()
    assert code == 0
    assert out == f"     2  {log}\n"
    assert "Processed 3 lines" in err


def test_missing_file_exits_2_without_traceback(tmp_path, capsys):
    good = write_log(tmp_path, "app.log", "ERROR a\n")
    missing = str(tmp_path / "nope.log")

    code = main(["ERROR", good, missing])

    out, err = capsys.readouterr()
    assert code == 2
    assert out == ""  # good file was read, but nothing printed
    assert err.startswith(f"kwcount: {missing}:")
    assert "Traceback" not in err


@pytest.mark.parametrize("bad", ["0", "-5", "abc"])
def test_bad_min_hits_is_usage_error(tmp_path, capsys, bad):
    log = write_log(tmp_path, "app.log", "ERROR\n")

    with pytest.raises(SystemExit) as exc:  # argparse exits, not returns
        main(["ERROR", log, "--min-hits", bad])

    assert exc.value.code == 2
    assert "--min-hits" in capsys.readouterr().err


def test_json_lines_are_each_parseable(tmp_path, capsys):
    a = write_log(tmp_path, "a.log", "ERROR\n")
    b = write_log(tmp_path, "b.log", "ERROR\nERROR\n")

    main(["ERROR", a, b, "--json"])

    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["hits"] for line in lines] == [1, 2]


def test_non_utf8_byte_does_not_crash(tmp_path, capsys):
    path = tmp_path / "bin.log"
    path.write_bytes(b"ERROR user=ro\xffot\n")

    code = main(["ERROR", str(path)])

    assert code == 0
    assert capsys.readouterr().out.strip().startswith("1")
