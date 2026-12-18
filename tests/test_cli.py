import io
import json

from uuiddoctor.cli import main

V4 = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
V7 = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"


def test_inspect_one(capsys):
    assert main([V4]) == 0
    out = capsys.readouterr().out
    assert "VALID" in out and "Version 4" in out


def test_inspect_invalid_without_check_still_exit_0(capsys):
    assert main(["bukan-uuid"]) == 0
    assert "INVALID" in capsys.readouterr().out


def test_check_exit_codes(capsys):
    assert main([V4, V7, "--check"]) == 0
    capsys.readouterr()
    assert main([V4, "rusak", "--check"]) == 1
    assert "Summary: 1 valid, 1 invalid, 2 checked." in capsys.readouterr().out


def test_lang_id(capsys):
    assert main([V7, "--lang", "id"]) == 0
    out = capsys.readouterr().out
    assert "Versi 7" in out and "WIB" in out


def test_json_output(capsys):
    assert main([V4, "rusak", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"] == {"valid": 1, "invalid": 1, "total": 2}
    assert data["results"][0]["version"] == 4
    assert data["results"][1]["valid"] is False


def test_stdin_lines(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(V4 + "\n\n" + V7 + "\n"))
    assert main([]) == 0
    assert "Summary: 2 valid, 0 invalid, 2 checked." in capsys.readouterr().out


def test_file_input(capsys, tmp_path):
    path = tmp_path / "ids.txt"
    path.write_text(f"# daftar id\n{V4}\n\nrusak\n", encoding="utf-8")
    assert main(["--file", str(path), "--check"]) == 1
    assert "Summary: 1 valid, 1 invalid, 2 checked." in capsys.readouterr().out


def test_missing_file_exit_2(capsys):
    assert main(["--file", "/tidak/ada.txt"]) == 2
    assert "uuiddoctor:" in capsys.readouterr().err


def test_no_input_exit_2(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main([]) == 2


def test_new_default_v4(capsys):
    assert main(["new"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 1 and lines[0][14] == "4"


def test_new_v7_count(capsys):
    assert main(["new", "--v7", "-n", "3"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 3 and all(line[14] == "7" for line in lines)


def test_new_v1_and_v6(capsys):
    assert main(["new", "--v1"]) == 0
    assert capsys.readouterr().out.strip()[14] == "1"
    assert main(["new", "--v6"]) == 0
    assert capsys.readouterr().out.strip()[14] == "6"


def test_new_bad_count_exit_2(capsys):
    assert main(["new", "-n", "0"]) == 2
