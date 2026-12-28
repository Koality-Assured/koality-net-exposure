"""CLI contract and exit-code tests for `nexscan`."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
GOLDEN_DIR = Path(__file__).parent / "golden"
SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _run_cli(
    args: list[str], *, stdin_bytes: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    return subprocess.run(
        [sys.executable, "-m", "net_exposure", *args],
        input=stdin_bytes,
        capture_output=True,
        env=env,
        check=False,
    )


def test_cli_parse_stdout_matches_golden_utf8_lf() -> None:
    profile_hash = "0" * 64
    result = _run_cli(
        [
            "parse",
            str(FIXTURES_DIR / "nmap_7_80.xml"),
            "--profile-hash",
            profile_hash,
        ]
    )
    assert result.returncode == 0
    assert result.stderr == b""
    assert b"\r\n" not in result.stdout
    assert result.stdout == (GOLDEN_DIR / "nmap_7_80.inventory.json").read_bytes()


def test_cli_parse_out_file_and_uppercase_profile_hash(tmp_path: Path) -> None:
    out_file = tmp_path / "nested" / "inventory.json"
    result = _run_cli(
        [
            "parse",
            str(FIXTURES_DIR / "nmap_7_92.xml"),
            "--out",
            str(out_file),
            "--profile-hash",
            "A" * 64,
        ]
    )
    assert result.returncode == 0
    data = out_file.read_bytes()
    assert b"\r\n" not in data
    assert f'"profile_hash": "{"a" * 64}"'.encode("utf-8") in data


def test_cli_parse_stdin_byte_identical_to_file() -> None:
    xml_path = FIXTURES_DIR / "nmap_7_99_3.xml"
    file_res = _run_cli(["parse", str(xml_path)])
    stdin_res = _run_cli(["parse", "-"], stdin_bytes=xml_path.read_bytes())

    assert file_res.returncode == 0
    assert stdin_res.returncode == 0
    assert file_res.stdout == stdin_res.stdout


def test_cli_exit_code_2_on_missing_file_and_bad_profile_hash(tmp_path: Path) -> None:
    missing = _run_cli(["parse", str(tmp_path / "missing.xml")])
    assert missing.returncode == 2
    assert b"error:" in missing.stderr

    bad_hash = _run_cli(
        ["parse", str(FIXTURES_DIR / "nmap_7_80.xml"), "--profile-hash", "xyz"]
    )
    assert bad_hash.returncode == 2
    assert b"profile-hash" in bad_hash.stderr

    bad_usage = _run_cli(["unknown-subcommand"])
    assert bad_usage.returncode == 2


def test_cli_exit_code_3_on_malformed_and_xxe_xml(tmp_path: Path) -> None:
    malformed = tmp_path / "bad.xml"
    malformed.write_bytes(b"<nmaprun><unclosed>")
    res_bad = _run_cli(["parse", str(malformed)])
    assert res_bad.returncode == 3
    assert b"error:" in res_bad.stderr

    xxe = tmp_path / "xxe.xml"
    xxe.write_bytes(
        b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        b'<nmaprun version="7.92" xmloutputversion="1.05">&x;</nmaprun>'
    )
    res_xxe = _run_cli(["parse", str(xxe)])
    assert res_xxe.returncode == 3
    assert b"Unsafe XML" in res_xxe.stderr

    huge_int = tmp_path / "huge_int.xml"
    huge_int.write_bytes(
        b'<nmaprun version="7.92" xmloutputversion="1.05" start="'
        + b"1" * 5000
        + b'"/>'
    )
    res_huge = _run_cli(["parse", str(huge_int)])
    assert res_huge.returncode == 3
    assert b"Invalid integer" in res_huge.stderr
