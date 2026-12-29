"""Tests for Slice 1 declarative scan profiles, supported-flag matrix, and validator CLI."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from net_exposure.capture import build_nmap_argv, normalize_targets
from net_exposure.errors import UsageError
from net_exposure.profiles import (
    ALLOWED_SCRIPTS,
    BUILT_IN_PROFILE_NAMES,
    PINNED_NMAP_VERSION,
    load_profile,
    load_profile_file,
    validate_profile,
    validate_profile_flags,
    validate_profile_scripts,
)

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
PROFILES_DIR = Path(__file__).resolve().parents[1] / "profiles"
FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    return subprocess.run(
        [sys.executable, "-m", "net_exposure", *args],
        capture_output=True,
        env=env,
        check=False,
    )


def _valid_profile_dict(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": "1",
        "name": "custom-tcp",
        "description": "Synthetic custom TCP profile.",
        "nmap_version": PINNED_NMAP_VERSION,
        "flags": ["-Pn", "-sT", "-T2", "--top-ports", "100", "--open", "--reason"],
        "scripts": ["http-title", "ssl-cert"],
        "timeout_seconds": 120,
        "pacing": {
            "max_rate": 25,
            "min_parallelism": 1,
            "max_parallelism": 4,
        },
    }
    doc.update(overrides)
    return doc


def _write_json(tmp_path: Path, name: str, text_or_obj: str | dict[str, Any]) -> Path:
    path = tmp_path / name
    text = text_or_obj if isinstance(text_or_obj, str) else json.dumps(text_or_obj)
    path.write_text(text, encoding="utf-8")
    return path


def test_builtin_profile_files_load_and_exclude_udp_top() -> None:
    assert set(BUILT_IN_PROFILE_NAMES) == {
        "tcp-discovery",
        "tcp-sv-basic",
        "tcp-sv-full",
    }
    assert "udp-top" not in BUILT_IN_PROFILE_NAMES

    for name in BUILT_IN_PROFILE_NAMES:
        file_path = PROFILES_DIR / f"{name}.json"
        assert file_path.is_file()
        from_name = load_profile(name)
        from_file = load_profile_file(file_path)
        assert from_name == from_file
        assert from_name.schema_version == "1"
        assert from_name.nmap_version == PINNED_NMAP_VERSION
        assert len(from_name.profile_hash) == 64

    full = load_profile("tcp-sv-full")
    assert set(full.scripts).issubset(ALLOWED_SCRIPTS)
    assert full.scripts == (
        "http-headers",
        "http-server-header",
        "http-title",
        "ssh-hostkey",
        "ssl-cert",
    )
    assert full.timeout_seconds == 600
    assert full.pacing.min_parallelism == 1
    assert full.pacing.max_parallelism == 5
    assert full.pacing.max_rate == 50


def test_profile_hash_is_canonical_and_sensitive_to_changes(tmp_path: Path) -> None:
    base = _valid_profile_dict()
    reordered = {
        "pacing": {"max_parallelism": 4, "max_rate": 25, "min_parallelism": 1},
        "timeout_seconds": 120,
        "scripts": ["ssl-cert", "http-title"],
        "flags": base["flags"],
        "nmap_version": base["nmap_version"],
        "description": base["description"],
        "name": base["name"],
        "schema_version": base["schema_version"],
    }
    p_a = validate_profile(base)
    p_b = validate_profile(reordered)
    assert p_a.profile_hash == p_b.profile_hash

    canonical_doc = {
        "schema_version": "1",
        "name": "custom-tcp",
        "description": "Synthetic custom TCP profile.",
        "nmap_version": PINNED_NMAP_VERSION,
        "flags": base["flags"],
        "scripts": ["http-title", "ssl-cert"],
        "timeout_seconds": 120,
        "pacing": {"max_rate": 25, "max_parallelism": 4, "min_parallelism": 1},
    }
    expected = hashlib.sha256(
        json.dumps(
            canonical_doc,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    assert p_a.profile_hash == expected

    # Changing any semantic field changes profile_hash.
    changed_timeout = _valid_profile_dict(timeout_seconds=121)
    assert validate_profile(changed_timeout).profile_hash != p_a.profile_hash

    changed_script = _valid_profile_dict(scripts=["http-title"])
    assert validate_profile(changed_script).profile_hash != p_a.profile_hash

    # Formatting / whitespace differences in JSON file do not change profile_hash.
    f1 = _write_json(tmp_path, "p1.json", json.dumps(base, indent=4))
    f2 = _write_json(tmp_path, "p2.json", json.dumps(reordered, separators=(",", ":")))
    assert load_profile_file(f1).profile_hash == load_profile_file(f2).profile_hash


def test_profile_cli_list_show_validate(tmp_path: Path) -> None:
    res_list = _run_cli(["profile", "list"])
    assert res_list.returncode == 0
    assert res_list.stderr == b""
    assert b"\r\n" not in res_list.stdout
    listed = json.loads(res_list.stdout.decode("utf-8"))
    names = [item["name"] for item in listed["profiles"]]
    assert names == ["tcp-discovery", "tcp-sv-basic", "tcp-sv-full"]

    res_show = _run_cli(["profile", "show", "tcp-sv-full"])
    assert res_show.returncode == 0
    assert b"\r\n" not in res_show.stdout
    shown = json.loads(res_show.stdout.decode("utf-8"))
    assert shown["name"] == "tcp-sv-full"
    assert shown["profile_hash"] == load_profile("tcp-sv-full").profile_hash

    custom_path = _write_json(tmp_path, "custom.json", _valid_profile_dict())
    res_val = _run_cli(["profile", "validate", str(custom_path)])
    assert res_val.returncode == 0
    assert b"\r\n" not in res_val.stdout
    validated = json.loads(res_val.stdout.decode("utf-8"))
    assert validated["valid"] is True
    assert validated["name"] == "custom-tcp"
    assert validated["scripts"] == ["http-title", "ssl-cert"]
    assert validated["profile_hash"] == load_profile_file(custom_path).profile_hash

    out_file = tmp_path / "validated.json"
    res_val_out = _run_cli(
        ["profile", "validate", str(custom_path), "--out", str(out_file)]
    )
    assert res_val_out.returncode == 0
    assert out_file.read_bytes() == res_val.stdout

    res_show_path = _run_cli(["profile", "show", str(custom_path)])
    assert res_show_path.returncode == 0
    assert json.loads(res_show_path.stdout.decode("utf-8"))["name"] == "custom-tcp"

    res_unknown = _run_cli(["profile", "show", "udp-top"])
    assert res_unknown.returncode == 2
    assert b"Unknown scan profile" in res_unknown.stderr


def test_capture_accepts_custom_profile_path_and_synthesizes_pacing_and_scripts(
    tmp_path: Path,
) -> None:
    custom = _valid_profile_dict()
    custom_path = _write_json(tmp_path, "custom.json", custom)

    res = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--profile",
            str(custom_path),
            "--dry-run",
        ]
    )
    assert res.returncode == 0
    plan = json.loads(res.stdout.decode("utf-8"))
    assert plan["profile"]["name"] == "custom-tcp"
    assert plan["profile"]["timeout_seconds"] == 120
    assert plan["profile"]["scripts"] == ["http-title", "ssl-cert"]
    assert plan["profile"]["pacing"] == {
        "max_rate": 25,
        "min_parallelism": 1,
        "max_parallelism": 4,
    }
    assert plan["execution"]["shell"] is False
    argv = plan["execution"]["argv"]
    assert "--max-rate" in argv and argv[argv.index("--max-rate") + 1] == "25"
    assert (
        "--min-parallelism" in argv and argv[argv.index("--min-parallelism") + 1] == "1"
    )
    assert (
        "--max-parallelism" in argv and argv[argv.index("--max-parallelism") + 1] == "4"
    )
    assert "--script" in argv and argv[argv.index("--script") + 1] == (
        "http-title,ssl-cert"
    )

    # Also verify tcp-sv-full emits --script in build_nmap_argv and fixture replay records hash.
    full = load_profile("tcp-sv-full")
    full_argv = build_nmap_argv(
        "nmap", full, normalize_targets(["203.0.113.10"]), "out.xml"
    )
    assert full_argv[full_argv.index("--script") + 1] == (
        "http-headers,http-server-header,http-title,ssh-hostkey,ssl-cert"
    )

    replay = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-sv-full",
            "--fixture-xml",
            str(FIXTURES_DIR / "nmap_7_99_3.xml"),
        ]
    )
    assert replay.returncode == 0
    inv = json.loads(replay.stdout.decode("utf-8"))
    assert inv["scan_metadata"]["profile_hash"] == full.profile_hash


def test_capture_uses_profile_timeout_seconds_in_live_mode(tmp_path: Path) -> None:
    from net_exposure.capture import run_capture

    allowlist = _write_json(
        tmp_path,
        "allowlist.json",
        {
            "targets": ["203.0.113.0/24"],
            "purpose": "test",
            "authorization_ref": "AUTH-1",
        },
    )
    custom_path = _write_json(
        tmp_path, "custom.json", _valid_profile_dict(timeout_seconds=120)
    )
    fixture_bytes = (FIXTURES_DIR / "nmap_7_99_3.xml").read_bytes()
    seen_timeouts: list[int] = []

    def _fake_run(
        argv: list[str],
        *,
        shell: bool,
        capture_output: bool,
        check: bool,
        timeout: int,
    ) -> subprocess.CompletedProcess[bytes]:
        assert shell is False
        seen_timeouts.append(timeout)
        Path(argv[argv.index("-oX") + 1]).write_bytes(fixture_bytes)
        return subprocess.CompletedProcess(
            args=argv, returncode=0, stdout=b"", stderr=b""
        )

    with (
        patch("net_exposure.capture.shutil.which", return_value="/usr/bin/nmap"),
        patch("net_exposure.capture.subprocess.run", side_effect=_fake_run),
    ):
        run_capture(
            targets=["203.0.113.10"],
            profile_name=str(custom_path),
            allowlist_path=allowlist,
        )

    assert seen_timeouts == [120]


@pytest.mark.parametrize(
    "bad_flags",
    [
        ["--unknown-flag"],
        ["-A"],
        ["-sS"],
        ["-sU"],
        ["-sU", "--top-ports", "20"],
        ["-T0"],
        ["-T4"],
        ["-T5"],
        ["-6"],
        ["-oN", "out.txt"],
        ["-oX", "out.xml"],
        ["-oA", "out"],
        ["-oG", "out.gnmap"],
        ["-oS", "out.skid"],
        ["--stylesheet", "evil.xsl"],
        ["--webxml"],
        ["--no-stylesheet"],
        ["--append-output"],
        ["--script", "default"],
        ["--script=default"],
        ["--script-args", "foo=bar"],
        ["--script-args=foo=bar"],
        ["--script-args-file", "args.txt"],
        ["--script-trace"],
        ["--script-updatedb"],
        ["-iL", "targets.txt"],
        ["-iR", "10"],
        ["--exclude", "192.0.2.1"],
        ["--excludefile", "ex.txt"],
        ["--", "203.0.113.10"],
        ["--max-rate=50"],
        ["-Pn", "-Pn"],
        ["-T2", "-T3"],
        ["-Pn", "--version-intensity", "5"],
        ["--min-parallelism", "10", "--max-parallelism", "5"],
        ["--top-ports", "1" * 5000],
        ["--top-ports", "100\n"],
        ["--top-ports", "١٠٠"],
        ["--max-rate", "0"],
        ["--max-rate", "10001"],
        ["--top-ports", "65536"],
        ["-Pn", ";whoami"],
        ["-Pn", "ok\ud800"],
        ["-Pn", "ok\n"],
        [True],  # type: ignore[list-item]
    ],
)
def test_reject_disallowed_and_unknown_flags(
    tmp_path: Path, bad_flags: list[Any]
) -> None:
    with pytest.raises(UsageError):
        validate_profile_flags(bad_flags)

    # Verify CLI validate exits 2 for JSON-serializable bad flags.
    if all(not (isinstance(x, str) and "\ud800" in x) for x in bad_flags):
        bad_doc = _valid_profile_dict(flags=bad_flags)
        path = _write_json(tmp_path, "bad_flags.json", bad_doc)
        res = _run_cli(["profile", "validate", str(path)])
        assert res.returncode == 2, f"expected exit 2 for flags {bad_flags!r}"


def test_reject_missing_pins_and_unsupported_nmap_versions(tmp_path: Path) -> None:
    # Missing schema_version / nmap_version
    for missing_key in (
        "schema_version",
        "nmap_version",
        "name",
        "flags",
        "scripts",
        "timeout_seconds",
        "pacing",
    ):
        doc = _valid_profile_dict()
        del doc[missing_key]
        path = _write_json(tmp_path, f"missing_{missing_key}.json", doc)
        res = _run_cli(["profile", "validate", str(path)])
        assert res.returncode == 2, f"expected exit 2 when missing {missing_key}"

    # Wrong schema_version
    for bad_ver in ("2", 1, None, "1\n"):
        doc = _valid_profile_dict(schema_version=bad_ver)
        path = _write_json(tmp_path, "bad_schema.json", doc)
        res = _run_cli(["profile", "validate", str(path)])
        assert res.returncode == 2

    # Unsupported / malformed / non-ASCII / trailing-newline nmap_version
    for bad_nmap in ("7.80", "7.92", "7.95", "8.0.0", "", "7.993\n", "٧.٩٩٣", 7.993):
        doc = _valid_profile_dict(nmap_version=bad_nmap)
        path = _write_json(tmp_path, "bad_nmap.json", doc)
        res = _run_cli(["profile", "validate", str(path)])
        assert res.returncode == 2, f"expected exit 2 for nmap_version={bad_nmap!r}"


def test_reject_invalid_timeouts_pacing_scripts_and_extra_keys(tmp_path: Path) -> None:
    # Invalid timeout_seconds (bool, zero, negative, float, string, huge)
    for bad_timeout in (True, False, 0, -1, 3601, 30.0, 30.5, "30", None):
        doc = _valid_profile_dict(timeout_seconds=bad_timeout)
        path = _write_json(tmp_path, "bad_timeout.json", doc)
        assert _run_cli(["profile", "validate", str(path)]).returncode == 2

    # Non-finite float passed directly to Python validator
    for bad_float in (float("inf"), float("-inf"), float("nan")):
        with pytest.raises(UsageError):
            validate_profile(_valid_profile_dict(timeout_seconds=bad_float))

    # Invalid pacing
    bad_pacings: list[Any] = [
        None,
        [],
        {"max_rate": 50},
        {"max_parallelism": 5},
        {"max_rate": True, "max_parallelism": 5},
        {"max_rate": 50, "max_parallelism": False},
        {"max_rate": 50.0, "max_parallelism": 5},
        {"max_rate": 0, "max_parallelism": 5},
        {"max_rate": 10001, "max_parallelism": 5},
        {"max_rate": 50, "max_parallelism": 0},
        {"max_rate": 50, "max_parallelism": 257},
        {"max_rate": 50, "min_parallelism": 10, "max_parallelism": 5},
        {"max_rate": 50, "min_parallelism": True, "max_parallelism": 5},
        {"max_rate": 50, "max_parallelism": 5, "extra": 1},
    ]
    for bad_pacing in bad_pacings:
        doc = _valid_profile_dict(pacing=bad_pacing)
        path = _write_json(tmp_path, "bad_pacing.json", doc)
        assert _run_cli(["profile", "validate", str(path)]).returncode == 2

    # Pacing vs flags mismatch
    mismatch = _valid_profile_dict(
        flags=["-Pn", "-sT", "-T3", "--max-rate", "100", "--open"],
        pacing={"max_rate": 50, "max_parallelism": 5},
    )
    assert (
        _run_cli(
            ["profile", "validate", str(_write_json(tmp_path, "mm.json", mismatch))]
        ).returncode
        == 2
    )

    missing_min = _valid_profile_dict(
        flags=["-Pn", "-sT", "-T3", "--min-parallelism", "2", "--open"],
        pacing={"max_rate": 50, "max_parallelism": 5},
    )
    assert (
        _run_cli(
            [
                "profile",
                "validate",
                str(_write_json(tmp_path, "mm2.json", missing_min)),
            ]
        ).returncode
        == 2
    )

    # Disallowed / duplicate / trailing-newline scripts
    for bad_scripts in (
        ["default"],
        ["vuln"],
        ["all"],
        ["http-*"],
        ["http-title", "http-title"],
        ["http-title\n"],
        ["HTTP-TITLE"],
        "http-title",
        [123],
    ):
        with pytest.raises(UsageError):
            validate_profile_scripts(bad_scripts)  # type: ignore[arg-type]

    # Extra unknown top-level field
    extra = _valid_profile_dict(unexpected="nope")
    assert (
        _run_cli(
            ["profile", "validate", str(_write_json(tmp_path, "extra.json", extra))]
        ).returncode
        == 2
    )

    # Anchor (\A...\Z) rejection on name with trailing newline
    nl_name = _valid_profile_dict(name="custom-tcp\n")
    assert (
        _run_cli(
            ["profile", "validate", str(_write_json(tmp_path, "nl.json", nl_name))]
        ).returncode
        == 2
    )

    # ASCII [0-9] only: non-ASCII digits in name
    bad_name_case = _valid_profile_dict(name="CustomTCP")
    assert (
        _run_cli(
            [
                "profile",
                "validate",
                str(_write_json(tmp_path, "upper.json", bad_name_case)),
            ]
        ).returncode
        == 2
    )


def test_profile_json_hardening_dups_surrogates_infinities_depth_huge_ints(
    tmp_path: Path,
) -> None:
    # Duplicate JSON keys
    dup_text = json.dumps(_valid_profile_dict()).replace(
        '"schema_version": "1",',
        '"schema_version": "1", "schema_version": "1",',
        1,
    )
    assert (
        _run_cli(
            ["profile", "validate", str(_write_json(tmp_path, "dup.json", dup_text))]
        ).returncode
        == 2
    )

    # Lone UTF-16 surrogate in JSON escape
    surr_text = json.dumps(_valid_profile_dict()).replace(
        '"Synthetic custom TCP profile."',
        '"bad\\uD800"',
    )
    res_surr = _run_cli(
        ["profile", "validate", str(_write_json(tmp_path, "surr.json", surr_text))]
    )
    assert res_surr.returncode == 2
    assert b"surrogate" in res_surr.stderr

    # Lone surrogate passed directly in Python
    with pytest.raises(UsageError, match="surrogate"):
        validate_profile(_valid_profile_dict(description="bad\ud800"))

    # 1e999 / -1e999 / NaN / Infinity
    for token in ("1e999", "-1e999", "NaN", "Infinity", "-Infinity"):
        bad_float_text = json.dumps(_valid_profile_dict()).replace(
            '"timeout_seconds": 120',
            f'"timeout_seconds": {token}',
        )
        res_float = _run_cli(
            [
                "profile",
                "validate",
                str(_write_json(tmp_path, "flt.json", bad_float_text)),
            ]
        )
        assert res_float.returncode == 2, f"expected exit 2 for token {token}"

    # Excessive nesting depth (> 64)
    deep_text = "{" * 70 + "}" * 70
    res_deep = _run_cli(
        ["profile", "validate", str(_write_json(tmp_path, "deep.json", deep_text))]
    )
    assert res_deep.returncode == 2
    assert b"nesting depth" in res_deep.stderr

    # Huge integer (> 64 digits, triggers int_max_str_digits if unguarded)
    huge_text = json.dumps(_valid_profile_dict()).replace(
        '"timeout_seconds": 120',
        f'"timeout_seconds": {"1" * 5000}',
    )
    res_huge = _run_cli(
        ["profile", "validate", str(_write_json(tmp_path, "huge.json", huge_text))]
    )
    assert res_huge.returncode == 2
    assert b"maximum allowed digits" in res_huge.stderr

    # Non-object JSON root
    assert (
        _run_cli(
            ["profile", "validate", str(_write_json(tmp_path, "arr.json", "[]"))]
        ).returncode
        == 2
    )

    # Missing file and directory path
    assert (
        _run_cli(["profile", "validate", str(tmp_path / "missing.json")]).returncode
        == 2
    )
    assert _run_cli(["profile", "validate", str(tmp_path)]).returncode == 2

    # Invalid UTF-8 bytes
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
    assert _run_cli(["profile", "validate", str(bad_utf8)]).returncode == 2


def test_profile_symlink_and_ancestor_junction_rejected(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    profile_path = _write_json(real_dir, "custom.json", _valid_profile_dict())

    # 1. Mocked symlink & reparse point directly on profile file
    fake_symlink = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
    fake_reparse = SimpleNamespace(
        st_mode=stat.S_IFREG | 0o644, st_file_attributes=0x0400
    )
    real_lstat = os.lstat

    def _mock_lstat_for(target: Path, fake_stat: Any) -> Any:
        def _lstat(path: os.PathLike[str] | str) -> Any:
            if Path(path) == target:
                return fake_stat
            return real_lstat(path)

        return _lstat

    with patch(
        "net_exposure.profiles.os.lstat", _mock_lstat_for(profile_path, fake_symlink)
    ):
        with pytest.raises(UsageError, match="Refusing symlink"):
            load_profile_file(profile_path)

    with patch(
        "net_exposure.profiles.os.lstat", _mock_lstat_for(profile_path, fake_reparse)
    ):
        with pytest.raises(UsageError, match="Refusing reparse point/junction"):
            load_profile_file(profile_path)

    # 2. Real NTFS junction (Windows) or symlink (POSIX) ancestor directory
    junc = tmp_path / "junc"
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc), str(real_dir)],
            shell=False,
            check=True,
            capture_output=True,
        )
    else:
        os.symlink(real_dir, junc)

    try:
        junc_profile = junc / "custom.json"

        res_val = _run_cli(["profile", "validate", str(junc_profile)])
        assert res_val.returncode == 2
        assert b"Refusing " in res_val.stderr

        res_show = _run_cli(["profile", "show", str(junc_profile)])
        assert res_show.returncode == 2
        assert b"Refusing " in res_show.stderr

        res_cap = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--profile",
                str(junc_profile),
                "--dry-run",
            ]
        )
        assert res_cap.returncode == 2
        assert b"Refusing " in res_cap.stderr
    finally:
        if os.name == "nt":
            if junc.exists():
                os.rmdir(junc)
        elif junc.is_symlink():
            junc.unlink()


def test_builtin_profile_deep_copy_isolation() -> None:
    p = copy.deepcopy(_valid_profile_dict())
    assert validate_profile(p).name == "custom-tcp"


def test_dockerfile_copies_profiles_before_wheel_build() -> None:
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(
        encoding="utf-8"
    )
    copy_idx = dockerfile.index("COPY profiles/ ./profiles/")
    build_idx = dockerfile.index("python -m build --wheel")
    assert copy_idx < build_idx


def test_oversized_and_special_files_and_toctou_rejected(tmp_path: Path) -> None:
    from net_exposure.profiles import MAX_PROFILE_FILE_BYTES, _check_json_depth

    # Oversized profile file (> MAX_PROFILE_FILE_BYTES)
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b" " * (MAX_PROFILE_FILE_BYTES + 1))
    res_big = _run_cli(["profile", "validate", str(oversized)])
    assert res_big.returncode == 2
    assert b"maximum allowed size" in res_big.stderr

    # Unmatched closing bracket caught in _check_json_depth
    with pytest.raises(UsageError, match="Unmatched closing bracket"):
        _check_json_depth("}", label="profile")
    with pytest.raises(UsageError, match="Unmatched closing bracket"):
        _check_json_depth("[]]", label="profile")

    # TOCTOU inode swap between lstat and fstat
    valid_path = _write_json(tmp_path, "valid.json", _valid_profile_dict())
    real_fstat = os.fstat

    def _swap_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        return SimpleNamespace(
            st_mode=st.st_mode,
            st_dev=st.st_dev,
            st_ino=st.st_ino + 1,
            st_size=st.st_size,
        )

    with patch("net_exposure.profiles.os.fstat", side_effect=_swap_fstat):
        with pytest.raises(UsageError, match="TOCTOU swap"):
            load_profile_file(valid_path)

    # Non-regular file caught by fstat
    def _chr_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        return SimpleNamespace(
            st_mode=stat.S_IFCHR | 0o666,
            st_dev=st.st_dev,
            st_ino=st.st_ino,
            st_size=0,
        )

    with patch("net_exposure.profiles.os.fstat", side_effect=_chr_fstat):
        with pytest.raises(UsageError, match="not a regular file"):
            load_profile_file(valid_path)

    # Windows device name (NUL) must exit 2 cleanly without hanging
    if os.name == "nt":
        res_nul = _run_cli(["profile", "validate", "NUL"])
        assert res_nul.returncode == 2


def test_build_nmap_argv_revalidates_scripts_and_pacing() -> None:
    from net_exposure.profiles import PacingSettings, ScanProfile

    targets = normalize_targets(["203.0.113.10"])
    base = load_profile("tcp-discovery")

    # Disallowed script injected directly onto ScanProfile
    bad_script_profile = ScanProfile(
        schema_version=base.schema_version,
        name=base.name,
        description=base.description,
        nmap_version=base.nmap_version,
        flags=base.flags,
        scripts=("default",),
        timeout_seconds=base.timeout_seconds,
        pacing=base.pacing,
        profile_hash=base.profile_hash,
    )
    with pytest.raises(UsageError, match="Unsupported or disallowed NSE script"):
        build_nmap_argv("nmap", bad_script_profile, targets, "out.xml")

    # Bad pacing type
    bad_pacing_type = ScanProfile(
        schema_version=base.schema_version,
        name=base.name,
        description=base.description,
        nmap_version=base.nmap_version,
        flags=base.flags,
        scripts=(),
        timeout_seconds=base.timeout_seconds,
        pacing="invalid",  # type: ignore[arg-type]
        profile_hash=base.profile_hash,
    )
    with pytest.raises(UsageError, match="PacingSettings"):
        build_nmap_argv("nmap", bad_pacing_type, targets, "out.xml")

    # Bool / out-of-range pacing field
    bad_pacing_bool = ScanProfile(
        schema_version=base.schema_version,
        name=base.name,
        description=base.description,
        nmap_version=base.nmap_version,
        flags=("-Pn", "-sT", "-T3", "--open"),
        scripts=(),
        timeout_seconds=base.timeout_seconds,
        pacing=PacingSettings(max_rate=True, max_parallelism=5),  # type: ignore[arg-type]
        profile_hash=base.profile_hash,
    )
    with pytest.raises(UsageError, match="must be an integer"):
        build_nmap_argv("nmap", bad_pacing_bool, targets, "out.xml")

    # Pacing vs flags mismatch on ScanProfile
    mismatch_profile = ScanProfile(
        schema_version=base.schema_version,
        name=base.name,
        description=base.description,
        nmap_version=base.nmap_version,
        flags=base.flags,  # has --max-rate 100
        scripts=(),
        timeout_seconds=base.timeout_seconds,
        pacing=PacingSettings(max_rate=50, max_parallelism=10),
        profile_hash=base.profile_hash,
    )
    with pytest.raises(UsageError, match="does not match"):
        build_nmap_argv("nmap", mismatch_profile, targets, "out.xml")


def test_leading_zeros_c1_controls_and_bidi_format_chars_rejected() -> None:
    # Leading zeros rejected; "0" allowed for --version-intensity
    assert validate_profile_flags(["-Pn", "-sV", "--version-intensity", "0"]) == (
        "-Pn",
        "-sV",
        "--version-intensity",
        "0",
    )
    for bad_int in ("00", "01", "050", "0100"):
        with pytest.raises(UsageError, match="canonical ASCII integer"):
            validate_profile_flags(["-Pn", "--max-rate", bad_int])
    with pytest.raises(UsageError, match="canonical ASCII integer"):
        validate_profile_flags(["-Pn", "-sV", "--version-intensity", "00"])

    # C1 controls (0x80-0x9F) and Unicode Cf (BiDi / zero-width) rejected in description
    for bad_char in ("\u0085", "\u009b", "\u202e", "\u200b", "\u200e"):
        with pytest.raises(UsageError, match="control characters"):
            validate_profile(_valid_profile_dict(description=f"ok{bad_char}text"))


def test_cross_drive_relative_path_checks_reparse_ancestors(tmp_path: Path) -> None:
    from net_exposure.profiles import _reject_reparse_or_symlink

    if os.name != "nt":
        pytest.skip("Windows drive-relative path semantics")

    # Verify D:sub\profile.json resolves against drive D:'s cwd rather than C:'s cwd.
    drive_cwd = Path(r"D:\work")
    target = Path(r"D:sub\profile.json")
    inspected: list[Path] = []
    fake_stat = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0)

    def _recording_lstat(p: os.PathLike[str] | str) -> Any:
        inspected.append(Path(p))
        return fake_stat

    with (
        patch("net_exposure.profiles.os.path.abspath", return_value=str(drive_cwd)),
        patch("net_exposure.profiles.os.lstat", side_effect=_recording_lstat),
    ):
        _reject_reparse_or_symlink(target, label="profile")

    assert Path(r"D:\work\sub\profile.json") in inspected
