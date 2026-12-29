"""Tests for Slice 2 capture mode, profiles, allowlist gate, and offline replay."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from net_exposure.capture import (
    BUILT_IN_PROFILES,
    CAPTURE_XML_FILENAME,
    DRY_RUN_JSON_FILENAME,
    INVENTORY_JSON_FILENAME,
    load_profile,
    validate_profile_flags,
)
from net_exposure.errors import UsageError
from net_exposure.schema import validate_inventory

FIXTURES_DIR = Path(__file__).parent / "fixtures"
SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _write_allowlist(
    tmp_path: Path,
    *,
    targets: list[str] | None = None,
    purpose: str = "Synthetic unit test inventory",
    authorization_ref: str = "AUTH-TEST-001",
    filename: str = "allowlist.json",
) -> Path:
    path = tmp_path / filename
    data: dict[str, Any] = {
        "targets": targets
        if targets is not None
        else ["203.0.113.0/24", "2001:db8::/64"],
        "purpose": purpose,
        "authorization_ref": authorization_ref,
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _run_cli(
    args: list[str], *, env_overrides: dict[str, str] | None = None
) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "-m", "net_exposure", *args],
        capture_output=True,
        env=env,
        check=False,
    )


def test_dry_run_emits_deterministic_plan_without_shell(tmp_path: Path) -> None:
    allowlist = _write_allowlist(tmp_path)
    res_a = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--target",
            "203.0.113.2",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-sv-basic",
            "--allowlist",
            str(allowlist),
            "--dry-run",
        ]
    )
    res_b = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.2",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-sv-basic",
            "--allowlist",
            str(allowlist),
            "--dry-run",
        ]
    )
    assert res_a.returncode == 0
    assert res_b.returncode == 0
    assert res_a.stderr == b""
    assert b"\r\n" not in res_a.stdout
    assert res_a.stdout == res_b.stdout

    plan = json.loads(res_a.stdout.decode("utf-8"))
    profile = load_profile("tcp-sv-basic")
    assert plan["mode"] == "dry-run"
    assert plan["targets"] == ["203.0.113.2", "203.0.113.10"]
    assert plan["profile"]["name"] == "tcp-sv-basic"
    assert plan["profile"]["profile_hash"] == profile.profile_hash
    assert plan["allowlist"]["enforced"] is True
    assert plan["allowlist"]["authorization_ref"] == "AUTH-TEST-001"
    assert len(plan["allowlist"]["allowlist_sha256"]) == 64

    execution = plan["execution"]
    assert execution["shell"] is False
    argv = execution["argv"]
    assert argv[0] == "nmap"
    assert "-sV" in argv
    assert "-oX" in argv
    sep_idx = argv.index("--")
    assert argv[sep_idx + 1 :] == ["203.0.113.2", "203.0.113.10"]


def test_dry_run_without_allowlist_and_ipv6_flag(tmp_path: Path) -> None:
    out_dir = tmp_path / "plan-out"
    res = _run_cli(
        [
            "capture",
            "--target",
            "2001:0db8::1",
            "--dry-run",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert res.returncode == 0
    assert res.stdout == b""

    plan_bytes = (out_dir / DRY_RUN_JSON_FILENAME).read_bytes()
    assert b"\r\n" not in plan_bytes
    plan = json.loads(plan_bytes.decode("utf-8"))
    assert plan["targets"] == ["2001:db8::1"]
    assert plan["allowlist"]["enforced"] is False
    assert plan["allowlist"]["authorization_ref"] is None
    assert plan["execution"]["shell"] is False
    assert "-6" in plan["execution"]["argv"]
    assert plan["execution"]["xml_output_path"] == str(out_dir / CAPTURE_XML_FILENAME)


def test_built_in_profiles_are_valid_and_reject_unsafe_flags() -> None:
    assert set(BUILT_IN_PROFILES) == {"tcp-discovery", "tcp-sv-basic", "tcp-sv-full"}
    for name in BUILT_IN_PROFILES:
        profile = load_profile(name)
        assert len(profile.profile_hash) == 64

    with pytest.raises(UsageError, match="Output flag"):
        validate_profile_flags(["-Pn", "-oX", "evil.xml"])

    with pytest.raises(UsageError, match="Unsupported"):
        validate_profile_flags(["-Pn", "--script", "default"])

    with pytest.raises(UsageError, match="metacharacter"):
        validate_profile_flags(["-Pn", ";id"])

    with pytest.raises(UsageError, match="requires a value"):
        validate_profile_flags(["-Pn", "--max-rate"])

    with pytest.raises(UsageError, match="out of range"):
        validate_profile_flags(["--top-ports", "99999"])


def test_allowlist_fail_closed_refusals(tmp_path: Path) -> None:
    allowlist = _write_allowlist(tmp_path, targets=["203.0.113.0/24", "2001:db8::/64"])

    # Live mode without --allowlist must abort with exit 2 before searching for nmap.
    no_allowlist = _run_cli(["capture", "--target", "203.0.113.10"])
    assert no_allowlist.returncode == 2
    assert b"--allowlist" in no_allowlist.stderr

    # Out-of-scope IPv4 host (RFC 5737 TEST-NET-2 vs allowed TEST-NET-3).
    out_of_scope_ip = _run_cli(
        [
            "capture",
            "--target",
            "198.51.100.5",
            "--allowlist",
            str(allowlist),
        ]
    )
    assert out_of_scope_ip.returncode == 2
    assert b"outside allowlist" in out_of_scope_ip.stderr

    # Out-of-scope CIDR (broader RFC 5737 /24 covering allowed /25).
    narrow_allowlist = _write_allowlist(
        tmp_path,
        targets=["203.0.113.0/25", "2001:db8::/64"],
        filename="narrow_allowlist.json",
    )
    out_of_scope_cidr = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.0/24",
            "--allowlist",
            str(narrow_allowlist),
            "--dry-run",
        ]
    )
    assert out_of_scope_cidr.returncode == 2
    assert b"outside allowlist" in out_of_scope_cidr.stderr

    # Out-of-scope IPv6 host (RFC 3849).
    out_of_scope_v6 = _run_cli(
        [
            "capture",
            "--target",
            "2001:db8:1::1",
            "--allowlist",
            str(allowlist),
            "--fixture-xml",
            str(FIXTURES_DIR / "nmap_7_99_3.xml"),
        ]
    )
    assert out_of_scope_v6.returncode == 2
    assert b"outside allowlist" in out_of_scope_v6.stderr

    # Host-bit-dirty CIDR, invalid prefix length, hostname, option injection, zone ID.
    for bad_target in (
        "203.0.113.10/24",
        "203.0.113.0/33",
        "example.test",
        "-iL",
        "2001:db8::1%eth0",
    ):
        res = _run_cli(
            [
                "capture",
                "--target",
                bad_target,
                "--allowlist",
                str(allowlist),
                "--dry-run",
            ]
        )
        assert res.returncode == 2, f"expected exit 2 for target {bad_target!r}"


def test_invalid_allowlist_files_exit_2(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.json"
    assert (
        _run_cli(
            ["capture", "--target", "203.0.113.10", "--allowlist", str(missing)]
        ).returncode
        == 2
    )

    bad_cidr = _write_allowlist(
        tmp_path, targets=["203.0.113.10/24"], filename="bad_cidr.json"
    )
    assert (
        _run_cli(
            ["capture", "--target", "203.0.113.10", "--allowlist", str(bad_cidr)]
        ).returncode
        == 2
    )

    missing_ref = tmp_path / "missing_ref.json"
    missing_ref.write_text(
        json.dumps({"targets": ["203.0.113.10"], "purpose": "test"}),
        encoding="utf-8",
    )
    assert (
        _run_cli(
            ["capture", "--target", "203.0.113.10", "--allowlist", str(missing_ref)]
        ).returncode
        == 2
    )

    dup_keys = tmp_path / "dup.json"
    dup_keys.write_text(
        '{"targets": ["203.0.113.10"], "targets": ["192.0.2.1"], '
        '"purpose": "test", "authorization_ref": "AUTH-1"}',
        encoding="utf-8",
    )
    assert (
        _run_cli(
            ["capture", "--target", "203.0.113.10", "--allowlist", str(dup_keys)]
        ).returncode
        == 2
    )

    v4_only = _write_allowlist(
        tmp_path, targets=["203.0.113.0/24"], filename="v4_only.json"
    )
    assert (
        _run_cli(
            ["capture", "--target", "2001:db8::1", "--allowlist", str(v4_only)]
        ).returncode
        == 2
    )


def test_fixture_xml_replay_is_deterministic_and_retains_evidence(
    tmp_path: Path,
) -> None:
    fixture = FIXTURES_DIR / "nmap_7_99_3.xml"
    raw_xml = fixture.read_bytes()

    # Mutate only volatile timestamps/args/elapsed in a second copy.
    alt_xml = (
        raw_xml.decode("utf-8")
        .replace('start="1792713600"', 'start="1792800000"')
        .replace('time="1792713615"', 'time="1792800020"')
        .replace('elapsed="15.01"', 'elapsed="20.42"')
    ).encode("utf-8")
    fixture_2 = tmp_path / "run2.xml"
    fixture_2.write_bytes(alt_xml)

    allowlist = _write_allowlist(tmp_path)
    out_dir_1 = tmp_path / "out1"
    out_dir_2 = tmp_path / "out2"

    res_1 = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-discovery",
            "--allowlist",
            str(allowlist),
            "--fixture-xml",
            str(fixture),
            "--out-dir",
            str(out_dir_1),
        ]
    )
    res_2 = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-discovery",
            "--allowlist",
            str(allowlist),
            "--fixture-xml",
            str(fixture_2),
            "--out-dir",
            str(out_dir_2),
        ]
    )
    assert res_1.returncode == 0
    assert res_2.returncode == 0

    retained_1 = (out_dir_1 / CAPTURE_XML_FILENAME).read_bytes()
    assert retained_1 == raw_xml

    inv_1 = json.loads(
        (out_dir_1 / INVENTORY_JSON_FILENAME).read_text(encoding="utf-8")
    )
    inv_2 = json.loads(
        (out_dir_2 / INVENTORY_JSON_FILENAME).read_text(encoding="utf-8")
    )
    validate_inventory(inv_1)
    validate_inventory(inv_2)

    assert (
        inv_1["scan_metadata"]["profile_hash"]
        == load_profile("tcp-discovery").profile_hash
    )
    # Volatile metadata differs; inventory core is byte-identical.
    assert inv_1["run_metadata"]["start"] != inv_2["run_metadata"]["start"]
    core_1 = {k: v for k, v in inv_1.items() if k != "run_metadata"}
    core_2 = {k: v for k, v in inv_2.items() if k != "run_metadata"}
    assert json.dumps(core_1, sort_keys=True) == json.dumps(core_2, sort_keys=True)


def test_fixture_xml_raw_utf8_lf_stdout_under_cp1252() -> None:
    # nmap_7_99_3.xml contains an em-dash (U+2014) in http-title output.
    res = _run_cli(
        [
            "capture",
            "--target",
            "2001:db8::1",
            "--fixture-xml",
            str(FIXTURES_DIR / "nmap_7_99_3.xml"),
        ],
        env_overrides={"PYTHONIOENCODING": "cp1252"},
    )
    assert res.returncode == 0
    assert res.stderr == b""
    assert b"\r\n" not in res.stdout
    assert "Edge — Ready".encode("utf-8") in res.stdout
    inv = json.loads(res.stdout.decode("utf-8"))
    validate_inventory(inv)


def test_live_mode_missing_nmap_exits_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from net_exposure.cli import main

    allowlist = _write_allowlist(tmp_path)
    with (
        patch("net_exposure.capture.shutil.which", return_value=None),
        patch("net_exposure.capture.subprocess.run") as mock_run,
    ):
        rc = main(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(allowlist),
            ]
        )
    assert rc == 3
    mock_run.assert_not_called()
    assert "nmap binary not found" in capsys.readouterr().err


def test_live_mode_mocked_subprocess_verifies_argv_and_retains_xml(
    tmp_path: Path,
) -> None:
    from net_exposure.cli import main

    allowlist = _write_allowlist(tmp_path)
    out_dir = tmp_path / "live-out"
    fixture_bytes = (FIXTURES_DIR / "nmap_7_92.xml").read_bytes()
    captured_calls: list[tuple[list[str], bool]] = []

    def _fake_run(
        argv: list[str],
        *,
        shell: bool,
        capture_output: bool,
        check: bool,
        timeout: int,
    ) -> subprocess.CompletedProcess[bytes]:
        captured_calls.append((list(argv), shell))
        assert capture_output is True
        assert check is False
        assert timeout > 0
        ox_idx = argv.index("-oX")
        Path(argv[ox_idx + 1]).write_bytes(fixture_bytes)
        return subprocess.CompletedProcess(
            args=argv, returncode=0, stdout=b"", stderr=b""
        )

    with (
        patch("net_exposure.capture.shutil.which", return_value="/usr/bin/nmap"),
        patch("net_exposure.capture.subprocess.run", side_effect=_fake_run),
    ):
        rc = main(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--profile",
                "tcp-discovery",
                "--allowlist",
                str(allowlist),
                "--out-dir",
                str(out_dir),
            ]
        )

    assert rc == 0
    assert len(captured_calls) == 1
    argv, shell = captured_calls[0]
    assert shell is False
    expected_xml = out_dir / CAPTURE_XML_FILENAME
    assert argv == [
        "/usr/bin/nmap",
        *BUILT_IN_PROFILES["tcp-discovery"]["flags"],
        "-oX",
        str(expected_xml),
        "--",
        "203.0.113.10",
    ]
    assert expected_xml.read_bytes() == fixture_bytes
    inv_bytes = (out_dir / INVENTORY_JSON_FILENAME).read_bytes()
    assert b"\r\n" not in inv_bytes
    inv = json.loads(inv_bytes.decode("utf-8"))
    validate_inventory(inv)
    assert (
        inv["scan_metadata"]["profile_hash"]
        == load_profile("tcp-discovery").profile_hash
    )


def test_live_mode_nmap_failures_exit_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from net_exposure.cli import main

    allowlist = _write_allowlist(tmp_path)

    # Non-zero exit code from nmap.
    with (
        patch("net_exposure.capture.shutil.which", return_value="/usr/bin/nmap"),
        patch(
            "net_exposure.capture.subprocess.run",
            return_value=subprocess.CompletedProcess(
                args=["/usr/bin/nmap"],
                returncode=1,
                stdout=b"",
                stderr=b"permission denied",
            ),
        ),
    ):
        rc = main(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(allowlist),
            ]
        )
    assert rc == 3
    assert "permission denied" in capsys.readouterr().err

    # Timeout from nmap.
    with (
        patch("net_exposure.capture.shutil.which", return_value="/usr/bin/nmap"),
        patch(
            "net_exposure.capture.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["/usr/bin/nmap"], timeout=300),
        ),
    ):
        rc = main(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(allowlist),
            ]
        )
    assert rc == 3
    assert "timed out" in capsys.readouterr().err

    # Missing -oX output file despite returncode 0.
    with (
        patch("net_exposure.capture.shutil.which", return_value="/usr/bin/nmap"),
        patch(
            "net_exposure.capture.subprocess.run",
            return_value=subprocess.CompletedProcess(
                args=["/usr/bin/nmap"], returncode=0, stdout=b"", stderr=b""
            ),
        ),
    ):
        rc = main(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(allowlist),
            ]
        )
    assert rc == 3
    assert "without producing XML" in capsys.readouterr().err


def test_capture_mutually_exclusive_flags_exit_2() -> None:
    res = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--dry-run",
            "--fixture-xml",
            str(FIXTURES_DIR / "nmap_7_80.xml"),
        ]
    )
    assert res.returncode == 2


def test_mixed_ip_families_and_ipv4_mapped_ipv6_rejected(tmp_path: Path) -> None:
    allowlist = _write_allowlist(tmp_path, targets=["203.0.113.0/24", "2001:db8::/64"])

    mixed = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--target",
            "2001:db8::1",
            "--allowlist",
            str(allowlist),
            "--dry-run",
        ]
    )
    assert mixed.returncode == 2
    assert b"Cannot mix IPv4 and IPv6" in mixed.stderr

    for mapped in ("::ffff:203.0.113.10", "::ffff:0:0/96", "::/0"):
        res = _run_cli(
            [
                "capture",
                "--target",
                mapped,
                "--dry-run",
            ]
        )
        assert res.returncode == 2, f"expected exit 2 for mapped target {mapped!r}"
        assert b"IPv4-mapped IPv6" in res.stderr


def test_allowlist_hardening_depth_surrogates_floats_controls(tmp_path: Path) -> None:
    # Excessive nesting depth (> MAX_JSON_DEPTH).
    deep = tmp_path / "deep.json"
    deep.write_text("{" * 70 + "}" * 70, encoding="utf-8")
    res_deep = _run_cli(
        ["capture", "--target", "203.0.113.10", "--allowlist", str(deep), "--dry-run"]
    )
    assert res_deep.returncode == 2
    assert b"nesting depth" in res_deep.stderr

    # Lone UTF-16 surrogate in JSON escape.
    surrogate = tmp_path / "surrogate.json"
    surrogate.write_text(
        '{"targets": ["203.0.113.10"], "purpose": "ok\\uD800", "authorization_ref": "AUTH-1"}',
        encoding="utf-8",
    )
    res_surrogate = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--allowlist",
            str(surrogate),
            "--dry-run",
        ]
    )
    assert res_surrogate.returncode == 2
    assert b"surrogate" in res_surrogate.stderr

    # Overflowing float literal (1e999 / -1e999 -> inf / -inf).
    for token in ("1e999", "-1e999"):
        inf_file = tmp_path / f"inf_{token.replace('-', 'neg')}.json"
        inf_file.write_text(
            f'{{"targets": ["203.0.113.10"], "purpose": "ok", '
            f'"authorization_ref": "AUTH-1", "extra": {token}}}',
            encoding="utf-8",
        )
        res_inf = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(inf_file),
                "--dry-run",
            ]
        )
        assert res_inf.returncode == 2
        assert b"Non-finite float" in res_inf.stderr

    # Control characters (including trailing newline) must not be silently stripped.
    for field_name, bad_val in (
        ("purpose", "ok\\n"),
        ("authorization_ref", "AUTH-1\\r"),
        ("purpose", "ok\\u0000"),
    ):
        ctrl = tmp_path / f"ctrl_{field_name}.json"
        payload = '{"targets": ["203.0.113.10"], "purpose": "ok", "authorization_ref": "AUTH-1"}'
        if field_name == "purpose":
            payload = f'{{"targets": ["203.0.113.10"], "purpose": "{bad_val}", "authorization_ref": "AUTH-1"}}'
        else:
            payload = f'{{"targets": ["203.0.113.10"], "purpose": "ok", "authorization_ref": "{bad_val}"}}'
        ctrl.write_text(payload, encoding="utf-8")
        res_ctrl = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(ctrl),
                "--dry-run",
            ]
        )
        assert res_ctrl.returncode == 2
        assert b"control characters" in res_ctrl.stderr


def test_huge_profile_int_and_bool_timeout_rejected(tmp_path: Path) -> None:
    from net_exposure.capture import run_capture

    with pytest.raises(UsageError, match="Invalid value for profile flag"):
        validate_profile_flags(["--top-ports", "1" * 5000])

    allowlist = _write_allowlist(tmp_path)
    with pytest.raises(UsageError, match="positive integer"):
        run_capture(
            targets=["203.0.113.10"],
            allowlist_path=allowlist,
            dry_run=True,
            timeout_seconds=True,  # type: ignore[arg-type]
        )


def test_symlink_and_reparse_point_paths_rejected(tmp_path: Path) -> None:
    import stat
    from types import SimpleNamespace

    from net_exposure.capture import run_capture

    fixture = FIXTURES_DIR / "nmap_7_80.xml"
    out_dir = tmp_path / "out"
    fake_symlink = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
    fake_reparse = SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x0400
    )

    real_lstat = os.lstat

    def _mock_lstat_for(target: Path, fake_stat: Any) -> Any:
        def _lstat(path: os.PathLike[str] | str) -> Any:
            if Path(path) == target:
                return fake_stat
            return real_lstat(path)

        return _lstat

    # Reject symlinked --out-dir.
    with patch(
        "net_exposure.profiles.os.lstat", _mock_lstat_for(out_dir, fake_symlink)
    ):
        with pytest.raises(UsageError, match="Refusing symlink"):
            run_capture(
                targets=["203.0.113.10"],
                fixture_xml_path=fixture,
                out_dir=out_dir,
            )

    # Reject NTFS reparse-point/junction --out-dir.
    with patch(
        "net_exposure.profiles.os.lstat", _mock_lstat_for(out_dir, fake_reparse)
    ):
        with pytest.raises(UsageError, match="Refusing reparse point/junction"):
            run_capture(
                targets=["203.0.113.10"],
                fixture_xml_path=fixture,
                out_dir=out_dir,
            )

    # Reject symlinked --fixture-xml.
    with patch(
        "net_exposure.profiles.os.lstat", _mock_lstat_for(fixture, fake_symlink)
    ):
        with pytest.raises(UsageError, match="Refusing symlink"):
            run_capture(
                targets=["203.0.113.10"],
                fixture_xml_path=fixture,
            )

    # Reject NTFS reparse-point --fixture-xml.
    with patch(
        "net_exposure.profiles.os.lstat", _mock_lstat_for(fixture, fake_reparse)
    ):
        with pytest.raises(UsageError, match="Refusing reparse point/junction"):
            run_capture(
                targets=["203.0.113.10"],
                fixture_xml_path=fixture,
            )


def test_ancestor_junction_or_symlink_rejected_all_paths(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    secret_xml = real_dir / "secret.xml"
    secret_xml.write_bytes((FIXTURES_DIR / "nmap_7_80.xml").read_bytes())
    allowlist = _write_allowlist(real_dir, filename="al.json")
    normal_allowlist = _write_allowlist(tmp_path, filename="normal_al.json")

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
        # 1. --out-dir junc/sub
        res_out_dir = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(normal_allowlist),
                "--fixture-xml",
                str(FIXTURES_DIR / "nmap_7_80.xml"),
                "--out-dir",
                str(junc / "sub"),
            ]
        )
        assert res_out_dir.returncode == 2
        assert b"Refusing " in res_out_dir.stderr
        assert not (real_dir / "sub").exists()

        # 2. --fixture-xml junc/secret.xml
        res_fixture = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--fixture-xml",
                str(junc / "secret.xml"),
            ]
        )
        assert res_fixture.returncode == 2
        assert b"Refusing " in res_fixture.stderr

        # 3. --allowlist junc/al.json
        res_allowlist = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--allowlist",
                str(junc / allowlist.name),
                "--dry-run",
            ]
        )
        assert res_allowlist.returncode == 2
        assert b"Refusing " in res_allowlist.stderr

        # 4. --out junc/out.json
        res_out = _run_cli(
            [
                "capture",
                "--target",
                "203.0.113.10",
                "--dry-run",
                "--out",
                str(junc / "out.json"),
            ]
        )
        assert res_out.returncode == 2
        assert b"Refusing " in res_out.stderr
        assert not (real_dir / "out.json").exists()
    finally:
        if os.name == "nt":
            if junc.exists():
                os.rmdir(junc)
        elif junc.is_symlink():
            junc.unlink()
