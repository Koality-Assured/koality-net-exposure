"""Tests for Slice 3 append-only, content-addressed, hash-chained baseline store."""

from __future__ import annotations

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

from net_exposure.baseline import (
    HEAD_FILENAME,
    INVENTORIES_DIRNAME,
    OBJECTS_DIRNAME,
    RECORDS_DIRNAME,
    append_baseline_record,
    atomic_write_bytes,
    compute_record_hash,
    get_baseline_history,
    show_baseline_record,
    verify_baseline_store,
)
from net_exposure.errors import BaselineIntegrityError, UsageError
from net_exposure.schema import validate_baseline_record, validate_findings_envelope

FIXTURES_DIR = Path(__file__).parent / "fixtures"
SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _run_cli(
    args: list[str],
    *,
    env_overrides: dict[str, str] | None = None,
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


def _make_inventory(
    *,
    ip: str = "203.0.113.10",
    portid: int = 80,
    version: str = "1.24.0",
    nmap_version: str = "7.993",
    profile_hash: str | None = "a" * 64,
    run_start: int = 1792713600,
) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "scan_metadata": {
            "scanner": "nmap",
            "nmap_version": nmap_version,
            "xml_output_version": "1.05",
            "profile_hash": profile_hash,
        },
        "run_metadata": {
            "start": run_start,
            "finished_time": run_start + 5,
            "elapsed_seconds": 5.0,
        },
        "hosts": [
            {
                "addresses": [{"addr": ip, "addrtype": "ipv4", "vendor": None}],
                "hostnames": [],
                "status": {"state": "up", "reason": "user-set"},
                "ports": [
                    {
                        "protocol": "tcp",
                        "portid": portid,
                        "state": "open",
                        "reason": "syn-ack",
                        "service": {
                            "name": "http",
                            "product": "nginx",
                            "version": version,
                            "extrainfo": None,
                            "method": "probed",
                            "conf": 10,
                        },
                        "cpe": [],
                        "scripts": [],
                    }
                ],
                "host_scripts": [],
            }
        ],
    }


def _write_inv(tmp_path: Path, name: str, inv: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(inv), encoding="utf-8")
    return path


def _write_allowlist(tmp_path: Path, name: str = "allowlist.json") -> Path:
    path = tmp_path / name
    path.write_text(
        json.dumps(
            {
                "targets": ["203.0.113.0/24"],
                "purpose": "Synthetic Slice 3 test",
                "authorization_ref": "AUTH-S3-001",
            }
        ),
        encoding="utf-8",
    )
    return path


def _build_chain(tmp_path: Path) -> tuple[Path, list[Any], list[Path]]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    store = tmp_path / "store"
    invs = [
        _write_inv(tmp_path, "inv0.json", _make_inventory(version="1.24.0")),
        _write_inv(tmp_path, "inv1.json", _make_inventory(version="1.25.0")),
        _write_inv(tmp_path, "inv2.json", _make_inventory(version="1.26.0")),
        _write_inv(tmp_path, "inv3.json", _make_inventory(version="1.26.1")),
    ]
    records = [
        append_baseline_record(inv, store, auth_hash=f"{i}" * 64)
        for i, inv in enumerate(invs)
    ]
    return store, records, invs


def test_multi_record_chain_genesis_to_r3_and_history_show_verify(
    tmp_path: Path,
) -> None:
    store, records, _ = _build_chain(tmp_path)
    assert len(records) == 4
    assert records[0].sequence == 0
    assert records[0].prev_record_hash is None
    for idx in range(1, 4):
        assert records[idx].sequence == idx
        assert records[idx].prev_record_hash == records[idx - 1].record_hash
        validate_baseline_record(records[idx].to_dict())

    verified = verify_baseline_store(store)
    assert verified.head_record_hash == records[3].record_hash
    assert verified.genesis.record_hash == records[0].record_hash
    assert len(verified.records) == 4

    # CLI verify
    res_verify = _run_cli(
        ["baseline", "verify", "--store", str(store)],
        env_overrides={"PYTHONIOENCODING": "cp1252"},
    )
    assert res_verify.returncode == 0
    assert b"\r\n" not in res_verify.stdout
    summary = json.loads(res_verify.stdout.decode("utf-8"))
    assert summary == {
        "genesis_record_hash": records[0].record_hash,
        "head_record_hash": records[3].record_hash,
        "head_sequence": 3,
        "record_count": 4,
        "store_version": "1",
        "valid": True,
    }

    # CLI show latest / by seq / by hash / by --id / inventory-only
    res_latest = _run_cli(["baseline", "show", "--store", str(store)])
    assert res_latest.returncode == 0
    assert res_latest.stdout == records[3].serialize()

    res_seq = _run_cli(["baseline", "show", "--store", str(store), "--seq", "1"])
    assert res_seq.returncode == 0
    assert res_seq.stdout == records[1].serialize()

    res_hash = _run_cli(
        ["baseline", "show", "--store", str(store), "--hash", records[2].record_hash]
    )
    assert res_hash.returncode == 0
    assert res_hash.stdout == records[2].serialize()

    res_id = _run_cli(
        ["baseline", "show", "--store", str(store), "--id", records[0].record_hash]
    )
    assert res_id.returncode == 0
    assert res_id.stdout == records[0].serialize()

    res_inv = _run_cli(
        [
            "baseline",
            "show",
            "--store",
            str(store),
            "--seq",
            "0",
            "--inventory-only",
        ]
    )
    assert res_inv.returncode == 0
    assert hashlib.sha256(res_inv.stdout).hexdigest() == records[0].inventory_sha256

    # CLI history and alias list
    res_hist = _run_cli(["baseline", "history", "--store", str(store)])
    res_list = _run_cli(["baseline", "list", "--store", str(store)])
    assert res_hist.returncode == 0
    assert res_list.returncode == 0
    assert res_hist.stdout == res_list.stdout
    history = json.loads(res_hist.stdout.decode("utf-8"))
    assert [r["sequence"] for r in history["records"]] == [0, 1, 2, 3]
    assert history["head_record_hash"] == records[3].record_hash
    assert get_baseline_history(store) == history


def test_determinism_identical_inputs_produce_byte_identical_hashes(
    tmp_path: Path,
) -> None:
    # Different JSON formatting/key order in source file must produce identical hashes.
    inv = _make_inventory(version="1.24.0")
    inv_a = tmp_path / "inv_a.json"
    inv_b = tmp_path / "inv_b.json"
    inv_a.write_text(json.dumps(inv, indent=4), encoding="utf-8")
    inv_b.write_text(
        json.dumps(inv, sort_keys=False, separators=(",", ":")), encoding="utf-8"
    )
    store_a = tmp_path / "store_a"
    store_b = tmp_path / "store_b"

    r_a = append_baseline_record(inv_a, store_a, auth_hash="d" * 64)
    r_b = append_baseline_record(inv_b, store_b, auth_hash="d" * 64)

    assert r_a == r_b
    assert r_a.record_hash == r_b.record_hash
    assert r_a.serialize() == r_b.serialize()
    assert b"\r\n" not in r_a.serialize()
    assert (store_a / HEAD_FILENAME).read_bytes() == (
        store_b / HEAD_FILENAME
    ).read_bytes()


def test_append_duplicate_inventory_reuses_blob_safely(tmp_path: Path) -> None:
    store = tmp_path / "store"
    inv = _write_inv(tmp_path, "inv.json", _make_inventory())
    r0 = append_baseline_record(inv, store, auth_hash="1" * 64)
    r1 = append_baseline_record(inv, store, auth_hash="1" * 64)

    assert r0.inventory_sha256 == r1.inventory_sha256
    assert r0.record_hash != r1.record_hash
    assert r1.sequence == 1
    assert r1.prev_record_hash == r0.record_hash

    inv_files = list((store / OBJECTS_DIRNAME / INVENTORIES_DIRNAME).iterdir())
    assert len(inv_files) == 1
    assert verify_baseline_store(store).head_record_hash == r1.record_hash


def test_allowlist_binding_and_profile_hash_rules(tmp_path: Path) -> None:
    store = tmp_path / "store"
    allowlist = _write_allowlist(tmp_path)
    inv_no_profile = _write_inv(
        tmp_path, "inv_null.json", _make_inventory(profile_hash=None)
    )
    inv_with_profile = _write_inv(
        tmp_path, "inv_prof.json", _make_inventory(profile_hash="e" * 64)
    )

    # Null profile_hash without --profile-hash refused (exit 2)
    res_null = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(inv_no_profile),
            "--store",
            str(store),
            "--allowlist",
            str(allowlist),
        ]
    )
    assert res_null.returncode == 2
    assert not store.exists()

    # Supplying --profile-hash works when inventory profile_hash is null
    res_ok = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(inv_no_profile),
            "--store",
            str(store),
            "--allowlist",
            str(allowlist),
            "--profile-hash",
            "f" * 64,
        ]
    )
    assert res_ok.returncode == 0
    rec0 = json.loads(res_ok.stdout.decode("utf-8"))
    assert rec0["profile_hash"] == "f" * 64

    # Mismatched --profile-hash against non-null inventory profile_hash refused (exit 2)
    res_mm = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(inv_with_profile),
            "--store",
            str(store),
            "--allowlist",
            str(allowlist),
            "--profile-hash",
            "0" * 64,
        ]
    )
    assert res_mm.returncode == 2
    assert verify_baseline_store(store).head.sequence == 0

    # Strict SHA-256 hex validation (\A[0-9a-f]{64}\Z): reject uppercase, trailing newline, short
    for bad_hash in ("A" * 64, "a" * 64 + "\n", "a" * 63, "g" * 64):
        with pytest.raises(UsageError):
            append_baseline_record(inv_with_profile, store, auth_hash=bad_hash)


def test_tamper_record_fails_verify_and_refuses_append(tmp_path: Path) -> None:
    store, records, invs = _build_chain(tmp_path)
    rec_path = (
        store / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{records[1].record_hash}.json"
    )
    original = rec_path.read_bytes()
    rec_path.write_bytes(original.replace(b"1111", b"9999", 1))

    res_verify = _run_cli(["baseline", "verify", "--store", str(store)])
    assert res_verify.returncode == 3

    res_show = _run_cli(["baseline", "show", "--store", str(store)])
    assert res_show.returncode == 3

    res_append = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(invs[0]),
            "--store",
            str(store),
            "--auth-hash",
            "9" * 64,
        ]
    )
    assert res_append.returncode == 3

    # Whitespace-only tamper (same parsed JSON, non-canonical bytes) also fails!
    rec_path.write_bytes(original + b"\n")
    with pytest.raises(BaselineIntegrityError, match="canonical"):
        verify_baseline_store(store)


def test_tamper_inventory_blob_fails_verify(tmp_path: Path) -> None:
    store, records, _ = _build_chain(tmp_path)
    inv_path = (
        store
        / OBJECTS_DIRNAME
        / INVENTORIES_DIRNAME
        / f"{records[2].inventory_sha256}.json"
    )
    inv_path.write_bytes(inv_path.read_bytes().replace(b"1.26.0", b"9.99.9", 1))

    with pytest.raises(BaselineIntegrityError, match="hash mismatch"):
        verify_baseline_store(store)
    assert _run_cli(["baseline", "verify", "--store", str(store)]).returncode == 3


def test_delete_middle_genesis_and_head_records_fail_verify(tmp_path: Path) -> None:
    # 1. Delete middle record (r1)
    store1, recs1, _ = _build_chain(tmp_path / "m")
    (
        store1 / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{recs1[1].record_hash}.json"
    ).unlink()
    with pytest.raises(BaselineIntegrityError, match="missing predecessor"):
        verify_baseline_store(store1)

    # 2. Delete genesis record (r0)
    store2, recs2, _ = _build_chain(tmp_path / "g")
    (
        store2 / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{recs2[0].record_hash}.json"
    ).unlink()
    with pytest.raises(BaselineIntegrityError, match="missing predecessor"):
        verify_baseline_store(store2)

    # 3. Delete HEAD record (r3)
    store3, recs3, _ = _build_chain(tmp_path / "h")
    (
        store3 / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{recs3[3].record_hash}.json"
    ).unlink()
    with pytest.raises(BaselineIntegrityError, match="HEAD points to missing"):
        verify_baseline_store(store3)


def test_swapped_records_fork_extra_files_and_truncated_head_fail_verify(
    tmp_path: Path,
) -> None:
    # 1. Swapped record contents
    store1, recs1, _ = _build_chain(tmp_path / "swap")
    r1_path = (
        store1 / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{recs1[1].record_hash}.json"
    )
    r2_path = (
        store1 / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{recs1[2].record_hash}.json"
    )
    r1_bytes, r2_bytes = r1_path.read_bytes(), r2_path.read_bytes()
    r1_path.write_bytes(r2_bytes)
    r2_path.write_bytes(r1_bytes)
    with pytest.raises(BaselineIntegrityError, match="mismatch"):
        verify_baseline_store(store1)

    # 2. Forked history (valid extra record branching from r1)
    store2, recs2, _ = _build_chain(tmp_path / "fork")
    fork_payload = {
        "authorization_record_hash": "e" * 64,
        "inventory_sha256": recs2[2].inventory_sha256,
        "nmap_version": recs2[2].nmap_version,
        "prev_record_hash": recs2[1].record_hash,
        "profile_hash": recs2[2].profile_hash,
        "record_type": "baseline_record",
        "schema_version": "1",
        "sequence": 2,
    }
    fork_hash = compute_record_hash(fork_payload)
    fork_doc = {**fork_payload, "record_hash": fork_hash}
    (store2 / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{fork_hash}.json").write_bytes(
        (json.dumps(fork_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    with pytest.raises(BaselineIntegrityError, match="Unreferenced, forked"):
        verify_baseline_store(store2)

    # 3. Extra rogue non-JSON file in records/
    store3, _, _ = _build_chain(tmp_path / "rogue")
    (store3 / OBJECTS_DIRNAME / RECORDS_DIRNAME / "rogue.txt").write_bytes(b"oops")
    with pytest.raises(BaselineIntegrityError, match="non-JSON"):
        verify_baseline_store(store3)

    # 4. Unreferenced extra inventory blob
    store4, _, _ = _build_chain(tmp_path / "orphan_inv")
    extra_blob = (
        json.dumps(_make_inventory(version="9.9.9"), indent=2, sort_keys=True) + "\n"
    )
    extra_sha = hashlib.sha256(extra_blob.encode("utf-8")).hexdigest()
    (store4 / OBJECTS_DIRNAME / INVENTORIES_DIRNAME / f"{extra_sha}.json").write_bytes(
        extra_blob.encode("utf-8")
    )
    with pytest.raises(BaselineIntegrityError, match="Unreferenced or rogue inventory"):
        verify_baseline_store(store4)

    # 5. Truncated chain (HEAD rolled back to r2 while r3 still exists)
    store5, recs5, _ = _build_chain(tmp_path / "trunc")
    (store5 / HEAD_FILENAME).write_bytes(f"{recs5[2].record_hash}\n".encode("utf-8"))
    with pytest.raises(BaselineIntegrityError, match="Unreferenced, forked"):
        verify_baseline_store(store5)

    # 6. HEAD with CRLF rejected
    store6, recs6, _ = _build_chain(tmp_path / "crlf")
    (store6 / HEAD_FILENAME).write_bytes(f"{recs6[3].record_hash}\r\n".encode("utf-8"))
    with pytest.raises(BaselineIntegrityError, match="LF"):
        verify_baseline_store(store6)

    # 7. Extra file at store root rejected
    store7, _, _ = _build_chain(tmp_path / "root_extra")
    (store7 / "notes.txt").write_bytes(b"stray")
    with pytest.raises(BaselineIntegrityError, match="layout violation"):
        verify_baseline_store(store7)


def test_rehashed_sequence_gap_fails_verify(tmp_path: Path) -> None:
    store = tmp_path / "gap_store"
    inv = _write_inv(tmp_path, "inv.json", _make_inventory())
    r0 = append_baseline_record(inv, store, auth_hash="1" * 64)

    # Craft a validly hashed record with sequence=2 (skipping 1) and point HEAD to it.
    bad_payload = {
        "authorization_record_hash": "2" * 64,
        "inventory_sha256": r0.inventory_sha256,
        "nmap_version": r0.nmap_version,
        "prev_record_hash": r0.record_hash,
        "profile_hash": r0.profile_hash,
        "record_type": "baseline_record",
        "schema_version": "1",
        "sequence": 2,
    }
    bad_hash = compute_record_hash(bad_payload)
    bad_doc = {**bad_payload, "record_hash": bad_hash}
    (store / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{bad_hash}.json").write_bytes(
        (json.dumps(bad_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    (store / HEAD_FILENAME).write_bytes(f"{bad_hash}\n".encode("utf-8"))

    with pytest.raises(BaselineIntegrityError, match="sequence violation"):
        verify_baseline_store(store)


def test_existing_corrupt_inventory_blob_never_overwritten(tmp_path: Path) -> None:
    store, records, invs = _build_chain(tmp_path)
    inv_blob = (
        store
        / OBJECTS_DIRNAME
        / INVENTORIES_DIRNAME
        / f"{records[0].inventory_sha256}.json"
    )
    inv_blob.write_bytes(b"tampered")
    with pytest.raises(BaselineIntegrityError):
        append_baseline_record(invs[0], store, auth_hash="f" * 64)
    assert inv_blob.read_bytes() == b"tampered"


def test_diff_backwards_compatibility_store_record_and_raw_inventory(
    tmp_path: Path,
) -> None:
    store, records, invs = _build_chain(tmp_path)
    current = _write_inv(tmp_path, "current.json", _make_inventory(version="2.0.0"))

    # 1. Diff against store dir (HEAD = r3, 1.26.1 -> 2.0.0)
    r_store = _run_cli(["diff", "--baseline", str(store), "--current", str(current)])
    assert r_store.returncode == 1
    env_store = json.loads(r_store.stdout.decode("utf-8"))
    validate_findings_envelope(env_store)
    assert "1.26.1" in env_store["findings"][0]["message"]

    # 2. Diff against specific store revision (--baseline-seq 0, 1.24.0 -> 2.0.0)
    r_seq = _run_cli(
        [
            "diff",
            "--baseline",
            str(store),
            "--baseline-seq",
            "0",
            "--current",
            str(current),
        ]
    )
    assert r_seq.returncode == 1
    env_seq = json.loads(r_seq.stdout.decode("utf-8"))
    assert "1.24.0" in env_seq["findings"][0]["message"]

    # 3. Diff against specific record JSON file inside store
    rec1_path = (
        store / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{records[1].record_hash}.json"
    )
    r_rec = _run_cli(["diff", "--baseline", str(rec1_path), "--current", str(current)])
    assert r_rec.returncode == 1
    env_rec = json.loads(r_rec.stdout.decode("utf-8"))
    assert "1.25.0" in env_rec["findings"][0]["message"]

    # 4. Diff against raw inventory-v1 JSON file (Slice 4 backwards compatibility)
    r_raw = _run_cli(["diff", "--baseline", str(invs[0]), "--current", str(current)])
    assert r_raw.returncode == 1
    env_raw = json.loads(r_raw.stdout.decode("utf-8"))
    assert "1.24.0" in env_raw["findings"][0]["message"]

    # 5. Diff against tampered store fails closed with exit 3 (never 1!)
    rec1_path.write_bytes(rec1_path.read_bytes().replace(b"1111", b"8888", 1))
    r_tampered = _run_cli(["diff", "--baseline", str(store), "--current", str(current)])
    assert r_tampered.returncode == 3


def test_hardlink_inside_store_rejected(tmp_path: Path) -> None:
    store, records, _ = _build_chain(tmp_path)
    rec_path = (
        store / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{records[0].record_hash}.json"
    )
    hl_path = tmp_path / "hardlink.json"
    try:
        os.link(rec_path, hl_path)
    except OSError:
        pytest.skip("Hardlink creation not permitted on this environment.")

    try:
        with pytest.raises(BaselineIntegrityError, match="hardlinked"):
            verify_baseline_store(store)
        assert _run_cli(["baseline", "verify", "--store", str(store)]).returncode == 3
    finally:
        hl_path.unlink()


def test_junction_both_non_collapsed_and_normpath_collapsed_blocked(
    tmp_path: Path,
) -> None:
    real_dir = tmp_path / "real"
    outside_dir = tmp_path / "outside"
    real_dir.mkdir()
    outside_dir.mkdir()
    _write_inv(real_dir, "inv.json", _make_inventory())
    _write_inv(outside_dir, "inv.json", _make_inventory())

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
        # Case A: junc\..\outside\inv.json (caught by non-collapsed walk)
        traversal_a = str(junc / ".." / "outside" / "inv.json")
        res_a = _run_cli(
            [
                "baseline",
                "set",
                "--inventory",
                traversal_a,
                "--store",
                str(tmp_path / "s_a"),
                "--auth-hash",
                "a" * 64,
            ]
        )
        assert res_a.returncode == 2
        assert b"Refusing " in res_a.stderr

        # Case B: no_such_dir\..\junc\inv.json (caught by normpath-collapsed walk)
        traversal_b = str(tmp_path / "no_such_dir" / ".." / "junc" / "inv.json")
        res_b = _run_cli(
            [
                "baseline",
                "set",
                "--inventory",
                traversal_b,
                "--store",
                str(tmp_path / "s_b"),
                "--auth-hash",
                "a" * 64,
            ]
        )
        assert res_b.returncode == 2
        assert b"Refusing " in res_b.stderr

        # Also verify direct junction store path rejected cleanly
        res_jstore = _run_cli(["baseline", "verify", "--store", str(junc)])
        assert res_jstore.returncode == 2
        assert b"Refusing " in res_jstore.stderr
    finally:
        if os.name == "nt":
            if junc.exists():
                os.rmdir(junc)
        elif junc.is_symlink():
            junc.unlink()


def test_windows_path_hardening_and_unicode_controls_and_collision(
    tmp_path: Path,
) -> None:
    store = tmp_path / "store"
    inv = _write_inv(tmp_path, "inv.json", _make_inventory())

    # Trailing slash / backslash rejected
    for bad_path in (f"{inv}/", f"{inv}\\"):
        res = _run_cli(
            [
                "baseline",
                "set",
                "--inventory",
                bad_path,
                "--store",
                str(store),
                "--auth-hash",
                "a" * 64,
            ]
        )
        assert res.returncode == 2

    # Disallowed Unicode controls (C0, DEL, C1, Cf/BiDi/zero-width/BOM, U+2028/2029)
    for bad_char in (
        "\u0007",
        "\u007f",
        "\u0085",
        "\u202e",
        "\u200b",
        "\ufeff",
        "\u2028",
        "\u2029",
    ):
        with pytest.raises(UsageError, match="control"):
            append_baseline_record(f"{inv}{bad_char}", store, auth_hash="a" * 64)

    # Windows-specific rejections
    if os.name == "nt":
        for bad_win in (
            "D:foo.json",
            r"\rooted.json",
            str(inv) + ":stream",
            "NUL",
            "CON",
            "COM1.json",
        ):
            res = _run_cli(
                [
                    "baseline",
                    "set",
                    "--inventory",
                    bad_win,
                    "--store",
                    str(store),
                    "--auth-hash",
                    "a" * 64,
                ]
            )
            assert res.returncode == 2, f"expected exit 2 for {bad_win!r}"

    # Output collision checks (cannot write --out onto --inventory or inside --store)
    res_coll_inv = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(inv),
            "--store",
            str(store),
            "--auth-hash",
            "a" * 64,
            "--out",
            str(inv),
        ]
    )
    assert res_coll_inv.returncode == 2
    assert not store.exists()

    res_coll_store = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(inv),
            "--store",
            str(store),
            "--auth-hash",
            "a" * 64,
            "--out",
            str(store / "HEAD"),
        ]
    )
    assert res_coll_store.returncode == 2
    assert not store.exists()


def test_strict_json_hardening_never_exits_1(tmp_path: Path) -> None:
    store = tmp_path / "store"
    cases = [
        ("dup.json", '{"a": 1, "a": 2}'),
        ("nan.json", '{"a": NaN}'),
        ("inf.json", '{"a": Infinity}'),
        ("ovf.json", '{"a": 1e999}'),
        ("surr.json", '{"a": "\\uD800"}'),
        ("deep.json", "{" * 70 + "}" * 70),
        ("huge.json", '{"a": ' + "1" * 5000 + "}"),
        ("bom.json", '\ufeff{"schema_version": "1"}'),
    ]
    for name, body in cases:
        p = tmp_path / name
        p.write_text(body, encoding="utf-8")
        res = _run_cli(
            [
                "baseline",
                "set",
                "--inventory",
                str(p),
                "--store",
                str(store),
                "--auth-hash",
                "a" * 64,
            ]
        )
        assert res.returncode == 3, (
            f"expected exit 3 (not 1) for {name}: rc={res.returncode}, err={res.stderr}"
        )

    # Invalid --seq values must exit 2
    append_baseline_record(
        _write_inv(tmp_path, "valid.json", _make_inventory()),
        store,
        auth_hash="a" * 64,
    )
    for bad_seq in ("00", "01", "-1", "1\n", "١", "9" * 100):
        res_seq = _run_cli(
            ["baseline", "show", "--store", str(store), "--seq", bad_seq]
        )
        assert res_seq.returncode == 2, f"expected exit 2 for --seq {bad_seq!r}"


def test_atomic_write_preserves_posix_mode_and_refuses_symlink_target(
    tmp_path: Path,
) -> None:
    target = tmp_path / "out.json"
    target.write_bytes(b"old")
    if hasattr(os, "fchmod"):
        fchmod_modes: list[int] = []
        real_fchmod = os.fchmod

        def _spy_fchmod(fd: int, mode: int) -> None:
            fchmod_modes.append(stat.S_IMODE(mode))
            real_fchmod(fd, mode)

        with patch("net_exposure.baseline.os.fchmod", side_effect=_spy_fchmod):
            atomic_write_bytes(target, b"new\n")
        assert len(fchmod_modes) == 1
        assert target.read_bytes() == b"new\n"
    else:
        atomic_write_bytes(target, b"new\n")
        assert target.read_bytes() == b"new\n"

    # Mocked symlink target refused
    real_lstat = os.lstat
    fake_symlink = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)

    def _mock_lstat(p: os.PathLike[str] | str) -> Any:
        if Path(p) == target:
            return fake_symlink
        return real_lstat(p)

    with patch("net_exposure.profiles.os.lstat", side_effect=_mock_lstat):
        with pytest.raises(UsageError, match="Refusing symlink"):
            atomic_write_bytes(target, b"evil\n")


def test_show_baseline_record_missing_seq_or_hash_exits_2(tmp_path: Path) -> None:
    store, _, _ = _build_chain(tmp_path)
    with pytest.raises(UsageError, match="not found"):
        show_baseline_record(store, seq=99)
    with pytest.raises(UsageError, match="not found"):
        show_baseline_record(store, record_hash="f" * 64)


def test_r1_extreme_rfc3339_timestamps_exit_2_not_1(tmp_path: Path) -> None:
    from net_exposure.schema import normalize_rfc3339_utc

    inv = _write_inv(tmp_path, "inv.json", _make_inventory())
    for extreme_ts in (
        "0001-01-01T00:00:00+05:30",
        "9999-12-31T23:59:59-08:00",
    ):
        with pytest.raises(ValueError, match="overflows UTC"):
            normalize_rfc3339_utc(extreme_ts)
        res = _run_cli(
            [
                "diff",
                "--baseline",
                str(inv),
                "--current",
                str(inv),
                "--ingested-at",
                extreme_ts,
            ]
        )
        assert res.returncode == 2, (
            f"expected exit 2 (not 1) for {extreme_ts!r}, got {res.returncode}: {res.stderr}"
        )


def test_r1_diff_record_file_protects_enclosing_store_and_verifies_chain(
    tmp_path: Path,
) -> None:
    store, records, _ = _build_chain(tmp_path)
    current = _write_inv(tmp_path, "cur.json", _make_inventory(version="2.0.0"))
    rec2_path = (
        store / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{records[2].record_hash}.json"
    )
    head_path = store / HEAD_FILENAME
    original_head = head_path.read_bytes()

    # Refuses --out <store>/HEAD when --baseline is a record file inside <store>
    res_head = _run_cli(
        [
            "diff",
            "--baseline",
            str(rec2_path),
            "--current",
            str(current),
            "--out",
            str(head_path),
        ]
    )
    assert res_head.returncode == 2
    assert head_path.read_bytes() == original_head

    # Refuses --out <store>/objects/inventories/<sha>.json as well
    inv_blob = (
        store
        / OBJECTS_DIRNAME
        / INVENTORIES_DIRNAME
        / f"{records[2].inventory_sha256}.json"
    )
    original_blob = inv_blob.read_bytes()
    res_blob = _run_cli(
        [
            "diff",
            "--baseline",
            str(rec2_path),
            "--current",
            str(current),
            "--out",
            str(inv_blob),
        ]
    )
    assert res_blob.returncode == 2
    assert inv_blob.read_bytes() == original_blob

    # Deleting genesis record makes diff against single record file inside store fail closed (exit 3)
    (
        store / OBJECTS_DIRNAME / RECORDS_DIRNAME / f"{records[0].record_hash}.json"
    ).unlink()
    res_broken = _run_cli(
        [
            "diff",
            "--baseline",
            str(rec2_path),
            "--current",
            str(current),
        ]
    )
    assert res_broken.returncode == 3


def test_r1_windows_intermediate_trailing_dot_space_and_extra_reserved_names(
    tmp_path: Path,
) -> None:
    from net_exposure.baseline import validate_path_input

    bad_windows_paths = (
        r"store.\HEAD",
        r"store \HEAD",
        r"foo..\bar.json",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "COM0",
        "LPT0",
        "COM0.json",
        "LPT0.json",
    )
    with patch("net_exposure.baseline.os.name", "nt"):
        for bad in bad_windows_paths:
            with pytest.raises(UsageError):
                validate_path_input(bad, label="test")


def test_r1_failed_initial_append_rolls_back_empty_store_dirs(tmp_path: Path) -> None:
    store = tmp_path / "new_store"
    inv = _write_inv(tmp_path, "inv.json", _make_inventory())

    with patch(
        "net_exposure.baseline.atomic_write_bytes",
        side_effect=UsageError("simulated HEAD write failure"),
    ):
        with pytest.raises(UsageError, match="simulated HEAD write failure"):
            append_baseline_record(inv, store, auth_hash="a" * 64)

    assert not store.exists()

    # Retrying succeeds cleanly at sequence 0
    rec = append_baseline_record(inv, store, auth_hash="a" * 64)
    assert rec.sequence == 0
    assert verify_baseline_store(store).head_record_hash == rec.record_hash
