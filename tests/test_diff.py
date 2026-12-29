"""Tests for Slice 4 offline drift diff engine and minimal baseline helper."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from net_exposure.baseline import append_baseline_record
from net_exposure.diff import (
    EPOCH_SENTINEL,
    diff_inventories,
)
from net_exposure.errors import NmapParseError, UsageError
from net_exposure.schema import validate_findings_envelope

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


def _make_script(script_id: str, output: str) -> dict[str, str]:
    return {
        "id": script_id,
        "output": output,
        "sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(),
    }


def _make_service(
    name: str,
    *,
    product: str | None = None,
    version: str | None = None,
    extrainfo: str | None = None,
    method: str | None = "probed",
    conf: int | None = 10,
) -> dict[str, Any]:
    return {
        "name": name,
        "product": product,
        "version": version,
        "extrainfo": extrainfo,
        "method": method,
        "conf": conf,
    }


def _make_port(
    portid: int,
    *,
    protocol: str = "tcp",
    state: str = "open",
    reason: str | None = "syn-ack",
    service: dict[str, Any] | None = None,
    scripts: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "portid": portid,
        "state": state,
        "reason": reason,
        "service": service,
        "cpe": [],
        "scripts": scripts or [],
    }


def _make_host(
    addr: str,
    *,
    addrtype: str = "ipv4",
    ports: list[dict[str, Any]] | None = None,
    host_scripts: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "addresses": [{"addr": addr, "addrtype": addrtype, "vendor": None}],
        "hostnames": [],
        "status": {"state": "up", "reason": "user-set"},
        "ports": ports or [],
        "host_scripts": host_scripts or [],
    }


def _make_inventory(
    hosts: list[dict[str, Any]],
    *,
    nmap_version: str = "7.993",
    run_start: int = 1792713600,
) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "scan_metadata": {
            "scanner": "nmap",
            "nmap_version": nmap_version,
            "xml_output_version": "1.05",
            "profile_hash": "a" * 64,
        },
        "run_metadata": {
            "start": run_start,
            "finished_time": run_start + 5,
            "elapsed_seconds": 5.0,
        },
        "hosts": hosts,
    }


def test_zero_drift_returns_exit_0_and_empty_findings() -> None:
    baseline = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(
                        80,
                        service=_make_service(
                            "http", product="nginx", version="1.24.0"
                        ),
                        scripts=[_make_script("http-title", "Ready")],
                    )
                ],
                host_scripts=[_make_script("clock-skew", "mean: 0s")],
            )
        ],
        run_start=1792713600,
    )
    # Different volatile run_metadata timestamp and different script output text
    current = copy.deepcopy(baseline)
    current["run_metadata"]["start"] = 1792800000
    current["run_metadata"]["finished_time"] = 1792800010
    current["hosts"][0]["ports"][0]["scripts"] = [
        _make_script("http-title", "Changed Content — Should Not Trigger Drift")
    ]
    current["hosts"][0]["host_scripts"] = [_make_script("clock-skew", "mean: +2s")]

    result = diff_inventories(baseline, current)
    assert result.exit_code == 0
    assert result.drift_count == 0
    assert result.envelope["findings"] == []
    assert result.envelope["envelope_version"] == "0"
    assert result.envelope["ext_net_nmap_version"] == "7.993"
    assert result.envelope["ext_net_baseline_nmap_version"] == "7.993"
    validate_findings_envelope(result.envelope)


def test_added_and_removed_port_on_existing_host() -> None:
    baseline = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(22, service=_make_service("ssh", product="OpenSSH")),
                    _make_port(80, service=_make_service("http", product="nginx")),
                ],
            )
        ]
    )
    current = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(22, service=_make_service("ssh", product="OpenSSH")),
                    _make_port(
                        8080, service=_make_service("http-proxy", product="Envoy")
                    ),
                ],
            )
        ]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    by_rule = {f["rule_id"]: f for f in result.envelope["findings"]}
    assert set(by_rule) == {"net-port-added", "net-port-removed"}

    added = by_rule["net-port-added"]
    assert added["severity"] == "high"
    assert added["confidence"] == "high"
    assert added["ext_net_evidence_class"] == "verified"
    assert added["ext_net_portid"] == 8080
    assert added["ext_net_protocol"] == "tcp"
    assert added["ext_net_change_type"] == "port_added"
    assert added["location"] == {"path": "203.0.113.10"}
    assert "start_line" not in added["location"]
    assert added["timestamps"] == {"ingested_at": EPOCH_SENTINEL}

    removed = by_rule["net-port-removed"]
    assert removed["severity"] == "info"
    assert removed["confidence"] == "high"
    assert removed["ext_net_evidence_class"] == "verified"
    assert removed["ext_net_portid"] == 80
    assert removed["ext_net_protocol"] == "tcp"
    assert removed["ext_net_change_type"] == "port_removed"
    assert removed["location"] == {"path": "203.0.113.10"}


def test_port_state_change_verified_vs_flapping_filtered() -> None:
    baseline = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(22, state="open"),
                    _make_port(443, state="open"),
                ],
            )
        ]
    )
    current = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(22, state="closed"),
                    _make_port(443, state="filtered"),
                ],
            )
        ]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    by_port = {f["ext_net_portid"]: f for f in result.envelope["findings"]}

    ssh_change = by_port[22]
    assert ssh_change["rule_id"] == "net-port-state-changed"
    assert ssh_change["severity"] == "medium"
    assert ssh_change["confidence"] == "high"
    assert ssh_change["ext_net_evidence_class"] == "verified"
    assert ssh_change["ext_net_change_type"] == "port_state_changed"

    tls_change = by_port[443]
    assert tls_change["rule_id"] == "net-port-state-changed"
    assert tls_change["severity"] == "low"
    assert tls_change["confidence"] == "medium"
    assert tls_change["ext_net_evidence_class"] == "likely"


def test_service_version_change_and_low_conf_annotation() -> None:
    baseline = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(
                        80,
                        service=_make_service(
                            "http", product="nginx", version="1.24.0", conf=10
                        ),
                    ),
                    _make_port(
                        8000,
                        service=_make_service("http-alt", method="table", conf=2),
                    ),
                    _make_port(
                        9000,
                        service=_make_service("cslistener", method="table", conf=0),
                    ),
                ],
            )
        ]
    )
    current = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(
                        80,
                        service=_make_service(
                            "http", product="nginx", version="1.26.1", conf=10
                        ),
                    ),
                    _make_port(
                        8000,
                        service=_make_service("irdmi", method="table", conf=2),
                    ),
                    _make_port(
                        9000,
                        service=_make_service("etlservicemgr", method="table", conf=0),
                    ),
                ],
            )
        ]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    by_port = {f["ext_net_portid"]: f for f in result.envelope["findings"]}

    nginx = by_port[80]
    assert nginx["rule_id"] == "net-service-changed"
    assert nginx["severity"] == "medium"
    assert nginx["confidence"] == "high"
    assert nginx["ext_net_evidence_class"] == "verified"

    conf2 = by_port[8000]
    assert conf2["rule_id"] == "net-service-changed"
    assert conf2["severity"] == "low"
    assert conf2["confidence"] == "low"
    assert conf2["ext_net_evidence_class"] == "likely"
    assert "conf=2" in conf2["message"]

    conf0 = by_port[9000]
    assert conf0["rule_id"] == "net-service-changed"
    assert conf0["severity"] == "info"
    assert conf0["confidence"] == "low"
    assert conf0["ext_net_evidence_class"] == "unverified"
    assert "conf=0" in conf0["message"]


def test_nse_script_presence_drift_port_and_host_with_sha256() -> None:
    added_script = _make_script("http-headers", "Server: nginx/1.26.1")
    removed_script = _make_script("ssl-cert", "Subject: test")
    kept_before = _make_script("http-title", "Before")
    kept_after = _make_script("http-title", "After — ignored content change")
    host_added = _make_script("nbstat", "SYNTH-NODE")

    baseline = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[_make_port(443, scripts=[kept_before, removed_script])],
            )
        ]
    )
    current = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[_make_port(443, scripts=[kept_after, added_script])],
                host_scripts=[host_added],
            )
        ]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    findings = result.envelope["findings"]
    assert len(findings) == 3

    by_script = {f["ext_net_script_id"]: f for f in findings}
    assert set(by_script) == {"http-headers", "ssl-cert", "nbstat"}

    assert by_script["http-headers"]["rule_id"] == "net-script-added"
    assert by_script["http-headers"]["ext_net_script_sha256"] == added_script["sha256"]
    assert by_script["http-headers"]["ext_net_script_scope"] == "port"
    assert by_script["http-headers"]["ext_net_portid"] == 443

    assert by_script["ssl-cert"]["rule_id"] == "net-script-removed"
    assert by_script["ssl-cert"]["ext_net_script_sha256"] == removed_script["sha256"]

    assert by_script["nbstat"]["rule_id"] == "net-script-added"
    assert by_script["nbstat"]["ext_net_script_scope"] == "host"
    assert by_script["nbstat"]["ext_net_portid"] is None
    assert by_script["nbstat"]["ext_net_protocol"] is None
    assert by_script["nbstat"]["ext_net_script_sha256"] == host_added["sha256"]


def test_host_add_and_remove_including_portless_hosts_and_ipv6_norm() -> None:
    baseline = _make_inventory([_make_host("198.51.100.5", ports=[])])
    current = _make_inventory(
        [
            _make_host("2001:0db8::0001", addrtype="ipv6", ports=[]),
            _make_host("203.0.113.20", ports=[_make_port(8443)]),
        ]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    tuples = {
        (f["rule_id"], f["location"]["path"], f["ext_net_portid"])
        for f in result.envelope["findings"]
    }
    assert tuples == {
        ("net-host-removed", "198.51.100.5", None),
        ("net-host-added", "2001:db8::1", None),
        ("net-host-added", "203.0.113.20", None),
        ("net-port-added", "203.0.113.20", 8443),
    }


def test_nmap_version_mismatch_refused_unless_allowed() -> None:
    baseline = _make_inventory([], nmap_version="7.92")
    current = _make_inventory([], nmap_version="7.993")

    with pytest.raises(UsageError) as exc_info:
        diff_inventories(baseline, current)
    assert exc_info.value.exit_code == 2
    assert "nmap_version mismatch" in str(exc_info.value)

    allowed = diff_inventories(baseline, current, allow_version_mismatch=True)
    assert allowed.exit_code == 0
    assert allowed.envelope["ext_net_baseline_nmap_version"] == "7.92"
    assert allowed.envelope["ext_net_nmap_version"] == "7.993"


def test_validate_findings_envelope_strict_regex_checks() -> None:
    base_res = diff_inventories(
        _make_inventory([]),
        _make_inventory([_make_host("203.0.113.99")]),
    )
    validate_findings_envelope(base_res.envelope)

    bad_finding_id = copy.deepcopy(base_res.envelope)
    bad_finding_id["findings"][0]["finding_id"] += "\n"
    with pytest.raises(NmapParseError):
        validate_findings_envelope(bad_finding_id)

    bad_evidence_hash = copy.deepcopy(base_res.envelope)
    bad_evidence_hash["findings"][0]["evidence_hash"] += "\n"
    with pytest.raises(NmapParseError):
        validate_findings_envelope(bad_evidence_hash)

    bad_ts = copy.deepcopy(base_res.envelope)
    bad_ts["findings"][0]["timestamps"]["ingested_at"] += "\n"
    with pytest.raises(NmapParseError):
        validate_findings_envelope(bad_ts)

    bad_date = copy.deepcopy(base_res.envelope)
    bad_date["findings"][0]["timestamps"]["ingested_at"] = "2026-99-99T00:00:00Z"
    with pytest.raises(NmapParseError):
        validate_findings_envelope(bad_date)

    bad_ext = copy.deepcopy(base_res.envelope)
    bad_ext["ext_net_bad\n"] = True
    with pytest.raises(NmapParseError):
        validate_findings_envelope(bad_ext)

    bad_lines = copy.deepcopy(base_res.envelope)
    bad_lines["findings"][0]["location"]["start_line"] = 10
    bad_lines["findings"][0]["location"]["end_line"] = 5
    with pytest.raises(NmapParseError):
        validate_findings_envelope(bad_lines)


def test_byte_identical_reruns_and_ingested_at_normalization() -> None:
    baseline = _make_inventory([_make_host("203.0.113.10", ports=[_make_port(22)])])
    current = _make_inventory(
        [_make_host("203.0.113.10", ports=[_make_port(22), _make_port(443)])]
    )

    r1 = diff_inventories(baseline, current)
    r2 = diff_inventories(baseline, current)
    assert r1.payload == r2.payload
    assert b"\r\n" not in r1.payload

    r_ts = diff_inventories(baseline, current, ingested_at="2026-12-29T00:00:00-05:00")
    assert r_ts.envelope["findings"][0]["timestamps"]["ingested_at"] == (
        "2026-12-29T05:00:00Z"
    )
    # finding_id must NOT change when ingested_at changes
    assert (
        r_ts.envelope["findings"][0]["finding_id"]
        == r1.envelope["findings"][0]["finding_id"]
    )


def test_end_to_end_demo_capture_baseline_rescan_diff_and_cp1252(
    tmp_path: Path,
) -> None:
    base_dir = tmp_path / "base"
    rescan_dir = tmp_path / "rescan"
    store_dir = tmp_path / "store"
    auth_hash = "b" * 64

    cap1 = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-sv-basic",
            "--fixture-xml",
            str(FIXTURES_DIR / "demo_baseline_capture.xml"),
            "--out-dir",
            str(base_dir),
        ]
    )
    assert cap1.returncode == 0

    bset = _run_cli(
        [
            "baseline",
            "set",
            "--inventory",
            str(base_dir / "inventory.json"),
            "--store",
            str(store_dir),
            "--auth-hash",
            auth_hash,
        ]
    )
    assert bset.returncode == 0
    assert b"\r\n" not in bset.stdout

    bshow = _run_cli(["baseline", "show", "--store", str(store_dir)])
    assert bshow.returncode == 0
    assert b"\r\n" not in bshow.stdout
    assert bshow.stdout == bset.stdout

    bshow_inv = _run_cli(
        ["baseline", "show", "--store", str(store_dir), "--inventory-only"]
    )
    assert bshow_inv.returncode == 0
    assert bshow_inv.stdout == (base_dir / "inventory.json").read_bytes()

    cap2 = _run_cli(
        [
            "capture",
            "--target",
            "203.0.113.10",
            "--profile",
            "tcp-sv-basic",
            "--fixture-xml",
            str(FIXTURES_DIR / "demo_rescan_capture.xml"),
            "--out-dir",
            str(rescan_dir),
        ]
    )
    assert cap2.returncode == 0

    # Zero-drift self-diff against store directory
    same = _run_cli(
        [
            "diff",
            "--baseline",
            str(store_dir),
            "--current",
            str(base_dir / "inventory.json"),
        ],
        env_overrides={"PYTHONIOENCODING": "cp1252"},
    )
    assert same.returncode == 0
    assert b"\r\n" not in same.stdout
    assert json.loads(same.stdout.decode("utf-8"))["findings"] == []

    # Drift diff under cp1252 stdout encoding
    diff1 = _run_cli(
        [
            "diff",
            "--baseline",
            str(store_dir),
            "--current",
            str(rescan_dir / "inventory.json"),
        ],
        env_overrides={"PYTHONIOENCODING": "cp1252"},
    )
    diff2 = _run_cli(
        [
            "diff",
            "--baseline",
            str(store_dir),
            "--current",
            str(rescan_dir / "inventory.json"),
        ],
        env_overrides={"PYTHONIOENCODING": "cp1252"},
    )
    assert diff1.returncode == 1
    assert diff2.returncode == 1
    assert diff1.stdout == diff2.stdout
    assert b"\r\n" not in diff1.stdout

    env_doc = json.loads(diff1.stdout.decode("utf-8"))
    validate_findings_envelope(env_doc)

    findings = env_doc["findings"]
    assert len(findings) == 3
    by_rule = {f["rule_id"]: f for f in findings}
    assert set(by_rule) == {
        "net-port-added",
        "net-service-changed",
        "net-script-added",
    }
    assert by_rule["net-port-added"]["ext_net_portid"] == 8080
    assert by_rule["net-service-changed"]["ext_net_portid"] == 80
    assert "1.24.0" in by_rule["net-service-changed"]["message"]
    assert "1.26.1" in by_rule["net-service-changed"]["message"]
    assert by_rule["net-script-added"]["ext_net_script_id"] == "http-headers"


def test_cli_diff_exit_codes_for_version_mismatch_and_malformed_input(
    tmp_path: Path,
) -> None:
    inv_780 = tmp_path / "inv_780.json"
    inv_792 = tmp_path / "inv_792.json"
    bad_json = tmp_path / "bad.json"

    assert (
        _run_cli(
            [
                "parse",
                str(FIXTURES_DIR / "nmap_7_80.xml"),
                "--out",
                str(inv_780),
            ]
        ).returncode
        == 0
    )
    assert (
        _run_cli(
            [
                "parse",
                str(FIXTURES_DIR / "nmap_7_92.xml"),
                "--out",
                str(inv_792),
            ]
        ).returncode
        == 0
    )

    mismatch = _run_cli(["diff", "--baseline", str(inv_780), "--current", str(inv_792)])
    assert mismatch.returncode == 2
    assert b"nmap_version mismatch" in mismatch.stderr

    bad_ts = _run_cli(
        [
            "diff",
            "--baseline",
            str(inv_780),
            "--current",
            str(inv_780),
            "--ingested-at",
            "not-a-timestamp",
        ]
    )
    assert bad_ts.returncode == 2

    bad_json.write_bytes(b"{not valid json")
    malformed = _run_cli(
        ["diff", "--baseline", str(bad_json), "--current", str(inv_780)]
    )
    assert malformed.returncode == 3


def test_baseline_set_refuses_symlink_when_supported(tmp_path: Path) -> None:
    inv_file = tmp_path / "inv.json"
    inv_file.write_text(json.dumps(_make_inventory([])), encoding="utf-8")
    target = tmp_path / "real_store"
    target.mkdir()
    link = tmp_path / "link_store"

    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation not permitted on this environment.")

    with pytest.raises(UsageError) as exc_info:
        append_baseline_record(inv_file, link, auth_hash="c" * 64)
    assert "symlink" in str(exc_info.value).lower()


def test_port_added_factors_state_and_service_conf() -> None:
    baseline = _make_inventory([_make_host("203.0.113.10", ports=[])])
    current = _make_inventory(
        [
            _make_host(
                "203.0.113.10",
                ports=[
                    _make_port(
                        80,
                        state="open",
                        service=_make_service("http", product="nginx", conf=10),
                    ),
                    _make_port(81, state="filtered"),
                    _make_port(82, state="open|filtered"),
                    _make_port(83, state="closed"),
                    _make_port(
                        84,
                        state="open",
                        service=_make_service("http-alt", method="table", conf=2),
                    ),
                    _make_port(
                        85,
                        state="open",
                        service=_make_service("unknown", method="table", conf=0),
                    ),
                ],
            )
        ]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    by_port = {f["ext_net_portid"]: f for f in result.envelope["findings"]}

    assert (
        by_port[80]["severity"],
        by_port[80]["confidence"],
        by_port[80]["ext_net_evidence_class"],
    ) == ("high", "high", "verified")
    assert (
        by_port[81]["severity"],
        by_port[81]["confidence"],
        by_port[81]["ext_net_evidence_class"],
    ) == ("low", "medium", "likely")
    assert (
        by_port[82]["severity"],
        by_port[82]["confidence"],
        by_port[82]["ext_net_evidence_class"],
    ) == ("low", "medium", "likely")
    assert (
        by_port[83]["severity"],
        by_port[83]["confidence"],
        by_port[83]["ext_net_evidence_class"],
    ) == ("info", "high", "verified")
    assert (
        by_port[84]["severity"],
        by_port[84]["confidence"],
        by_port[84]["ext_net_evidence_class"],
    ) == ("low", "low", "likely")
    assert (
        by_port[85]["severity"],
        by_port[85]["confidence"],
        by_port[85]["ext_net_evidence_class"],
    ) == ("low", "low", "unverified")


def test_mac_only_host_identity_has_no_uri_scheme_prefix() -> None:
    baseline = _make_inventory([])
    current = _make_inventory(
        [_make_host("00:00:5E:00:53:01", addrtype="mac", ports=[])]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    finding = result.envelope["findings"][0]
    assert finding["rule_id"] == "net-host-added"
    assert finding["location"]["path"] == "mac/00-00-5E-00-53-01"
    assert ":" not in finding["location"]["path"]


def test_service_tunnel_downgrade_triggers_service_changed() -> None:
    tls_svc = _make_service("http", product="nginx", version="1.26.1", conf=10)
    tls_svc["tunnel"] = "ssl"
    plain_svc = _make_service("http", product="nginx", version="1.26.1", conf=10)

    baseline = _make_inventory(
        [_make_host("203.0.113.10", ports=[_make_port(443, service=tls_svc)])]
    )
    current = _make_inventory(
        [_make_host("203.0.113.10", ports=[_make_port(443, service=plain_svc)])]
    )

    result = diff_inventories(baseline, current)
    assert result.exit_code == 1
    assert len(result.envelope["findings"]) == 1
    finding = result.envelope["findings"][0]
    assert finding["rule_id"] == "net-service-changed"
    assert "[ssl]" in finding["message"]
    assert finding["severity"] == "medium"
    assert finding["ext_net_evidence_class"] == "verified"
