<div align="center">

![Koality Net Exposure Banner](assets/koality-net-exposure-banner.svg)

# Koality Net Exposure

<p align="center">
  <img src="assets/koality-net-exposure-logo.svg" alt="Koality Net Exposure Logo" width="128" height="128" />
</p>

**Deterministic nmap exposure inventory with baseline drift detection.**

[![CI](https://github.com/Koality-Assured/koality-net-exposure/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-net-exposure/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Inventory](https://img.shields.io/badge/domain-inventory-blueviolet.svg)](https://github.com/Koality-Assured/koality-net-exposure)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Authorized Use Only

This tool is intended solely for authorized network security inventory and defensive exposure monitoring against systems you own or have explicit written authorization to assess.

- Do not scan targets outside declared, written authorization scope.
- Do not commit real scan XML outputs, IP inventories, or baseline files to public repositories.
- All fixtures committed to this repository use RFC 5737 / RFC 3849 documentation IP ranges and synthetic host/service data only.

## Status: Slices 0, 1, 2 & 4 (Parser + Profiles + Capture + Offline Drift Diff)

This repository implements **Slices 0, 1, 2, and 4** of `koality-net-exposure` (completing declarative scan profiles and the POC flow: `profile validate → capture → baseline → rescan → diff`):

- **Safe, deterministic nmap `-oX` XML parser** (`src/net_exposure/parser.py`) built on `defusedxml`:
  - Permits bare `<!DOCTYPE nmaprun>` headers emitted by real `nmap -oX` runs while rejecting DTD internal subsets, external DTD identifiers (`SYSTEM`/`PUBLIC`), entity declarations, XXE, and billion-laughs payloads.
  - Tolerates upstream XML/DTD drift across nmap releases (e.g., `<hosthint>`, `<taskprogress>`, and unknown future tags; see nmap issue #2494).
  - Canonical ordering: hosts sorted by numeric IP address (`ipaddress`, IPv4 before IPv6; non-IP hosts sorted deterministically after), addresses sorted canonically, hostnames sorted by `(name, type)`, ports sorted by `(protocol, portid)` with canonical JSON tie-breaking, deduplicated sorted `cpe` list, and NSE `<script>` entries (port and host scripts) sorted by `(id, sha256, output)` with verbatim `output` and UTF-8 SHA-256 digest.
  - Volatile invocation metadata (`args`, timestamps, elapsed time, runstats) separated into `run_metadata` so `scan_metadata` and `hosts` remain invariant across identical captures.
- **Declarative scan profiles & supported-flag matrix validator** (`src/net_exposure/profiles.py`, `profiles/*.json`, `schemas/profile-v1.schema.json`):
  - Declarative JSON profile files separated from the engine with `schema_version`, pinned `nmap_version` (`"7.993"`), exact `flags` list, allowlisted read-only `scripts` list, `timeout_seconds`, and `pacing` bounds (`max_rate`, optional `min_parallelism`, `max_parallelism`).
  - Ships three built-in TCP profiles: `tcp-discovery`, `tcp-sv-basic`, and `tcp-sv-full` (`udp-top` is deferred post-v1 per project Open Question #3 until TCP drift detection is proven).
  - Strict engine-side supported-flag matrix rejects unknown flags, output redirection (`-o*`, `--stylesheet`, `--webxml`, `--no-stylesheet`, `--append-output`), script/arg injection (`--script*`, `--script-args*`), target specification flags (`-iL`, `-iR`, `--exclude*`, `--`), UDP flags (`-sU`), missing pins, unsupported `nmap_version`, invalid/non-finite/bool timeouts or pacing, duplicate keys, lone surrogates, excessive JSON nesting, huge integers, non-ASCII digits, trailing newlines, and symlink/junction ancestor paths.
  - Canonical `profile_hash` is computed as SHA-256 over the canonical JSON bytes of the validated profile document.
- **Capture mode with dry-run & offline fixture replay** (`src/net_exposure/capture.py`):
  - Accepts built-in profile names (`tcp-discovery`, `tcp-sv-basic`, `tcp-sv-full`) or a validated declarative profile JSON path via `--profile <name-or-path>` (no output redirection flags, no shell metacharacters, `shell=False` always).
  - Fail-closed minimal allowlist gate (`--allowlist <file>` JSON with `targets`, `purpose`, and `authorization_ref`): live captures without an allowlist or targeting any IP/CIDR outside the allowlist abort with exit `2` before any subprocess or packet.
  - `--dry-run` emits a deterministic JSON plan showing exact scope, `argv`, profile hash, and allowlist reference with zero packets sent.
  - `--fixture-xml <path>` replays local `-oX` XML evidence completely offline (retains a byte-exact `capture.xml` copy when `--out-dir` is given) and emits canonical inventory v1.
  - Live captures require `nmap` installed on `PATH` and cleanly exit `3` if unavailable or if `nmap` fails.
- **Offline drift diff engine & minimal local baseline helper** (`src/net_exposure/diff.py`):
  - Zero network calls and zero `nmap` calls; compares two validated inventory v1 files and refuses mismatched `nmap_version` values with exit `2` unless `--allow-version-mismatch` is passed.
  - Emits deterministic findings for `net-host-added`, `net-host-removed`, `net-port-added`, `net-port-removed`, `net-port-state-changed` (downgrading flapping-prone `filtered` transitions to `low`/`likely`), `net-service-changed` (annotating low-confidence `conf < 3` fields as `likely`/`unverified`), and `net-script-added`/`net-script-removed` (by NSE script `id` presence set only, storing verbatim SHA-256 digests).
  - Outputs frozen Findings Envelope v0 JSON validated strictly against the vendored schema (`location.path` set to normalized host IP, no fake `start_line`, deterministic `finding_id`, `evidence_hash`, epoch sentinel `ingested_at: "1970-01-01T00:00:00Z"`).
  - Includes minimal local deterministic `nexscan baseline set/show` helper for POC workflows (full append-only hash-chained baseline store remains Slice 3).
- **Published JSON Schema v1** at [`schemas/inventory-v1.schema.json`](schemas/inventory-v1.schema.json) (Draft 2020-12).
- **Vendored frozen findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (from `Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)).
- **`nexscan` CLI** (`nexscan parse`, `nexscan profile list/show/validate`, `nexscan capture`, `nexscan baseline set/show`, `nexscan diff`) writing deterministic UTF-8 LF JSON bytes directly to `stdout`, `--out`, or `--out-dir`.
- **Golden-file, profile validator, capture, and drift diff tests** against synthetic nmap `-oX` fixtures matching nmap `7.80` (`xmloutputversion="1.04"`), `7.92` (`1.05`), and `7.993` (`1.05`), plus the two-capture demo pair (`demo_baseline_capture.xml` / `demo_rescan_capture.xml`).
- **No LLM calls and no network calls** in default, offline, or test modes.

Slices 3, 5, and 6 (append-only hash-chained baseline store, full rate-limit/interval guardrails, and Docker nmap build-from-source packaging) are **planned** — see [Roadmap](#roadmap) below. Note: `nmap` is not installed in the local dev environment; live `nmap` capture remains unverified until Slice 5/6.

## Install

Requires Python 3.11+. Live `nexscan capture` runs additionally require `nmap` on `PATH`; `--dry-run` and `--fixture-xml` modes work offline without `nmap`.

```bash
git clone https://github.com/Koality-Assured/koality-net-exposure.git
cd koality-net-exposure
python -m pip install -e ".[dev]"
```

## Headline Offline Demo (Capture → Baseline → Rescan → Diff)

Run the entire POC workflow offline using the committed synthetic RFC 5737 fixtures (no `nmap` binary or network access required):

```bash
# 1. Capture baseline inventory offline
nexscan capture --target 203.0.113.10 --profile tcp-sv-basic \
  --fixture-xml tests/fixtures/demo_baseline_capture.xml --out-dir out/base

# 2. Record minimal local deterministic baseline
nexscan baseline set --inventory out/base/inventory.json --out out/baseline.json

# 3. Capture rescan inventory offline (adds 8080/tcp, updates nginx 1.24.0 -> 1.26.1, adds http-headers)
nexscan capture --target 203.0.113.10 --profile tcp-sv-basic \
  --fixture-xml tests/fixtures/demo_rescan_capture.xml --out-dir out/rescan

# 4. Compute offline drift diff (exit code 1 = drift found; 0 = no drift)
nexscan diff --baseline out/baseline.json --current out/rescan/inventory.json
```

## CLI Usage

```bash
# Parse an nmap -oX XML file and write UTF-8 LF JSON to stdout
nexscan parse tests/fixtures/nmap_7_99_3.xml

# Write output to a file with a pinned SHA-256 profile hash
nexscan parse tests/fixtures/nmap_7_80.xml \
  --profile-hash 0000000000000000000000000000000000000000000000000000000000000000 \
  --out inventory.json

# Read from stdin and write to stdout
cat tests/fixtures/nmap_7_92.xml | nexscan parse - --out -

# List built-in declarative scan profiles
nexscan profile list

# Inspect a built-in profile or custom profile JSON file
nexscan profile show tcp-sv-full

# Strictly validate a declarative scan profile JSON file (exit 0 valid, 2 invalid)
nexscan profile validate profiles/tcp-sv-basic.json

# Preview exact capture argv, profile hash, and scope without sending packets
nexscan capture --target 203.0.113.10 --profile tcp-discovery --dry-run

# Use a custom validated profile JSON file with capture
nexscan capture --target 203.0.113.10 --profile profiles/tcp-sv-full.json --dry-run

# Live capture (requires --allowlist and nmap on PATH)
nexscan capture \
  --target 203.0.113.10 \
  --profile tcp-sv-basic \
  --allowlist allowlist.json \
  --out-dir out/

# Inspect a validated local baseline JSON deterministically
nexscan baseline show --baseline out/baseline.json

# Allow comparing across different nmap releases explicitly
nexscan diff --baseline old.json --current new.json --allow-version-mismatch
```

`python -m net_exposure` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (no drift found for `diff`, valid inventory/baseline/dry-run written) |
| `1` | Drift found (`nexscan diff` emitted one or more findings) |
| `2` | Configuration, usage, or authorization refusal (bad CLI args, invalid profile / unknown or disallowed flag / missing pin / unsupported `nmap_version`, invalid `--profile-hash` or `--ingested-at`, missing/invalid `--allowlist`, target outside allowlist, `nmap_version` mismatch without `--allow-version-mismatch`, reparse point/symlink path, missing/unreadable file) |
| `3` | Scan execution or malformed input error (`nmap` binary unavailable, `nmap` non-zero exit/timeout, missing `-oX` output, malformed/unsafe XML, invalid inventory/envelope JSON or schema validation failure) |

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Safe nmap `-oX` XML parser, inventory schema v1, vendored envelope v0, `nexscan parse`, synthetic golden tests (7.80 / 7.92 / 7.993) | **Implemented** |
| Slice 1 | Declarative scan profile configs (`profiles/*.json`), `schemas/profile-v1.schema.json`, supported-flag matrix, and `nexscan profile list/show/validate` (`udp-top` deferred post-v1) | **Implemented** |
| Slice 2 | `nexscan capture` wrapper with `--dry-run`, offline `--fixture-xml` replay, minimal allowlist gate, and raw XML evidence retention | **Implemented** |
| Slice 3 | Append-only local content-addressed baseline store with hash-chain verification | Planned |
| Slice 4 | Offline `nexscan diff` emitting findings in frozen `findings-envelope-v0` plus minimal local `nexscan baseline set/show` helper | **Implemented** |
| Slice 5 | Full fail-closed authorization allowlist and rate-limit/interval enforcement | Planned |
| Slice 6 | Reproducible Dockerfile building pinned nmap 7.993 from official sources | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures are synthetic (RFC 5737 / RFC 3849 documentation ranges only).

## License

MIT — see [LICENSE](LICENSE).
