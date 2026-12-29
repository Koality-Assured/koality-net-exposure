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

## Status: Slices 0, 1, 2, 3 & 4 (Parser + Profiles + Capture + Baseline Store + Offline Drift Diff)

This repository implements **Slices 0, 1, 2, 3, and 4** of `koality-net-exposure` (completing declarative scan profiles, append-only hash-chained baseline storage, and offline drift diffing):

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
- **Local-only, append-only, content-addressed, hash-chained baseline store** (`src/net_exposure/baseline.py`, `schemas/baseline-record-v1.schema.json`):
  - Content-addressed store layout under `<store_dir>`:
    - `HEAD` — exact 64-char lowercase hex SHA-256 `record_hash` terminated by LF (`\n`).
    - `objects/inventories/<inventory_sha256>.json` — canonical UTF-8 LF `inventory-v1` JSON blob (written with `O_CREAT | O_EXCL`, never overwritten).
    - `objects/records/<record_hash>.json` — canonical UTF-8 LF `baseline-record-v1` JSON record binding `inventory_sha256` to `profile_hash`, `nmap_version`, `authorization_record_hash` (strict `\A[0-9a-f]{64}\Z`), monotonic `sequence` (starting at `0`), `prev_record_hash` (`null` for genesis), and `record_hash`.
  - CLI commands: `nexscan baseline set`, `nexscan baseline show` (latest, `--seq`, or `--hash`/`--id`, optional `--inventory-only`), `nexscan baseline verify`, and `nexscan baseline history` (alias `list`).
  - Fail-closed immutability & integrity verification: detects tampered records/blobs, non-canonical formatting/whitespace, deleted middle/genesis/HEAD records, swapped records, sequence gaps, forked history, truncated `HEAD`, unreferenced/extra files, symlinks/NTFS junctions/reparse points (raw and `normpath`-collapsed), and hardlinks (`st_nlink != 1`).
  - Single-descriptor `O_NOFOLLOW`/`O_NONBLOCK`/`O_BINARY` bounded reads, atomic `os.replace` writes with POSIX mode preservation, and output collision checks (`normcase(realpath)` + `samestat`).
- **Offline drift diff engine** (`src/net_exposure/diff.py`):
  - Zero network calls and zero `nmap` calls; compares a current validated `inventory-v1` file against a **baseline store directory** (runs full `verify` first; supports `--baseline-seq` / `--baseline-hash`), a **baseline record JSON file** (verifies record hash, canonical bytes, sibling inventory blob, and bindings), or a legacy **raw `inventory-v1` JSON file**.
  - Refuses mismatched `nmap_version` values with exit `2` unless `--allow-version-mismatch` is passed.
  - Emits deterministic findings for `net-host-added`, `net-host-removed`, `net-port-added`, `net-port-removed`, `net-port-state-changed` (downgrading flapping-prone `filtered` transitions to `low`/`likely`), `net-service-changed` (annotating low-confidence `conf < 3` fields as `likely`/`unverified`), and `net-script-added`/`net-script-removed` (by NSE script `id` presence set only, storing verbatim SHA-256 digests).
  - Outputs frozen Findings Envelope v0 JSON validated strictly against the vendored schema (`location.path` set to normalized host IP, no fake `start_line`, deterministic `finding_id`, `evidence_hash`, epoch sentinel `ingested_at: "1970-01-01T00:00:00Z"`).
- **Published JSON Schemas**: [`schemas/inventory-v1.schema.json`](schemas/inventory-v1.schema.json), [`schemas/profile-v1.schema.json`](schemas/profile-v1.schema.json), and [`schemas/baseline-record-v1.schema.json`](schemas/baseline-record-v1.schema.json) (Draft 2020-12).
- **Vendored frozen findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (from `Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)).
- **`nexscan` CLI** (`nexscan parse`, `nexscan profile list/show/validate`, `nexscan capture`, `nexscan baseline set/show/verify/history`, `nexscan diff`) writing deterministic UTF-8 LF JSON bytes directly to `stdout`, `--out`, or `--out-dir`.
- **Golden-file, profile validator, capture, baseline store, and drift diff tests** against synthetic nmap `-oX` fixtures matching nmap `7.80` (`xmloutputversion="1.04"`), `7.92` (`1.05`), and `7.993` (`1.05`), plus the two-capture demo pair (`demo_baseline_capture.xml` / `demo_rescan_capture.xml`).
- **No LLM calls and no network calls** in default, offline, or test modes.

Slices 5 and 6 (full rate-limit/interval guardrails and Docker nmap build-from-source packaging) are **planned** — see [Roadmap](#roadmap) below. Note: `nmap` is not installed in the local dev environment; live `nmap` capture remains unverified until Slice 5/6.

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

# 2. Append to local append-only hash-chained baseline store (pass --auth-hash or --allowlist)
nexscan baseline set --inventory out/base/inventory.json --store out/store \
  --auth-hash 0000000000000000000000000000000000000000000000000000000000000000

# 3. Verify entire baseline hash chain and blobs
nexscan baseline verify --store out/store

# 4. Capture rescan inventory offline (adds 8080/tcp, updates nginx 1.24.0 -> 1.26.1, adds http-headers)
nexscan capture --target 203.0.113.10 --profile tcp-sv-basic \
  --fixture-xml tests/fixtures/demo_rescan_capture.xml --out-dir out/rescan

# 5. Compute offline drift diff against verified store (exit code 1 = drift found; 0 = no drift)
nexscan diff --baseline out/store --current out/rescan/inventory.json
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

# Inspect the latest baseline record, or select by --seq / --hash (--id)
nexscan baseline show --store out/store
nexscan baseline show --store out/store --seq 0 --inventory-only

# Verify hash chain, content-addressed blobs, sequence monotonicity, and store layout
nexscan baseline verify --store out/store

# Print ordered baseline history (genesis to HEAD)
nexscan baseline history --store out/store

# Diff against a specific store revision or legacy raw inventory JSON
nexscan diff --baseline out/store --baseline-seq 0 --current out/rescan/inventory.json
nexscan diff --baseline old.json --current new.json --allow-version-mismatch
```

`python -m net_exposure` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (no drift found for `diff`, valid inventory/baseline/dry-run written) |
| `1` | Drift found (`nexscan diff` emitted one or more findings) |
| `2` | Configuration, usage, or authorization refusal (bad CLI args, invalid profile / unknown or disallowed flag / missing pin / unsupported `nmap_version`, invalid `--profile-hash` or `--ingested-at`, missing/invalid `--allowlist`, target outside allowlist, `nmap_version` mismatch without `--allow-version-mismatch`, reparse point/symlink path, missing/unreadable file) |
| `3` | Integrity, execution, or malformed input error (baseline store tampering, hash-chain break, missing/corrupt blob, orphan/forked/extra record, hardlink/symlink inside store, `nmap` binary unavailable, `nmap` non-zero exit/timeout, missing `-oX` output, malformed/unsafe XML, invalid inventory/envelope JSON or schema validation failure) |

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
| Slice 3 | Append-only local content-addressed baseline store with hash-chain verification (`nexscan baseline set/show/verify/history`) | **Implemented** |
| Slice 4 | Offline `nexscan diff` emitting findings in frozen `findings-envelope-v0` (supports store dir, record file, or raw inventory JSON) | **Implemented** |
| Slice 5 | Full fail-closed authorization allowlist and rate-limit/interval enforcement | Planned |
| Slice 6 | Reproducible Dockerfile building pinned nmap 7.993 from official sources | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures are synthetic (RFC 5737 / RFC 3849 documentation ranges only).

## License

MIT — see [LICENSE](LICENSE).
