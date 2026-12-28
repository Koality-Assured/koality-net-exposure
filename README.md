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

## Status: Slice 0 (nmap XML Parser + Inventory Schema v1)

This repository implements **Slice 0** of `koality-net-exposure`:

- **Safe, deterministic nmap `-oX` XML parser** (`src/net_exposure/parser.py`) built on `defusedxml`:
  - Permits bare `<!DOCTYPE nmaprun>` headers emitted by real `nmap -oX` runs while rejecting DTD internal subsets, external DTD identifiers (`SYSTEM`/`PUBLIC`), entity declarations, XXE, and billion-laughs payloads.
  - Tolerates upstream XML/DTD drift across nmap releases (e.g., `<hosthint>`, `<taskprogress>`, and unknown future tags; see nmap issue #2494).
  - Canonical ordering: hosts sorted by numeric IP address (`ipaddress`, IPv4 before IPv6; non-IP hosts sorted deterministically after), addresses sorted canonically, hostnames sorted by `(name, type)`, ports sorted by `(protocol, portid)` with canonical JSON tie-breaking, deduplicated sorted `cpe` list, and NSE `<script>` entries (port and host scripts) sorted by `(id, sha256, output)` with verbatim `output` and UTF-8 SHA-256 digest.
  - Volatile invocation metadata (`args`, timestamps, elapsed time, runstats) separated into `run_metadata` so `scan_metadata` and `hosts` remain invariant across identical captures.
- **Published JSON Schema v1** at [`schemas/inventory-v1.schema.json`](schemas/inventory-v1.schema.json) (Draft 2020-12).
- **Vendored frozen findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (from `Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)), reserved for Slice 4.
- **`nexscan` CLI** (`nexscan parse <nmap.xml> [--out <file>] [--profile-hash <hex>]`) writing deterministic UTF-8 LF JSON bytes directly to `stdout` or `--out`.
- **Golden-file & property tests** against three synthetic nmap `-oX` fixtures matching nmap `7.80` (`xmloutputversion="1.04"`), `7.92` (`1.05`), and `7.993` (`1.05`).
- **No LLM calls and no network calls** in the parser pipeline.

Slices 1–6 (scan profiles, live capture, baseline store, drift diff engine, authorization guardrails, and Docker nmap build-from-source packaging) are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-net-exposure.git
cd koality-net-exposure
python -m pip install -e ".[dev]"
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
```

`python -m net_exposure` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (valid inventory v1 JSON written) |
| `2` | Configuration or usage error (bad CLI args, invalid `--profile-hash`, missing/unreadable file) |
| `3` | Malformed, unsafe, or non-conforming XML input (syntax error, XXE/DTD bomb rejection, missing required attributes, invalid port/conf, schema validation failure) |

*(Exit code `1` is reserved for drift detected in Slice 4 `nexscan diff`.)*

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
| Slice 1 | Declarative scan profile configs and supported-flag matrix validator | Planned |
| Slice 2 | `nexscan capture` wrapper with `--dry-run` gate and raw XML evidence retention | Planned |
| Slice 3 | Append-only local content-addressed baseline store (`nexscan baseline set/show`) | Planned |
| Slice 4 | Offline `nexscan diff` emitting findings in the shared `findings-envelope-v0` schema | Planned |
| Slice 5 | Fail-closed authorization allowlist and rate-limit enforcement | Planned |
| Slice 6 | Reproducible Dockerfile building pinned nmap 7.993 from official sources | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures are synthetic (RFC 5737 / RFC 3849 documentation ranges only).

## License

MIT — see [LICENSE](LICENSE).
