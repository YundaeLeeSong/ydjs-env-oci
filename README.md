# ydjs-env-oci

Local **OCI** (**O**racle **C**loud **I**nfrastructure) control-plane CLI
(`ydjs-oci`), Windows `winget` and **IAM** (**I**dentity and **A**ccess
**M**anagement) bootstrap script, offline pytest suite, and Always Free
operations manuals packaged in the official `uv` `src/` layout.

## Repository Structure

This repository follows Astral's official `uv` packaged project layout using
the `uv_build` backend so installable Python code, OS helper scripts, offline
unit tests, and operational guides stay cleanly separated.

```text
ydjs-env-oci/
|-- .gitignore
|-- .python-version
|-- LICENSE
|-- pyproject.toml
|-- README.md
|-- uv.lock
|-- docs/
|   |-- ARCHITECTURE.md
|   |-- DB-HOSTING.md
|   |-- INSTRUCTIONS.md
|   `-- ORACLE_CLOUD_INFRA.md
|-- scripts/
|   `-- vm-oci.bat
|-- src/
|   `-- ydjs_env_oci/
|       |-- __init__.py
|       |-- __main__.py
|       `-- cli.py
`-- tests/
    `-- test_cli.py
```

- `src/ydjs_env_oci/` holds the installable Python CLI package (`ydjs-oci`
  entrypoint declared in [pyproject.toml](./pyproject.toml)), isolated from the
  project root to prevent working-directory import shadowing.
- `scripts/` contains non-Python host bootstrap tooling
  ([vm-oci.bat](./scripts/vm-oci.bat)), which installs `Oracle.OCI-CLI` on
  Windows via `winget`, runs IAM bootstrap, and hands off to `uv run ydjs-oci`.
- `tests/` contains the offline unit test suite
  ([test_cli.py](./tests/test_cli.py)), discovered automatically by
  `uv run pytest`.
- `docs/` holds all architectural specifications, onboarding guides, raw `oci`
  CLI manuals, and database hosting references.

## Prerequisites and Setup

1. Install **uv** (`0.11+`, on Windows via
   `winget install --id astral-sh.uv -e --source winget`).
2. Sync the isolated `.venv` and install the `ydjs-oci` package in editable
   mode from the repository root (`uv sync`).
3. On Windows, run the guided OCI CLI installer and IAM bootstrap wizard once
   (`.\scripts\vm-oci.bat`) to install `Oracle.OCI-CLI` and create
   `~/.oci/config`.

```powershell
# 1. Sync environment and install ydjs-oci package
uv sync

# 2. Run Windows OCI CLI installer and IAM bootstrap wizard
.\scripts\vm-oci.bat
```

Optional flags on [vm-oci.bat](./scripts/vm-oci.bat) include `--check`
(read-only status diagnostic), `--no-launch` (skip launching `ydjs-oci` after
setup), and `--help`.

## Usage

Launch the interactive dashboard and styled CRUD menu (or invoke any headless
subcommand) through `uv run`.

```powershell
# Interactive dashboard and menu
uv run ydjs-oci

# Equivalent module invocation
uv run python -m ydjs_env_oci

# Common headless diagnostics and dry-run commands
uv run ydjs-oci doctor
uv run ydjs-oci audit
uv run ydjs-oci audit --months 3 --json
uv run ydjs-oci vcn-secrules --refresh-my-ip
uv run ydjs-oci vol-backup --action list
uv run ydjs-oci vm-create --help
```

All 17 subcommands and 31 shorthand aliases are documented in
[docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) and
[docs/ORACLE_CLOUD_INFRA.md](./docs/ORACLE_CLOUD_INFRA.md).

## Running Offline Unit Tests

Execute the entire offline unit test suite from the repository root with zero
live cloud credentials or environment variables required.

```powershell
uv run pytest
```

[tests/test_cli.py](./tests/test_cli.py) mocks every `oci` CLI subprocess call
and defaults to non-routable RFC 5737 documentation IPv4 blocks
(`192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`), verifying firewall
safety guards, Always Free quota math, local `~/.ssh` and `~/.oci` key
classification, and JSON payload schemas completely offline.

## Documentation

| Document | Scope |
| --- | --- |
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | 2-VCN / 4-VM topology, AD/FD placement, CIS posture, quotas, and 5-layer CLI design |
| [docs/INSTRUCTIONS.md](./docs/INSTRUCTIONS.md) | Windows onboarding, IAM auth model, unreachable VM recovery, and OS image selection |
| [docs/ORACLE_CLOUD_INFRA.md](./docs/ORACLE_CLOUD_INFRA.md) | Raw `oci` CLI command reference across service families and `ydjs-oci` cheatsheet |
| [docs/DB-HOSTING.md](./docs/DB-HOSTING.md) | Docker Compose templates and firewall patterns for `arm64` database hosting |

## License

Released under the [MIT License](./LICENSE).

## Cloud Provider Profile

Peer environments -- [AWS][env-aws] | [Azure][env-azure] | [GCP][env-gcp] | **OCI**

- **Key Products** -- Compute (Bare Metal / Ampere ARM), Object Storage, Block
  Volumes, VCN, OKE, Autonomous DB, Exadata, AI Superclusters.
- **Strengths and Best Fit** -- Bare-metal performance, native Oracle Database
  and Exadata integration, 10 TB/month free global internet egress (`$0.0085/GB`
  after in North America, Europe, and the UK), Always Free compute, and
  dedicated AI GPU clusters. Best fit for Oracle DB workloads, egress-heavy
  apps, cost-sensitive compute, and large-scale AI training.
- **Key Trade-Offs** -- Smaller managed service catalog than AWS/Azure/GCP,
  uniform Standard Object Storage (`$0.0255/GB`) costs slightly more than
  US-baseline S3/Blob, egress overage rises to `$0.025/GB` in APAC/Japan/South
  America, and Oracle DB licensing can offset raw compute savings.

### Quarterly Benchmark Log

| Quarter | Share | YoY Growth (Scope) | Footprint | Pricing Note | Notable Shift |
| --- | --- | --- | --- | --- | --- |
| Q3 2026 | 4% (#4) | +121% (`$7.4B` FY27 Q1) | 100+ Regions | 10 TB free, `$0.0085` NA/EU | FY27 Q2 +146% (`$10B`) |

Sources -- Synergy Research Group (global share, tied with Alibaba at 4%) and
official Oracle earnings, OCI regions, and public pricing documentation.

[env-aws]: https://github.com/YundaeLeeSong/ydjs-env-aws#cloud-provider-profile
[env-azure]: https://github.com/YundaeLeeSong/ydjs-env-azure#cloud-provider-profile
[env-gcp]: https://github.com/YundaeLeeSong/ydjs-env-gcp#cloud-provider-profile
