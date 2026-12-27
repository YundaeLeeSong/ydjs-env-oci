# OCI CLI Complete Reference Manual

Core **OCI** (**O**racle **C**loud **I**nfrastructure) **CLI** (**C**ommand-**L**ine **I**nterface) command families for headless cloud administration are cataloged in this manual, covering global options, **IAM** (**I**dentity and **A**ccess **M**anagement), structured search, compute lifecycle, virtual networking, block storage, Object Storage, **OCIR** (**O**racle **C**loud **I**nfrastructure **R**egistry), Autonomous Database, monitoring, and wrapper subcommands in [src/ydjs_env_oci/cli.py](../src/ydjs_env_oci/cli.py). All commands and flags were verified against `oci` CLI `v3.96.3`.

## Contents

- [1. Local Toolchain Directory Map](#1-local-toolchain-directory-map)
- [2. Global CLI Flags and Windows Shell Quoting](#2-global-cli-flags-and-windows-shell-quoting)
- [3. Setup, Profiles, and IAM Identity](#3-setup-profiles-and-iam-identity)
- [4. Tenancy-Wide Resource Discovery (Structured Search)](#4-tenancy-wide-resource-discovery-structured-search)
- [5. Compute Instances - Provisioning, Lifecycle, and Recovery](#5-compute-instances---provisioning-lifecycle-and-recovery)
- [6. Virtual Networking - VCN, Subnets, Gateways, and Security Rules](#6-virtual-networking---vcn-subnets-gateways-and-security-rules)
- [7. Boot and Block Storage and Always Free Quota Governance](#7-boot-and-block-storage-and-always-free-quota-governance)
- [8. Object Storage, OCIR, and Autonomous Database](#8-object-storage-ocir-and-autonomous-database)
- [9. Monitoring Metrics and Audit Logs](#9-monitoring-metrics-and-audit-logs)
- [10. Automated Local Management via `uv run ydjs-oci`](#10-automated-local-management-via-uv-run-ydjs-oci)
- [11. Official Documentation References](#11-official-documentation-references)

## 1. Local Toolchain Directory Map

This directory separates installation, architecture, onboarding, raw CLI reference, and database guides into focused files.

| File | Role | Entry Point |
| :-- | :-- | :-- |
| [scripts/vm-oci.bat](../scripts/vm-oci.bat) | Guided Windows `winget` installer (`Oracle.OCI-CLI`) and one-time IAM bootstrap | `.\scripts\vm-oci.bat` (or `--check`) |
| [src/ydjs_env_oci/cli.py](../src/ydjs_env_oci/cli.py) | Tier-adaptive Python CLI control plane (audit, VCN, peering, VM, Bastion, storage, keys) | `uv run ydjs-oci` |
| [tests/test_cli.py](../tests/test_cli.py) | Offline mocked pytest suite covering all five layers and design invariants | `uv run pytest` |
| [README.md](../README.md) | Repository overview, `uv` project layout, quick start, and documentation index | Repo landing guide |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | Toolchain architecture, 2-VCN / 4-VM topology, AD/FD placement, quotas, and design patterns | Architecture spec |
| [INSTRUCTIONS.md](./INSTRUCTIONS.md) | Windows onboarding, IAM auth model, unreachable VM recovery, and OS image selection | Onboarding guide |
| [ORACLE_CLOUD_INFRA.md](./ORACLE_CLOUD_INFRA.md) | Raw `oci` CLI command reference across every service family | CLI manual |
| [DB-HOSTING.md](./DB-HOSTING.md) | Docker Compose templates and security patterns for `arm64` RDBMS and NoSQL hosting | Database guide |

## 2. Global CLI Flags and Windows Shell Quoting

Every `oci` command accepts common global flags for profiles, authentication, JSON filtering, pagination, and state polling.

| Global Flag | Purpose | Example |
| :-- | :-- | :-- |
| `--config-file <path>` | Override `%USERPROFILE%\.oci\config` (or `OCI_CLI_CONFIG_FILE`) | `--config-file "$env:USERPROFILE\.oci\config"` |
| `--profile <name>` | Select a profile section (or `OCI_CLI_PROFILE`) | `--profile <profile-name>` |
| `--region <id>` | Override target region for one call (or `OCI_CLI_REGION`) | `--region <region-identifier>` |
| `--auth <mode>` | Auth provider (`api_key`, `instance_principal`, `security_token`, `resource_principal`) | `--auth instance_principal` |
| `--output <fmt>` | Output format (`json` default or `table`) | `--output table` |
| `--query <jmespath>` | Filter JSON responses using JMESPath | `--query "data[].name"` |
| `--raw-output` | Print scalar strings without JSON quotes | `--query "data.id" --raw-output` |
| `--all` | Fetch every paginated page on `list` calls (mutually exclusive with `--limit`) | `--all` |
| `--wait-for-state <STATE>` | Block until target state (`RUNNING`, `AVAILABLE`, `ACTIVE`, `SUCCEEDED`, `TERMINATED`) | `--wait-for-state RUNNING` |
| `--max-wait-seconds <N>` | Override `1200`-second default timeout for `--wait-for-state` | `--max-wait-seconds 300` |
| `--from-json file://<path>` | Pass command parameters from a JSON file | `--from-json file://payload.json` |
| `--generate-param-json-input <opt>` | Print a valid skeleton JSON payload for complex flags | `--generate-param-json-input ingress-security-rules` |
| `--debug` | Print HTTP headers, signing string, and response diagnostics | `oci iam region list --debug` |

### Windows PowerShell 5.1 Quoting

Windows PowerShell 5.1 strips unescaped double quotes inside single-quoted native arguments. Escape internal double quotes (`\"`) around hyphenated OCI field names, or pass complex JSON payloads via `file://`.

```powershell
# PowerShell 5.1 safe JMESPath quoting
oci compute instance list `
  --compartment-id $TENANCY_OCID `
  --query 'data[].{Name:\"display-name\", State:\"lifecycle-state\", Shape:shape}' `
  --output table

# Shell-safe complex JSON via file://
oci network security-list update `
  --security-list-id $SL_OCID `
  --ingress-security-rules file://ingress_rules.json `
  --force
```

## 3. Setup, Profiles, and IAM Identity

### 3.1 CLI Setup and Credential Commands

| Command | Purpose | Key Notes |
| :-- | :-- | :-- |
| `oci --version` | Print installed OCI CLI version | Verifies `PATH` and binary health |
| `oci setup bootstrap` | One-time browser sign-in creating a `2048`-bit RSA key pair and `~/.oci/config` | Requires port `8181`, saves keys in `~/.oci/sessions/<profile>/oci_api_key.pem`, enter `N/A` twice for passwordless use |
| `oci setup config` | Manual config wizard for User OCID, Tenancy OCID, and Region | Requires manual upload of `oci_api_key_public.pem` in OCI Console |
| `oci setup keys` | Generate a standalone RSA PEM key pair | Prints MD5 fingerprint for Console upload |
| `oci setup repair-file-permissions --file <path>` | Restrict `.pem` and config file permissions to current user | Clears SDK permission warnings |
| `oci setup instance-principal` | Wizard for Dynamic Groups and Policies on an existing VM | Run from an authenticated shell |
| `oci session authenticate` | Browser-issued temporary **UPST** (**U**ser **P**rincipal **S**ession **T**oken, `5` to `60` min) | Requires `--auth security_token`, intended for temporary workstations only |

> [!IMPORTANT] **Startup `key_file` Validation** - `oci` checks every `key_file` path inside `~/.oci/config` before executing any command. Rename or remove `~/.oci/config` before re-running `oci setup bootstrap` if an old `.pem` file was deleted manually.

### 3.2 IAM Tenancy, Regions, Compartments, Keys, and Policies

```powershell
# Verify signed IAM auth and Home Region
oci iam region-subscription list --output table

# List commercial regions, Availability Domains (ADs), and Fault Domains (FDs)
oci iam region list --output table
oci iam availability-domain list --compartment-id $TENANCY_OCID --output table
oci iam fault-domain list --compartment-id $TENANCY_OCID --availability-domain $AD_NAME --output table

# List active sub-compartments recursively
oci iam compartment list --compartment-id $TENANCY_OCID --compartment-id-in-subtree true --all --output table

# Manage IAM API Signing Keys (max 3 active keys per user)
oci iam user api-key list --user-id $USER_OCID --output table
oci iam user api-key upload --user-id $USER_OCID --key-file "$env:USERPROFILE\.oci\oci_api_key_public.pem"
oci iam user api-key delete --user-id $USER_OCID --fingerprint "<colon-separated-fingerprint>" --force

# Manage IAM Auth Tokens (max 2 per user, used for OCIR docker login and Swift)
oci iam auth-token list --user-id $USER_OCID --output table
oci iam auth-token create --user-id $USER_OCID --description "ocir-docker-login"
oci iam auth-token delete --user-id $USER_OCID --auth-token-id $TOKEN_OCID --force

# Inspect Dynamic Groups and IAM Policies
oci iam dynamic-group list --compartment-id $TENANCY_OCID --all --output table
oci iam policy list --compartment-id $TENANCY_OCID --all --output table
```

## 4. Tenancy-Wide Resource Discovery (Structured Search)

`oci search resource structured-search` queries resources across every compartment in one call.

```powershell
# List all compute instances across every compartment
oci search resource structured-search `
  --query-text "query instance resources" `
  --query 'data.items[].{Name:\"display-name\", State:\"lifecycle-state\", OCID:identifier}' `
  --output table

# List only RUNNING instances
oci search resource structured-search --query-text "query instance resources where lifecycleState = 'RUNNING'"

# List VCNs, subnets, boot volumes, block volumes, or Autonomous Databases
oci search resource structured-search --query-text "query vcn resources"
oci search resource structured-search --query-text "query subnet resources"
oci search resource structured-search --query-text "query bootvolume resources"
oci search resource structured-search --query-text "query volume resources"
oci search resource structured-search --query-text "query autonomousdatabase resources"
```

## 5. Compute Instances - Provisioning, Lifecycle, and Recovery

### 5.1 Discovery of Instances, Images, Shapes, and Attachments

```powershell
# List and inspect compute instances and attached VNICs (Virtual Network Interface Cards)
oci compute instance list --compartment-id $COMP_OCID --all --output table
oci compute instance get --instance-id $INSTANCE_OCID
oci compute instance list-vnics --instance-id $INSTANCE_OCID --output table

# Discover live shapes and compatible platform OS images dynamically
oci compute shape list --compartment-id $TENANCY_OCID --all --output table
oci compute image list --compartment-id $TENANCY_OCID --shape $SHAPE_NAME --sort-by TIMECREATED --sort-order DESC --all
oci compute image get --image-id $IMAGE_OCID

# List VNIC, boot volume, and block volume attachments
oci compute vnic-attachment list --compartment-id $COMP_OCID --instance-id $INSTANCE_OCID
oci compute boot-volume-attachment list --compartment-id $COMP_OCID --availability-domain $AD_NAME --instance-id $INSTANCE_OCID
oci compute volume-attachment list --compartment-id $COMP_OCID --availability-domain $AD_NAME --instance-id $INSTANCE_OCID
```

### 5.2 Provisioning Compute Instances (`oci compute instance launch`)

Flexible shapes (`VM.Standard.A1.Flex`) require `--shape-config` (`ocpus` and `memoryInGBs`), whereas fixed shapes (`VM.Standard.E2.1.Micro`) omit `--shape-config`.

```powershell
# Launch a flexible shape instance
oci compute instance launch `
  --compartment-id $COMP_OCID `
  --availability-domain $AD_NAME `
  --display-name $DISPLAY_NAME `
  --shape $FLEX_SHAPE `
  --shape-config file://shape_config.json `
  --image-id $IMAGE_OCID `
  --subnet-id $SUBNET_OCID `
  --assign-public-ip true `
  --is-pv-encryption-in-transit-enabled true `
  --boot-volume-size-in-gbs $BOOT_GB `
  --ssh-authorized-keys-file $SSH_PUB_KEY `
  --wait-for-state RUNNING

# Launch a fixed shape instance (omit --shape-config)
oci compute instance launch `
  --compartment-id $COMP_OCID `
  --availability-domain $AD_NAME `
  --display-name $DISPLAY_NAME `
  --shape $FIXED_SHAPE `
  --image-id $IMAGE_OCID `
  --subnet-id $SUBNET_OCID `
  --assign-public-ip true `
  --boot-volume-size-in-gbs $BOOT_GB `
  --ssh-authorized-keys-file $SSH_PUB_KEY `
  --wait-for-state RUNNING
```

Example `shape_config.json` payload matching bounds returned by `oci compute shape list`.

```json
{
  "ocpus": "<ocpu-count>",
  "memoryInGBs": "<memory-gb>"
}
```

### 5.3 Power Actions, Recovery Escalation, and Termination

Compute lifecycle state transitions follow a strict control-plane state machine governed by `oci compute instance action` and `oci compute instance terminate`.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> PROVISIONING: instance launch
    PROVISIONING --> RUNNING: boot complete
    RUNNING --> STOPPED: STOP or SOFTSTOP
    STOPPED --> RUNNING: START
    RUNNING --> RUNNING: RESET, SOFTRESET, or DIAGNOSTICREBOOT
    RUNNING --> TERMINATED: terminate
    STOPPED --> TERMINATED: terminate
    TERMINATED --> [*]: boot volume deleted or preserved

    classDef state fill:#EEF2FF,stroke:#4F46E5,stroke-width:1px,color:#111
    class PROVISIONING,RUNNING,STOPPED,TERMINATED state
```

| Action / Command | Behavior | When to Use |
| :-- | :-- | :-- |
| `--action START` | Powers on a stopped instance | Bring a stopped VM online |
| `--action SOFTSTOP` | Graceful ACPI shutdown (up to `15` min) | Planned maintenance stop |
| `--action STOP` | Immediate hard power off | Unresponsive VM ignoring ACPI |
| `--action SOFTRESET` | Graceful ACPI reboot (up to `15` min) | Routine OS reboot |
| `--action RESET` | Hard power cycle | OOM-frozen VM with SSH banner timeout |
| `--action DIAGNOSTICREBOOT` | Rebuilds VM on physical host and boots | Final step when `RESET` fails |
| `--action REBOOTMIGRATE` | Moves VM to new physical hardware | Maintenance host migration |
| `oci compute instance terminate` | Deletes VM (`--preserve-boot-volume true` keeps disk, `false` reclaims `47 GB`+) | Decommissioning or same-AD VCN migration |

```powershell
oci compute instance action --instance-id $INSTANCE_OCID --action RESET --wait-for-state RUNNING
oci compute instance action --instance-id $INSTANCE_OCID --action SOFTRESET --wait-for-state RUNNING
oci compute instance action --instance-id $INSTANCE_OCID --action STOP --wait-for-state STOPPED
oci compute instance action --instance-id $INSTANCE_OCID --action START --wait-for-state RUNNING

# Permanent termination (note: OCI CLI v3.96.3 uses work-request state SUCCEEDED, not TERMINATED)
oci compute instance terminate `
  --instance-id $INSTANCE_OCID `
  --preserve-boot-volume false `
  --wait-for-state SUCCEEDED `
  --force
```

### 5.4 Out-of-Band SSH Serial Console Connections

OCI Serial Console connections (default cap `10` active per tenancy) expose hypervisor serial access when guest `sshd` or firewalls block SSH port `22`.

```powershell
oci compute instance-console-connection create --instance-id $INSTANCE_OCID --ssh-public-key-file $SSH_PUB_KEY --wait-for-state ACTIVE
oci compute instance-console-connection list --compartment-id $COMP_OCID --instance-id $INSTANCE_OCID
oci compute instance-console-connection delete --instance-console-connection-id $CONSOLE_CONN_OCID --force
```

## 6. Virtual Networking - VCN, Subnets, Gateways, and Security Rules

### 6.1 Provisioning a Public-Ready VCN Stack

A public-ready **VCN** (**V**irtual **C**loud **N**etwork) requires four sequential resources before launching any compute instance, namely a VCN, an **IGW** (**I**nternet **G**ateway), a `0.0.0.0/0` default route rule, and a regional public subnet.

```mermaid
flowchart LR
    vcn["1. VCN (10.0.0.0/16)"]
    igw["2. Internet Gateway (IGW)"]
    rt["3. Route Table (0.0.0.0/0 to IGW)"]
    snet["4. Regional Public Subnet (10.0.0.0/24)"]
    sec["Security List and Workload NSGs"]
    vm(["5. Compute Instance Primary VNIC"])

    vcn ==>|create inside VCN| igw
    igw ==>|set default target| rt
    rt ==>|bind to subnet| snet
    snet -->|attach rules| sec
    snet ==>|immutable subnet bind| vm

    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class vcn,igw,rt,snet,sec component
    class vm process
```

```powershell
# 1. Create VCN (10.0.0.0/16)
oci network vcn create --compartment-id $COMP_OCID --cidr-block "10.0.0.0/16" --display-name "app-vcn" --dns-label "appvcn" --wait-for-state AVAILABLE

# 2. Create and enable Internet Gateway
oci network internet-gateway create --compartment-id $COMP_OCID --vcn-id $VCN_OCID --display-name "app-igw" --is-enabled true --wait-for-state AVAILABLE

# 3. Route 0.0.0.0/0 to the Internet Gateway
#    route_rules.json: [{"destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK", "networkEntityId": "<IGW_OCID>"}]
oci network route-table update --rt-id $DEFAULT_RT_OCID --route-rules file://route_rules.json --force

# 4. Create regional Public Subnet (10.0.0.0/24)
oci network subnet create --compartment-id $COMP_OCID --vcn-id $VCN_OCID --cidr-block "10.0.0.0/24" --display-name "app-public-subnet" --dns-label "pubsubnet" --prohibit-public-ip-on-vnic false --wait-for-state AVAILABLE
```

### 6.2 Auditing Networking Resources

```powershell
oci network vcn list --compartment-id $COMP_OCID --all
oci network subnet list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network internet-gateway list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network nat-gateway list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network service-gateway list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network local-peering-gateway list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network route-table list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network security-list list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network nsg list --compartment-id $COMP_OCID --vcn-id $VCN_OCID --all
oci network public-ip list --compartment-id $COMP_OCID --scope REGION --all
```

### 6.3 Updating Security Rules Safely

Per [OCI Networking Overview](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/overview.htm), OCI Security Lists evaluate IP protocol numbers (`"6"` TCP, `"17"` UDP, `"1"` ICMP, `"all"`) on full ingress and egress arrays, and updates replace the entire array rather than appending incrementally.

Use the protocol table below when editing Security List or **NSG** (**N**etwork **S**ecurity **G**roup) JSON payloads.

| Protocol Value | Meaning | Options Field |
| :-- | :-- | :-- |
| `"6"` | TCP (SSH `22`, HTTP `80`, HTTPS `443`, PostgreSQL `5432`, MySQL `3306`) | `tcpOptions.destinationPortRange.{min, max}` |
| `"17"` | UDP (Minecraft Bedrock `19132`, WireGuard `51820`) | `udpOptions.destinationPortRange.{min, max}` |
| `"1"` | ICMP (Path MTU discovery and ping) | `icmpOptions.{type, code}` |
| `"all"` | All IP protocols | None |

> [!CAUTION] **SSH Lockout on Unmerged Updates** - Passing a single rule to `oci network security-list update` drops existing SSH port `22` rules unless merged first. Use `uv run ydjs-oci vcn-secrules` for safe read-merge-update.

Opening a port at the VCN layer is only half of the packet path.

> [!NOTE] **Guest OS Firewall Layer** - Guest Linux firewalls (`firewalld` on Oracle Linux or `ufw`/`iptables` on Ubuntu) must also allow the same destination port.

## 7. Boot and Block Storage and Always Free Quota Governance

### 7.1 Boot Volume and Block Volume Commands

Boot volumes (`47 GB` default floor) and standalone block volumes (`>= 50 GB` minimum) share the AD-scoped `200 GB` Always Free live pool, while up to `5` regional volume backups sit in a separate free backup pool.

```mermaid
flowchart LR
    subgraph adPool["Same Availability Domain (200 GB Live Pool)"]
        boot[("Boot Volume (47 GB on Launch)")]
        blk[("Block Volume (>= 50 GB)")]
        vm(["Compute Instance (Same AD)"])
        orphan[["Detached Orphan Volume (Still Counts in 200 GB)"]]
    end

    resize["Online Resize (Irreversible Grow)"]
    bak[("5 Free Regional Backups (FULL)")]
    del["Delete Orphan (bv delete / vol-delete)"]

    boot -->|boot attachment| vm
    blk -->|paravirtualized attach| vm
    boot -.->|grow within 200 GB| resize
    blk -.->|grow within 200 GB| resize
    boot -.->|boot-volume-backup| bak
    blk -.->|bv backup create| bak
    vm -.->|detach or preserve on terminate| orphan
    orphan ==>|reclaim free pool| del

    classDef database  fill:#FAF5FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    class boot,blk,bak database
    class vm process
    class resize,del component
    class orphan saas
    style adPool fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
```

```powershell
# Boot Volumes (AD-scoped)
oci bv boot-volume list --compartment-id $COMP_OCID --availability-domain $AD_NAME --all
oci bv boot-volume update --boot-volume-id $BVOL_OCID --size-in-gbs 59 --wait-for-state AVAILABLE
oci bv boot-volume delete --boot-volume-id $BVOL_OCID --force

# Block Volumes (AD-scoped data disks)
oci bv volume list --compartment-id $COMP_OCID --availability-domain $AD_NAME --all
oci bv volume create --compartment-id $COMP_OCID --availability-domain $AD_NAME --display-name "db-data" --size-in-gbs 50
oci compute volume-attachment attach --instance-id $INSTANCE_OCID --volume-id $VOL_OCID --type paravirtualized
oci compute volume-attachment detach --volume-attachment-id $ATT_OCID --force
oci bv volume delete --volume-id $VOL_OCID --force

# Volume Backups (Always Free includes up to 5 combined boot/block backups separately from the 200 GB live pool)
oci bv boot-volume-backup list --compartment-id $COMP_OCID --all
oci bv backup list --compartment-id $COMP_OCID --all
```

### 7.2 Always Free Quota Summary (2026)

Per [OCI Always Free Resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm), all Always Free compute and block storage resources must be provisioned in the tenancy home region, with `200 GB` total Boot/Block storage, `5` combined volume backups, `2` AMD micro VMs in `1` AD, and `2` Arm OCPUs / `12 GB` documented as of June 2026.

Operational rules and `PAYG` nuances are summarized below.

| Resource | Home-Region Free Allowance | Operational Rule |
| :-- | :-- | :-- |
| **Live Block and Boot Storage** | `200 GB` total + `5` volume backups | `4 x 47 GB = 188 GB` leaves `12 GB` headroom. Delete unattached orphan volumes |
| **AMD Micro (`E2.1.Micro`)** | `2` VMs (`1/8` OCPU, `1 GB` RAM) | Restricted to `1` AD per multi-AD tenancy. Keep a `2 GB` swapfile on Linux |
| **Ampere Arm (`A1.Flex`)** | `2` OCPUs / `12 GB` documented (`1,500` OCPU-hrs/mo) | Halved in June 2026. Upgraded `PAYG` currently meters `$0.00` up to `4c/24 GB` (keep a `$1.00` budget alert) |
| **Autonomous AI Database** | `2` instances (`20 GB` each) | Supports SQL and MongoDB-compatible JSON APIs |
| **Object and Archive Storage** | `20 GB` Free Tier (`30 GB` tiered on PAYG) | Preferred target for compressed database dumps |
| **Outbound Egress** | `10 TB/mo` | Intra-region cross-AD traffic is `$0.00` |
| **Idle Reclamation (Unpaid Only)** | `7`-day VM window / `30`-day account window | Applies to unpaid `FREE_TIER` accounts only (never `PAYG`) |

### 7.3 Read-Only Audit Commands for Tier, Limits, Cost, and Budgets

```powershell
# 0. Resolve Home Region and UTC window dynamically
$HOME_REGION = oci iam region-subscription list --query 'data[?\"is-home-region\"].\"region-name\" | [0]' --raw-output
$START_TIME = (Get-Date).ToUniversalTime().AddDays(-60).ToString("yyyy-MM-01T00:00:00Z")
$END_TIME   = (Get-Date).ToUniversalTime().AddDays(1).ToString("yyyy-MM-ddT00:00:00Z")

# 1. Confirm plan type (PAYG vs. FREE_TIER) and upgrade state
oci osp-gateway subscription-service subscription list --compartment-id $TENANCY_OCID --osp-home-region $HOME_REGION

# 2. Inspect live compute, VCN, and block-storage limits
oci limits value list --compartment-id $TENANCY_OCID --service-name compute --all --output table
oci limits value list --compartment-id $TENANCY_OCID --service-name vcn --all --output table
oci limits value list --compartment-id $TENANCY_OCID --service-name block-storage --all --output table

# 3. Audit monthly billed cost and SKU usage
oci usage-api usage-summary request-summarized-usages `
  --tenant-id $TENANCY_OCID `
  --time-usage-started $START_TIME `
  --time-usage-ended $END_TIME `
  --granularity MONTHLY `
  --query-type COST `
  --group-by '["skuPartNumber","skuName"]'

# 4. Inspect active monthly budgets
oci budgets budget budget list --compartment-id $TENANCY_OCID
```

## 8. Object Storage, OCIR, and Autonomous Database

### 8.1 Object Storage

```powershell
oci os ns get
oci os bucket list --compartment-id $COMP_OCID --namespace-name $NS_NAME --output table
oci os bucket create --compartment-id $COMP_OCID --namespace-name $NS_NAME --name $BUCKET_NAME
oci os object put --namespace-name $NS_NAME --bucket-name $BUCKET_NAME --file $LOCAL_FILE --name $OBJECT_KEY
oci os object list --namespace-name $NS_NAME --bucket-name $BUCKET_NAME --output table
oci os object get --namespace-name $NS_NAME --bucket-name $BUCKET_NAME --name $OBJECT_KEY --file $DEST_FILE
oci os object delete --namespace-name $NS_NAME --bucket-name $BUCKET_NAME --name $OBJECT_KEY --force
```

### 8.2 Oracle Cloud Infrastructure Registry (`OCIR`)

```powershell
# Registry host format: <region-key>.ocir.io
oci artifacts container repository list --compartment-id $COMP_OCID --all --output table
oci artifacts container repository create --compartment-id $COMP_OCID --display-name $REPO_NAME --is-public false
```

### 8.3 Autonomous AI Database

```powershell
oci db autonomous-database list --compartment-id $COMP_OCID --all --output table
oci db autonomous-database get --autonomous-database-id $ADB_OCID
oci db autonomous-database start --autonomous-database-id $ADB_OCID
oci db autonomous-database stop --autonomous-database-id $ADB_OCID
oci db autonomous-database generate-wallet --autonomous-database-id $ADB_OCID --password "<wallet-password>" --file ".\adb_wallet.zip"
```

## 9. Monitoring Metrics and Audit Logs

OCI Monitoring retains metrics for `90` days (`1h`/`1d`), `30` days (`5m`), and `7` days (`1m`).

```powershell
$START_TIME = (Get-Date).ToUniversalTime().AddHours(-24).ToString("yyyy-MM-ddTHH:mm:ssZ")
$END_TIME   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

oci monitoring metric list --compartment-id $COMP_OCID --namespace "oci_computeagent"
oci monitoring metric-data summarize-metrics-data --compartment-id $COMP_OCID --namespace "oci_computeagent" --query-text "CpuUtilization[1h].mean()" --start-time $START_TIME --end-time $END_TIME
oci monitoring metric-data summarize-metrics-data --compartment-id $COMP_OCID --namespace "oci_computeagent" --query-text "MemoryUtilization[1h].mean()" --start-time $START_TIME --end-time $END_TIME
oci audit event list --compartment-id $COMP_OCID --start-time $START_TIME --end-time $END_TIME
```

## 10. Automated Local Management via `uv run ydjs-oci`

[src/ydjs_env_oci/cli.py](../src/ydjs_env_oci/cli.py) wraps these OCI APIs into a single interactive and headless Python CLI organized across four resource domains (tenancy, networking, storage, and compute). It validates local auth, caches live Always Free quota tables, anchors all `4` VMs to the dynamic E2-eligible AD with `FD-1`/`FD-3` isolation, manages boot and block volumes cleanly, and keeps `~/.ssh` and `~/.oci` keys synchronized.

```powershell
# Interactive styled menu with cached Always Free dashboard
uv run ydjs-oci

# [1] Tenancy, billing, and IAM diagnostics
uv run ydjs-oci audit
uv run ydjs-oci audit --months 3 --json
uv run ydjs-oci doctor
uv run ydjs-oci apikey-delete --delete-fingerprint "<fingerprint>"

# [2] Networking (VCNs, peering, and security rules)
uv run ydjs-oci vcn-create --name vcn-prod --cidr 10.0.0.0/16 --dry-run
uv run ydjs-oci vcn-peer --vcn-a-id $VCN_A --vcn-b-id $VCN_B --dry-run
uv run ydjs-oci vcn-secrules --refresh-my-ip
uv run ydjs-oci vcn-delete --vcn-id $VCN_OCID --dry-run

# [3] Storage (boot volumes, block volumes, and backups)
uv run ydjs-oci vol-create --name db-data --size-gb 50 --dry-run
uv run ydjs-oci vol-backup --action list
uv run ydjs-oci vol-resize --instance-id $INSTANCE_OCID --size-gb 59 --dry-run
uv run ydjs-oci vol-attach --action attach --volume-id $VOL_OCID --instance-id $INSTANCE_OCID --dry-run
uv run ydjs-oci vol-delete --volume-id $ORPHAN_VOL_OCID --dry-run

# [4] Compute instances and access (VMs, power, Bastion SSH, serial console)
uv run ydjs-oci vm-create --shape $SHAPE_NAME --subnet-id $SUBNET_OCID --dry-run
uv run ydjs-oci vm-power --instance-id $INSTANCE_OCID --action RESET --yes
uv run ydjs-oci vm-bastion-ssh --instance-id $INSTANCE_OCID --mode permanent --dry-run
uv run ydjs-oci vm-console --instance-id $INSTANCE_OCID --list-only
uv run ydjs-oci vm-delete --instance-id $INSTANCE_OCID --dry-run
```

## 11. Official Documentation References

- [OCI CLI Command Reference Index](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/)
- [OCI CLI Concepts and Global Options](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/cliconcepts.htm)
- [OCI Required Keys and OCIDs (API Signing Keys)](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm)
- [OCI Calling Services from an Instance (Instance Principals)](https://docs.oracle.com/en-us/iaas/Content/Identity/Tasks/callingservicesfrominstances.htm)
- [OCI Compute Instance Power Actions (`oci compute instance action`)](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/instance/action.html)
- [OCI Compute Instance Console Connections (`create`)](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/instance-console-connection/create.html)
- [OCI Structured Resource Search (`structured-search`)](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/search/resource/structured-search.html)
- [OCI Always Free Resources and Compute Shapes](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
- [OCI Free Tier Overview and Trial Expiration Rules](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier.htm)
- [OCI Ampere Compute Overview](https://docs.oracle.com/en-us/iaas/Content/Compute/References/arm.htm)
