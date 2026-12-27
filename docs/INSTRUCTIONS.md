# OCI CLI Local Control and VM Recovery Guide

Local **OCI** (**O**racle **C**loud **I**nfrastructure) **IAM** (**I**dentity and **A**ccess **M**anagement) authentication, Windows **CLI** (**C**ommand-**L**ine **I**nterface) installation, one-time API key bootstrap, headless recovery of unreachable Linux VMs, and Always Free OS image selection are documented in this guide.

## Contents

- [1. Architecture and IAM Authentication Model](#1-architecture-and-iam-authentication-model)
- [2. SSH Key Discovery and Unreachable VM Triage](#2-ssh-key-discovery-and-unreachable-vm-triage)
- [3. Install OCI CLI on Windows](#3-install-oci-cli-on-windows)
- [4. One-Time IAM API Signing Key Setup](#4-one-time-iam-api-signing-key-setup)
- [5. Local Headless Recovery of an Unreachable Compute Instance](#5-local-headless-recovery-of-an-unreachable-compute-instance)
- [6. Post-Recovery Verification, OS Images, and Tier Planning](#6-post-recovery-verification-os-images-and-tier-planning)
  - [6.1 Verify Non-Interactive SSH Execution](#61-verify-non-interactive-ssh-execution)
  - [6.2 Inspect Prior OOM and SSH Daemon Logs](#62-inspect-prior-oom-and-ssh-daemon-logs)
  - [6.3 OCI Platform Images and Shape Suitability](#63-oci-platform-images-and-shape-suitability)
  - [6.4 Oracle Linux 9 Minimal vs. Ubuntu on OCI](#64-oracle-linux-9-minimal-vs-ubuntu-on-oci)
  - [6.5 Always Free Limits by Account Tier (June 2026 Update)](#65-always-free-limits-by-account-tier-june-2026-update)
- [7. Official References](#7-official-references)

## 1. Architecture and IAM Authentication Model

### Control-Plane vs. Data-Plane Access

- **Guest OS Data-Plane (SSH)** - Running commands inside a healthy Linux VM uses standard **SSH** (**S**ecure **S**hell) keys in `%USERPROFILE%\.ssh` and does not require OCI CLI or IAM.
- **Cloud Control-Plane (OCI CLI and IAM)** - Managing infrastructure outside a frozen guest OS (force-rebooting VMs, inspecting **VNICs**, **V**irtual **N**etwork **I**nterface **C**ards, editing **VCN**, **V**irtual **C**loud **N**etwork, rules, or opening a Serial Console) requires signed OCI REST API calls.

```mermaid
flowchart LR
    subgraph workstation["Local Workstation (Windows)"]
        ociKey{{"~/.oci/ (API Signing Key + config)"}}
        sshKey{{"~/.ssh/ (Guest SSH Key Pair)"}}
    end

    subgraph ctrl["OCI Control Plane (IAM REST API)"]
        restApi["OCI REST API (Power, VNIC, VCN, Console)"]
        serial["OCI Serial Console (ttyS0 / ttyAMA0)"]
    end

    subgraph vmHost["OCI Compute VM"]
        sshd(["Linux Guest sshd (TCP 22)"])
        instPrinc{{"Instance Principal (Auto-Rotated Cert)"}}
        hyper["Hypervisor Power and Serial Layer"]
    end

    ociKey -->|RSA-SHA256 signed API| restApi
    restApi -->|RESET or DIAGNOSTICREBOOT| hyper
    restApi -->|create console session| serial
    serial -.->|out-of-band tty| hyper
    sshKey -->|direct SSH TCP 22| sshd
    instPrinc -.->|short-lived cert auth| restApi

    classDef repo      fill:#FFFBEB,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class ociKey,sshKey,instPrinc repo
    class restApi,serial,hyper component
    class sshd process
    style workstation fill:#FFFBEB,stroke:#4F46E5,stroke-width:1px,color:#111
    style ctrl fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style vmHost fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
```

### Why IAM Avoids Password Logins

Per [API Signing Keys](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm), [Instance Principals](https://docs.oracle.com/en-us/iaas/Content/Identity/Tasks/callingservicesfrominstances.htm), and [Session Authentication](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/session/authenticate.html), OCI authenticates API calls without runtime password logins through permanent local RSA API signing keys (`>= 2048` bits), auto-rotated Instance Principal certificates inside OCI VMs, or short-lived browser-issued **UPST** (**U**ser **P**rincipal **S**ession **T**oken) credentials (`5` to `60` minutes).

Choosing the right method depends on whether commands execute on a local workstation or inside a cloud VM.

| Authentication Method | Execution Context | Credential Storage | Lifespan and Rotation | Browser Login Needed |
| :-- | :-- | :-- | :-- | :-- |
| **API Signing Key** | Local workstation or external host | Local RSA `.pem` (min `2048` bits) + `%USERPROFILE%\.oci\config` | Permanent until rotated or revoked | Once during initial key upload |
| **Instance Principal** | Inside an OCI Compute VM only | None (zero static keys on disk) | Short-lived auto-rotated OCI certificates | Never (Dynamic Group + IAM Policy) |
| **Session Token (`UPST`)** | Temporary local session (`oci session authenticate`) | Local token under `~/.oci/sessions` | `5` to `60` minutes (default `60` min) | Recurring whenever token expires |

### IAM Trust and Security Principles

- **One-Time Local Bootstrap** - Cloud VMs carry platform identity for Instance Principals (`--auth instance_principal`), whereas an external Windows laptop has no prior trust with OCI. A single one-time sign-in uploads the public signing key, after which no password is stored on disk and no browser login runs at runtime.
- **Least-Privilege IAM User** - Attach local signing keys to a dedicated IAM user scoped by policy (for example, `manage instance-family` and `use instance-console-connection-family`) rather than a tenancy administrator login.
- **Instance Principal Blast Radius** - Anyone able to SSH into a VM inside a Dynamic Group inherits that Instance Principal's permissions, plus the non-revocable `compartment_inspect` grant.

## 2. SSH Key Discovery and Unreachable VM Triage

Local SSH private keys reside in `%USERPROFILE%\.ssh`. Run `uv run ydjs-oci audit --section compute` to inspect every active VM's live Public IP, shape, and lifecycle state without maintaining static IP tables.

### Diagnosing a TCP-Open but SSH-Banner-Hung Instance

When `ssh -vvv -i <key> <user>@<public-ip>` completes the TCP handshake on port `22` immediately, the VM is powered on and OCI firewall ingress allows port `22`. If `sshd` never sends its `SSH-2.0` banner (`Connection timed out during banner exchange`), guest user space is typically stalled by one of three causes.

- **OOM Swap Thrashing** - **OOM** (**O**ut-**O**f-**M**emory) freezes are common on `1 GB` micro VMs running Standard Oracle Linux 9, where `kdump` and `dnf-makecache.timer` exhaust RAM (see Sections 6.3 and 6.4).
- **`sshd` Startup Exhaustion** - Internet brute-force bot traffic filling OpenSSH `MaxStartups` pre-auth slots.
- **Wedged Guest Daemon** - Stalled user space requiring out-of-band OCI CLI recovery via Section 5.

## 3. Install OCI CLI on Windows

Choose one installation method below. Both `winget` and the direct `.msi` install Oracle's signed Windows MSI package with a bundled Python runtime.

| Method | Source / Package | Easy Upgrades | Bundled Python | Best For |
| :-- | :-- | :-- | :-- | :-- |
| **`winget` (Recommended)** | `Oracle.OCI-CLI` (Microsoft `winget` catalog) | Yes (`winget upgrade`) | Yes | Fastest zero-browser Windows install |
| **Direct MSI Download** | [Oracle OCI CLI GitHub Releases](https://github.com/oracle/oci-cli/releases) | Manual download | Yes | Offline or GUI-driven install |
| **PowerShell Script** | `install.ps1` from `oracle/oci-cli` | Re-run script | Installs if needed | Non-MSI install with tab completion |
| **`uv` Isolated Tool** | `oci-cli` via `uv tool` | Yes (`uv tool upgrade`) | Managed by `uv` | Workspaces preferring pure `uv` tools |

> [!NOTE] **Windows MSI Overwrite** - Oracle's Windows MSI replaces any existing OCI CLI version. Reopen PowerShell after installation so `PATH` refreshes.

### Option A - Install via `winget` (Recommended)

```powershell
# Inspect package metadata before installing (optional)
winget show --id Oracle.OCI-CLI -e --source winget

# Install OCI CLI via the official Oracle MSI
winget install --id Oracle.OCI-CLI -e --source winget

# Future upgrades
# winget upgrade --id Oracle.OCI-CLI -e --source winget
```

### Option B - Direct Windows MSI Installer

1. Download the latest `oci-cli-<version>-Windows-Server-Installer.msi` from [Oracle OCI CLI GitHub Releases](https://github.com/oracle/oci-cli/releases).
2. Run the `.msi` installer, select the target folder, and click **Finish**.

### Option C - Official PowerShell Install Script

```powershell
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
$installUrl = "https://raw.githubusercontent.com/oracle/oci-cli/master/scripts/install/install.ps1"
Invoke-WebRequest -Uri $installUrl -OutFile install.ps1
./install.ps1 -AcceptAllDefaults
```

### Option D - Isolated Tool Installation via `uv`

```powershell
uv tool install oci-cli
```

### Verify Installation

```powershell
oci --version
```

## 4. One-Time IAM API Signing Key Setup

Complete this setup once to bind a permanent RSA API signing key (minimum `2048` bits, PEM format) to `%USERPROFILE%\.oci\config`.

### Path A - Automated One-Time Bootstrap (`oci setup bootstrap`, Recommended)

`oci setup bootstrap` opens one browser login via `localhost:8181`, generates the RSA key pair locally, uploads the public key to OCI automatically, and writes `%USERPROFILE%\.oci\config`.

```powershell
oci setup bootstrap
```

1. Confirm local port `8181` is free.
2. Select the tenancy home region by index or identifier (`<region-identifier>`).
3. Complete the single browser sign-in prompt so OCI registers the public key.
4. At the hidden passphrase prompt, enter `N/A` twice for passwordless local signing (empty Enter is rejected) or enter a passphrase twice.
5. `oci` writes `[DEFAULT]` to `%USERPROFILE%\.oci\config` and stores the permanent RSA key pair under `%USERPROFILE%\.oci\sessions\DEFAULT\oci_api_key.pem` (this is a permanent API signing key, not a temporary token).

### Path B - Manual Key Registration (`oci setup config` or Console Key)

Use this path for dedicated service users or when local port `8181` redirect is unavailable.

1. Create `%USERPROFILE%\.oci` if absent.
2. Open **Profile -> User settings** (or **Identity -> Users -> `<service-user>`**) in the OCI Console and select **API Keys -> Add API Key**.
3. Generate or upload a `2048`-bit RSA key pair, move the private `.pem` into `%USERPROFILE%\.oci`, and copy the displayed config preview into `%USERPROFILE%\.oci\config` with the local `key_file` path.

> [!IMPORTANT] **Avoid Temporary Tokens for Headless Automation** - `oci session authenticate` issues a temporary UPST limited to `5` to `60` minutes (`--auth security_token`) and requires recurring browser logins.

### Verify Permanent Headless Authentication

```powershell
oci iam region-subscription list --output table
```

## 5. Local Headless Recovery of an Unreachable Compute Instance

Headless recovery escalates from network rule verification to hard power cycle, physical host rebuild, and out-of-band serial console access. PowerShell `--query` examples below escape internal JMESPath double quotes (`\"`) so Windows PowerShell 5.1 preserves hyphenated OCI JSON keys.

```mermaid
flowchart TD
    fail[["SSH Connection Fails"]]
    tcpChk{"TCP Port 22 Handshake OK?"}
    fixNet["Inspect NSG and Security List (audit / vcn-secrules)"]
    reset(["1. Hard Power Cycle (action RESET)"])
    sshOk1{"RUNNING and SSH Restored?"}
    diag(["2. Rebuild on Host (action DIAGNOSTICREBOOT)"])
    sshOk2{"SSH Restored?"}
    console["3. Out-of-Band Serial Console (ttyS0 / ttyAMA0)"]
    post(["Inspect OOM Logs and crashkernel (Section 6.2)"])

    fail -->|test ssh -vvv| tcpChk
    tcpChk -->|No - blocked| fixNet
    tcpChk -->|Yes - banner hang| reset
    reset -->|wait 60 to 120 s| sshOk1
    sshOk1 -->|Yes| post
    sshOk1 -->|No| diag
    diag -->|wait for RUNNING| sshOk2
    sshOk2 -->|Yes| post
    sshOk2 -->|No| console
    console -.->|fix sshd, firewall, or GRUB| post

    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class fail saas
    class tcpChk,fixNet,sshOk1,sshOk2,console component
    class reset,diag,post process
```

### 5.1 Discover Compute Instances Across Compartments

```powershell
oci search resource structured-search `
  --query-text "query instance resources" `
  --query 'data.items[].{Name:\"display-name\", State:\"lifecycle-state\", OCID:identifier}' `
  --output table
```

### 5.2 Confirm the Instance Owning the Public IP

```powershell
$INSTANCE_OCID = "<paste-instance-ocid-here>"
oci compute instance list-vnics `
  --instance-id $INSTANCE_OCID `
  --query 'data[].{PublicIP:\"public-ip\", PrivateIP:\"private-ip\", Hostname:\"hostname-label\"}' `
  --output table
```

### 5.3 Reboot Escalation Ladder

```powershell
# 1. Immediate hard power cycle (recommended when user space is OOM-frozen)
oci compute instance action --instance-id $INSTANCE_OCID --action RESET

# 2. Optional graceful ACPI reboot (waits up to 15 minutes)
# oci compute instance action --instance-id $INSTANCE_OCID --action SOFTRESET

# 3. Final VM recovery if RESET fails (rebuilds VM on physical host)
# oci compute instance action --instance-id $INSTANCE_OCID --action DIAGNOSTICREBOOT
```

Wait `60` to `120` seconds, then verify lifecycle state returns to `RUNNING`.

```powershell
oci compute instance get `
  --instance-id $INSTANCE_OCID `
  --query 'data.{Name:\"display-name\", State:\"lifecycle-state\", Shape:shape}' `
  --output table
```

### 5.4 Out-of-Band SSH Serial Console Fallback

If port `22` still times out after `RESET`, open an OCI Serial Console connection (default tenancy cap is `10` active connections) using an existing SSH `.pub` key.

```powershell
$SSH_PUB_KEY = "$env:USERPROFILE\.ssh\<key-name>.pub"
oci compute instance-console-connection create `
  --instance-id $INSTANCE_OCID `
  --ssh-public-key-file $SSH_PUB_KEY `
  --wait-for-state ACTIVE
```

Connect with the returned `connection-string` to read boot logs, interrupt GRUB, or inspect `/etc/ssh/sshd_config` and host firewalls.

## 6. Post-Recovery Verification, OS Images, and Tier Planning

### 6.1 Verify Non-Interactive SSH Execution

```powershell
$SSH_KEY_NAME = "<key-filename-in-.ssh>"
uv run .agents/skills/deploy-exec_remote_cli/scripts/helper.py ssh_remote_exec `
  -f $SSH_KEY_NAME `
  -c "whoami && uname -a && uptime && free -h && df -h"
```

### 6.2 Inspect Prior OOM and SSH Daemon Logs

```powershell
uv run .agents/skills/deploy-exec_remote_cli/scripts/helper.py ssh_remote_exec `
  -f $SSH_KEY_NAME `
  -c "cat /proc/cmdline; sudo dmesg -T | grep -i -E 'oom|killed process' | tail -n 20; sudo journalctl -u sshd -u ssh -n 30 --no-pager"
```

> [!NOTE] **Detecting the `crashkernel` Memory Lock** - If `free -h` on a `1 GB` micro VM reports only `~500 MiB` RAM and `/proc/cmdline` contains `crashkernel=...`, standard Oracle Linux 9 `kdump` is reserving nearly half of physical memory. Switch to a micro-friendly image per Sections 6.3 and 6.4.

### 6.3 OCI Platform Images and Shape Suitability

Per [Oracle Linux Limits `F38449-10`](https://docs.oracle.com/en/operating-systems/oracle-linux/limits/index.html#OLNOT-section_u1s_hsw_3tb) and [OCI Platform Images](https://docs.oracle.com/en-us/iaas/Content/Compute/References/images.htm), Oracle documents minimum RAM floors of `1.5 GB` for Oracle Linux `8`/`9` (`x86_64`) and `2 GB` for Oracle Linux `10` and `aarch64`, advises **Standard Ubuntu** over Minimal Ubuntu on Arm (`VM.Standard.A1.Flex`), and bills RHEL and Windows Server outside Always Free.

OS image choice directly governs stability on `1 GB` `VM.Standard.E2.1.Micro` hosts, whereas `VM.Standard.A1.Flex` (`6 GB` to `12 GB`+ RAM) runs standard enterprise images comfortably.

#### Official Oracle Linux Minimum RAM Requirements (`F38449-10`)

| Architecture | Oracle Linux 7 | Oracle Linux 8 | Oracle Linux 9 | Oracle Linux 10 |
| :-- | :-- | :-- | :-- | :-- |
| **`x86_64`** | `1 GB` min | `1.5 GB` min | `1.5 GB` min | `2 GB` min |
| **`aarch64`** | `2 GB` min | `2 GB` min | `2 GB` min | `2 GB` min |

> [!WARNING] **Standard Oracle Linux 9 OOM Loop on `1 GB` RAM** - Standard `Oracle-Linux-9.x` images boot with `crashkernel=1G-64G:448M` enabled, locking `448 MiB` and leaving `~503 MiB` usable RAM. Combined with `oracle-cloud-agent`, **PCP** (**P**erformance **C**o-**P**ilot), and hourly `dnf-makecache.timer` runs, an idle `1 GB` micro VM can repeatedly exhaust RAM and swap.

#### OCI Platform Image Comparison

| OCI Platform Image | Supported Shapes | Key Default Footprint | Best Fit |
| :-- | :-- | :-- | :-- |
| **Standard Oracle Linux 9** (`Oracle-Linux-9.x`) | `x86_64`, `aarch64`, GPU | <ul><li><code>kdump</code> locks <code>448 MiB</code> boot RAM.</li><li><code>dnf-makecache.timer</code>, <code>oracle-cloud-agent</code>, and PCP run by default.</li></ul> | **`A1.Flex` (`6 GB`+ RAM)** |
| **Oracle Linux 9 Minimal** (`Oracle-Linux-9.x-Minimal`) | `x86_64` / AMD PV only | <ul><li>Disables <code>kdump</code>, <code>auditd</code>, <code>dnf-makecache.timer</code>, <code>oracle-cloud-agent-updater</code>, and SELinux enforcement.</li><li>Omits Ksplice and OCI Utilities (expandable via <code>oci-image-expand</code>).</li></ul> | **Lightweight OL9 on `E2.1.Micro`** |
| **Standard Ubuntu LTS** (`Canonical-Ubuntu-*`) | `x86_64`, `aarch64` | <ul><li>No <code>crashkernel</code> lock (<code>~956 MiB</code> usable on <code>1 GB</code> RAM).</li><li>Native C++ <code>apt</code> with low RAM spikes and no PCP daemon.</li></ul> | **`E2.1.Micro` default and `A1.Flex` (required over Minimal on Arm)** |
| **Minimal Ubuntu LTS** (`Canonical-Ubuntu-*-Minimal`) | `x86_64` | <ul><li>Stripped base without interactive extras for smaller surface and faster boot.</li></ul> | **Lightweight `x86_64` on `E2.1.Micro`** |
| **Oracle Linux 10 / RHEL 9-10** | `x86_64`, `aarch64`, GPU | <ul><li>Requires `1.5 GB` to `2 GB` minimum RAM with full enterprise tooling.</li></ul> | **`A1.Flex` or multi-GB paid shapes** |

### 6.4 Oracle Linux 9 Minimal vs. Ubuntu on OCI

Per [Oracle Linux Minimal Image](https://docs.oracle.com/en-us/iaas/oracle-linux/oci/minimal-image.htm), [Oracle Linux Support](https://www.oracle.com/linux/support/), and the [Ubuntu Release Cycle](https://ubuntu.com/about/release-cycle), Oracle built **Oracle Linux 9 Minimal** as a stripped base for automated cloud autoscaling and custom **RHEL** (**R**ed **H**at **E**nterprise **L**inux) golden images, omitting `kdump`, `auditd`, Ksplice, SELinux enforcement, and OCI Utilities while keeping **UEK** (**U**nbreakable **E**nterprise **K**ernel) 8 (`6.12.x`), `10`-year public errata, and reversibility via `oci-image-expand`.

Evaluating both minimal and standard options once enterprise defaults are removed clarifies where each OS family wins.

| Evaluation Area | Oracle Linux 9 Minimal | Ubuntu 24.04 / 26.04 LTS |
| :-- | :-- | :-- |
| **Ecosystem and Kernel** | <ul><li>RHEL 9 binary/RPM parity, UEK 8, reversible via <code>oci-image-expand</code>.</li><li><code>x86_64</code> / AMD PV shapes only.</li></ul> | <ul><li>Broad Debian/<code>.deb</code> ecosystem with OCI-tuned <code>linux-oracle</code> kernel.</li><li>Standard Ubuntu runs identically on <code>x86_64</code> and Arm.</li></ul> |
| **Support Lifecycle** | <ul><li><code>10</code> years free public errata (OL9 through June 2032) with no tokens.</li><li>Paid OCI compute includes Oracle Linux Premier Support and Ksplice at <code>$0</code> extra.</li></ul> | <ul><li><code>5</code> years free <code>main</code> updates (24.04 through May 2029, 26.04 through May 2031).</li><li><strong>ESM</strong> (<strong>E</strong>xtended <strong>S</strong>ecurity <strong>M</strong>aintenance) and Livepatch via Ubuntu Pro (free for up to <code>5</code> personal machines).</li></ul> |
| **`1 GB` Micro Practicality** | <ul><li>Avoids <code>kdump</code> lock, yet remains below OL9's <code>1.5 GB</code> floor and uses Python <code>dnf</code>.</li><li>Refreshed mainly on minor point releases.</li></ul> | <ul><li><code>~956 MiB</code> usable RAM, low-memory C++ <code>apt</code>, and near-monthly OCI image refreshes.</li></ul> |
| **Default MAC** (**M**andatory **A**ccess **C**ontrol) | SELinux enforcement and `auditd` disabled by default | AppArmor enabled by default |

#### Objective Verdict

- **Where Oracle Linux 9 Minimal Wins** - Workloads requiring RHEL 9 RPM/ABI compatibility, UEK 8 or DTrace, or commercial OCI fleets larger than `5` machines avoiding RHEL or Ubuntu Pro subscriptions.
- **Where Ubuntu LTS Wins** - General-purpose `1 GB` Always Free micro utility hosts benefit from lower `apt` RAM pressure, AppArmor enabled by default, monthly image refreshes, and free personal Ubuntu Pro on up to `5` machines.

#### Progressive Multi-OS Learning Matrix (2x2)

Pairing Minimal images on `E2.1.Micro` (`x86_64`) with Standard images on `A1.Flex` (`aarch64`) respects every OCI platform rule while covering both RHEL and Debian families.

```mermaid
flowchart LR
    subgraph e2Shape["E2.1.Micro (x86_64, 1 GB RAM)"]
        e2Ol(["amd-e2-oracle - Oracle Linux 9 Minimal"])
        e2Ub(["amd-e2-ubuntu - Minimal Ubuntu LTS"])
    end

    subgraph a1Shape["A1.Flex (aarch64, 6 to 12 GB RAM)"]
        a1Ol(["arm-a1-oracle - Standard Oracle Linux 9"])
        a1Ub(["arm-a1-ubuntu - Standard Ubuntu 24.04 LTS"])
    end

    rhel["RHEL Family (dnf, firewalld, SELinux, UEK 8)"]
    deb["Debian Family (apt, ufw, AppArmor, linux-oracle)"]

    e2Ol -->|minimal RHEL| rhel
    a1Ol -->|full RHEL| rhel
    e2Ub -->|minimal Debian| deb
    a1Ub -->|full Debian| deb

    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    class e2Ol,e2Ub,a1Ol,a1Ub process
    class rhel,deb component
    style e2Shape fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style a1Shape fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
```

| Shape and Architecture | Oracle Linux (RHEL Family) | Ubuntu LTS (Debian Family) | Learning Focus |
| :-- | :-- | :-- | :-- |
| **`E2.1.Micro`** (`x86_64`, `1 GB`) | **Oracle Linux 9 Minimal** (`Oracle-Linux-9.x-Minimal`) | **Minimal Ubuntu 26.04 / 24.04 LTS** (`Canonical-Ubuntu-*-Minimal`) | Minimal image engineering (`oci-image-expand` vs. `unminimize`) and strict `1 GB` RAM discipline |
| **`A1.Flex`** (`aarch64`, `6` to `12 GB`+) | **Standard Oracle Linux 9** (`Oracle-Linux-9.x-aarch64`) | **Standard Ubuntu 24.04 LTS** (`Canonical-Ubuntu-24.04-aarch64`) | Full RHEL enterprise stack (SELinux, `firewalld`, Podman, `dnf`, UEK 8) vs. Debian/Docker stack (AppArmor, `ufw`, `apt`) |

> [!TIP] **Reprovisioning Checklist for `E2.1.Micro`** - Back up active workloads first, terminate with `--preserve-boot-volume false` before relaunching so `200 GB` storage and `2` AMD caps are respected, and keep a `2 GB` swapfile on `1 GB` Oracle Linux 9 Minimal for manual `dnf` updates.

### 6.5 Always Free Limits by Account Tier (June 2026 Update)

Per [OCI Always Free Resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm), Oracle publishes an Always Free Arm (`VM.Standard.A1.Flex`) cap of `2 OCPUs / 12 GB` (`1,500` OCPU-hrs / `9,000` GB-hrs per month as of June 2026), alongside `2` AMD `VM.Standard.E2.1.Micro` VMs and `200 GB` of Block/Boot storage plus `5` volume backups.

Active allowance depends strictly on **account tier** rather than account age.

| Account Tier | Arm (`A1.Flex`) Allowance | AMD Micro and Storage | Over-Cap Behavior |
| :-- | :-- | :-- | :-- |
| **Free Tier** (Unpaid) | `2 OCPUs / 12 GB` (`1,500` OCPU-hrs/mo) | `2` AMD VMs, `200 GB` volumes + `5` backups | Over-cap VMs are disabled or deleted (never billed). Idle VMs (`7` days `< 20%`) or accounts (`30` days) may be reclaimed |
| **Pay-As-You-Go (`PAYG`)** | Currently `$0.00` up to `4 OCPUs / 24 GB` (late 2026) | `2` AMD VMs, `200 GB` volumes + `5` backups | Never reclaimed for idleness. If billing tightens to `2c/12 GB`, extra `2c/12 GB` costs `~$0.90/day` (`~$28/mo`) |

- Run `uv run ydjs-oci audit` to verify live tier, quotas, SKU spend, and budget alerts in one pass.
- Maintain a `$1.00` monthly OCI Budget alert whenever running more than `2` Arm OCPUs on `PAYG`.

## 7. Official References

- [OCI CLI Quickstart - Installing the CLI (Windows MSI and PowerShell)](https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm)
- [Oracle OCI CLI GitHub Releases (`oracle/oci-cli`, `winget` `Oracle.OCI-CLI`)](https://github.com/oracle/oci-cli/releases)
- [OCI Required Keys and OCIDs (API Signing Key Setup)](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm)
- [OCI CLI Command Reference - `oci setup bootstrap`](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/setup/bootstrap.html)
- [OCI CLI Command Reference - `oci session authenticate`](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/session/authenticate.html)
- [OCI Calling Services from an Instance (Instance Principals)](https://docs.oracle.com/en-us/iaas/Content/Identity/Tasks/callingservicesfrominstances.htm)
- [OCI CLI Command Reference - `oci compute instance action`](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/instance/action.html)
- [OCI CLI Command Reference - `oci compute instance-console-connection create`](https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/instance-console-connection/create.html)
- [OCI Always Free Resources (Compute Shapes and Idle Reclamation)](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
- [Oracle Linux Limits - Minimum Required Memory (`F38449-10`)](https://docs.oracle.com/en/operating-systems/oracle-linux/limits/index.html#OLNOT-section_u1s_hsw_3tb)
- [OCI Compute Platform Images (Oracle Linux, Ubuntu, Minimal Variants)](https://docs.oracle.com/en-us/iaas/Content/Compute/References/images.htm)
- [OCI Oracle Linux Minimal Image Documentation](https://docs.oracle.com/en-us/iaas/oracle-linux/oci/minimal-image.htm)
- [Oracle Linux Support and Lifecycle](https://www.oracle.com/linux/support/)
- [Ubuntu Release Cycle and Ubuntu Pro Overview](https://ubuntu.com/about/release-cycle)
