# OCI Local Control Toolchain

This reference documents the local **OCI** (**O**racle **C**loud **I**nfrastructure) toolchain in [src/ydjs_env_oci/cli.py](../src/ydjs_env_oci/cli.py) and [scripts/vm-oci.bat](../scripts/vm-oci.bat). Cloud network topology, domain placement, firewall scoping, credential synchronization, Always Free tier limits, and CLI software architecture are specified in one self-contained guide.

## Contents

- [1. Cloud Topology and Network Architecture](#1-cloud-topology-and-network-architecture)
  - [1.1 Two-VCN Topology and OCI Network Building Blocks](#11-two-vcn-topology-and-oci-network-building-blocks)
  - [1.2 Outbound Routing, Gateways, and Provisioning Order](#12-outbound-routing-gateways-and-provisioning-order)
  - [1.3 Availability Domain and Fault Domain Placement](#13-availability-domain-and-fault-domain-placement)
  - [1.4 CIS Security Posture and Deviations](#14-cis-security-posture-and-deviations)
  - [1.5 Security Lists, Role-Based NSGs, and LPG Scoping](#15-security-lists-role-based-nsgs-and-lpg-scoping)
  - [1.6 Dev/Prod Parity Deviation and Blue-Green Mitigation](#16-devprod-parity-deviation-and-blue-green-mitigation)
- [2. Credentials, Keys, and Recovery](#2-credentials-keys-and-recovery)
  - [2.1 Credential Boundaries (`~/.oci` vs. `~/.ssh`)](#21-credential-boundaries-oci-vs-ssh)
  - [2.2 Standardized VM Key Naming](#22-standardized-vm-key-naming)
  - [2.3 Lifecycle Key Synchronization](#23-lifecycle-key-synchronization)
  - [2.4 Multi-Workstation Access and Serial Console Recovery](#24-multi-workstation-access-and-serial-console-recovery)
- [3. Always Free Quotas and Guided 2-VCN / 4-VM Workflow](#3-always-free-quotas-and-guided-2-vcn--4-vm-workflow)
  - [3.1 Limits by Account Tier (`FREE_TIER` vs. `PAYG`)](#31-limits-by-account-tier-free_tier-vs-payg)
  - [3.2 Tier-Adaptive Prompting and Budget Guard](#32-tier-adaptive-prompting-and-budget-guard)
  - [3.3 Boot Storage (`188 / 200 GB`) and Online Expansion](#33-boot-storage-188--200-gb-and-online-expansion)
  - [3.4 Native `$0.00` OS Families and Guided Slots](#34-native-000-os-families-and-guided-slots)
- [4. CLI Design and Software Architecture](#4-cli-design-and-software-architecture)
  - [4.1 Cached Dashboard and Styled Interactive Menu](#41-cached-dashboard-and-styled-interactive-menu)
  - [4.2 Seven Design Patterns and Layered Layout](#42-seven-design-patterns-and-layered-layout)
  - [4.3 Pre-Migration Data Protection Gate](#43-pre-migration-data-protection-gate)
- [5. References](#5-references)

## 1. Cloud Topology and Network Architecture

### 1.1 Two-VCN Topology and OCI Network Building Blocks

Per [OCI Networking Overview](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/overview.htm), [OCI Scenario A - Public Subnet](https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/scenarioa.htm), and [OCI VCN Route Tables](https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/managingroutetables.htm), OCI cloud networks organize traffic along two spatial axes. **North-South** traffic moves vertically between the public internet and subnets inside a **VCN** (**V**irtual **C**loud **N**etwork), whereas **East-West** traffic moves horizontally between peered VCNs or hosts inside the same region.

Each VCN owns a non-overlapping **CIDR** (**C**lassless **I**nter-**D**omain **R**outing) block (`/16`), carves out one or more **Subnets** (`/24`), attaches perimeter gateways at its outer edge, and connects every compute VM through a **Primary VNIC** (**V**irtual **N**etwork **I**nterface **C**ard), which acts as a _**permanent network card**_ bound to one subnet. The guided default isolates each Linux family and environment inside its own child compartment and VCN (`cmp-prod / vcn-prod` for Oracle Linux and `cmp-nonprod / vcn-nonprod` for Ubuntu).

```mermaid
flowchart TB
    workstation[["Workstation (203.0.113.10/32)"]]
    internet[["Public Internet (0.0.0.0/0)"]]

    subgraph vcnProd["cmp-prod / vcn-prod (10.0.0.0/16)"]
        igwP["igw-vcn-prod"]
        rtP["rt-prod"]
        lpgP["lpg-to-nonprod"]

        subgraph snetProd["snet-prod (10.0.0.0/24)"]
            slP["Default Security List"]
            vmE2O(["amd-e2-oracle (10.0.0.108)"])
            vmA1O(["arm-a1-oracle (10.0.0.92)"])
        end
    end

    subgraph vcnNonProd["cmp-nonprod / vcn-nonprod (10.1.0.0/16)"]
        igwN["igw-vcn-nonprod"]
        rtN["rt-nonprod"]
        lpgN["lpg-to-prod"]

        subgraph snetNonProd["snet-nonprod (10.1.0.0/24)"]
            slN["Default Security List"]
            vmE2U(["amd-e2-ubuntu (10.1.0.215)"])
            vmA1U(["arm-a1-ubuntu (10.1.0.183)"])
        end
    end

    workstation -->|SSH TCP 22| igwP
    internet -->|HTTPS TCP 443| igwP
    igwP -->|route 10.0.0.0/24| rtP
    rtP -->|evaluate SL| slP
    slP -->|nsg-ssh-admin| vmE2O
    slP -->|nsg-ssh-admin and nsg-web| vmA1O

    workstation -->|SSH TCP 22| igwN
    igwN -->|route 10.1.0.0/24| rtN
    rtN -->|evaluate SL| slN
    slN -->|nsg-ssh-admin| vmE2U
    slN -->|nsg-ssh-admin| vmA1U

    rtP -.->|route 10.1.0.0/16| lpgP
    lpgP -.->|East-West peer| lpgN
    lpgN -.->|East-West peer| lpgP
    rtN -.->|route 10.0.0.0/16| lpgN

    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class workstation,internet saas
    class igwP,igwN,rtP,rtN,lpgP,lpgN,slP,slN component
    class vmE2O,vmA1O,vmE2U,vmA1U process
    style vcnProd fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style vcnNonProd fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style snetProd fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
    style snetNonProd fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
```

| Building Block | Real-World Analogy | Concrete Role in OCI |
| :-- | :-- | :-- |
| **VCN** | Private office building | Isolated regional network (`10.0.0.0/16` holds `65,536` private IPs) |
| **CIDR Block** | Street address range | Non-overlapping IP range assigned to a VCN (`/16` to `/30`) or subnet (`/24`) |
| **Subnet** | One floor inside the building | Contiguous IP slice (`10.0.0.0/24` has `253` usable IPs because OCI reserves `.0`, `.1`, and `.255`) |
| **Primary VNIC** | Ethernet card on a server | Binds one VM permanently to one subnet, holds its Private IP, optional Public IP, and up to `5` NSGs |
| **Route Table** | Mailroom forwarding directory | Maps outbound destination CIDRs to a next-hop gateway via longest-prefix match |
| **Gateway** | Doors on the building perimeter | Moves traffic between the VCN and the internet, peered VCNs, Oracle services, or on-premises |
| **Security List** | Lobby security desk (whole floor) | Subnet-wide firewall rules applied automatically to every VNIC inside the subnet |
| **NSG** (**N**etwork **S**ecurity **G**roup) | Per-room badge scanner | Workload-specific firewall rules, providing _**VNIC-level filtering**_ only on explicitly attached VNICs |

Two VCN topologies are supported in guided and custom workflows.

| Layout | Structure | Key Benefit | Role |
| :-- | :-- | :-- | :-- |
| **2 VCNs (Guided Default)** | <ul><li><code>cmp-prod</code> / <code>vcn-prod</code> (<code>10.0.0.0/16</code>) hosts Oracle Linux in <code>FD-1</code>.</li><li><code>cmp-nonprod</code> / <code>vcn-nonprod</code> (<code>10.1.0.0/16</code>) hosts Ubuntu in <code>FD-3</code>.</li><li>Per-VCN <code>nsg-ssh-admin</code> restricts TCP <code>22</code> to <code>&lt;current-ip&gt;/32</code> and private VCN CIDRs.</li></ul> | <ul><li>Separates compartments, firewalls, and blast radius by environment.</li><li>Connects Non-Prod to Prod privately via <code>[C] vcn-peer</code>.</li></ul> | Default |
| **1 Shared VCN** | <ul><li>Single VCN (<code>10.0.0.0/16</code>) segmented by subnets and NSGs.</li></ul> | <ul><li>Needs zero peering and leaves one Free Tier VCN slot spare.</li></ul> | Alternative |

> [!WARNING] **Non-Overlapping CIDR Requirement** - Reusing identical CIDR blocks such as `10.0.0.0/16` across two VCNs permanently prevents Local VCN Peering.

### 1.2 Outbound Routing, Gateways, and Provisioning Order

When a VM sends a packet, its subnet Route Table selects the most specific matching CIDR (**longest-prefix match**). Traffic inside the same VCN requires no route rule, peered VCN traffic requires both a Route Table rule to an **LPG** (**L**ocal **P**eering **G**ateway) and a peered-CIDR security rule on the receiving NSG, and unmatched external destinations are dropped.

```mermaid
flowchart LR
    src(["arm-a1-ubuntu (10.1.0.183)"])
    rt{"rt-nonprod (Longest-Prefix Match)"}

    localRt["Implicit Local VCN Route"]
    sameVm(["amd-e2-ubuntu (10.1.0.215)"])

    lpgHop["lpg-to-prod to lpg-to-nonprod"]
    prodNsgs["Prod NSG (Allow 10.1.0.0/16)"]
    prodVm(["arm-a1-oracle (10.0.0.92)"])

    igwHop["igw-vcn-nonprod"]
    pubNet[["Public Internet"]]

    blackhole[["Dropped (No Route Rule)"]]

    src -->|egress packet| rt
    rt -->|10.1.0.0/16 same VCN| localRt
    localRt -->|private L3| sameVm

    rt -->|10.0.0.0/16 peered VCN| lpgHop
    lpgHop -->|evaluate NSG| prodNsgs
    prodNsgs -->|private L3| prodVm

    rt -->|0.0.0.0/0 default| igwHop
    igwHop -->|NAT public IP| pubNet

    rt -.->|unmatched CIDR| blackhole

    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    class src,sameVm,prodVm process
    class rt,localRt,lpgHop,prodNsgs,igwHop component
    class pubNet,blackhole saas
```

| Gateway | Abbreviation | Direction | Used In Guided Setup | Primary Purpose |
| :-- | :-- | :-- | :-- | :-- |
| **Internet Gateway** | **IGW** (**I**nternet **G**ateway) | Bidirectional | Yes (`vcn-create`) | Connects Public Subnets directly to the public internet (`0.0.0.0/0`) |
| **Local Peering Gateway** | **LPG** | Bidirectional (Private) | Optional (`vcn-peer`) | Connects two non-overlapping VCNs privately inside the same region |
| **NAT Gateway** | **NAT** (**N**etwork **A**ddress **T**ranslation) | Outbound only | Custom Private Subnets | Gives Private Subnet VMs outbound updates without exposing inbound internet access |
| **Service Gateway** | Service Gateway | Bidirectional (Private) | Custom Private Subnets | Routes Private Subnet traffic privately to Object Storage and Oracle services |
| **Dynamic Routing Gateway** | **DRG** (**D**ynamic **R**outing **G**ateway) | Bidirectional (Private) | Enterprise Transit | Connects VCNs to on-premises VPN/FastConnect or cross-region **RPC** (**R**emote **P**eering **C**onnection) |

Per [OCI Networking Overview](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/overview.htm), each compute instance receives an immutable Primary VNIC bound to one subnet in an existing VCN at launch. Firewalls, routes, and gateways can be modified live afterward, whereas changing VCNs requires replacing the VM from a preserved boot volume. Network setup is therefore _mandatory_ before compute launches.

```mermaid
flowchart LR
    p1["1. Preflight Auth (doctor / scripts/vm-oci.bat)"]
    p2["2. Network Foundation (vcn-create, vcn-peer)"]
    p3(["3. Compute Launch (vm-create)"])
    p4["4. Day-2 Operations (vcn-secrules, vol-*, vm-power)"]

    p1 ==>|verified IAM| p2
    p2 ==>|immutable Primary VNIC| p3
    p3 -->|live edits| p4

    classDef repo      fill:#FFFBEB,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class p1 repo
    class p2,p4 component
    class p3 process
```

1. **Preflight Auth (`[R] doctor` / `scripts/vm-oci.bat`)** - Verify the OCI **CLI** (**C**ommand-**L**ine **I**nterface), `~/.oci/config`, and live **IAM** (**I**dentity and **A**ccess **M**anagement) auth.
2. **Network Foundation (`[C] vcn-create`, `[C] vcn-peer`)** - Create child compartments, non-overlapping VCNs, Internet Gateways, regional subnets, IP-scoped **SSH** (**S**ecure **S**hell) NSGs, and optional LPG links.
3. **Compute Launch (`[C] vm-create`)** - Provision VMs into the matching VCN (running `vcn-create` inline if absent) and sync SSH key pairs locally.
4. **Day-2 Operations (`vcn-secrules`, `vol-*`, `vm-power`, `vm-bastion-ssh`, `vm-console`)** - Toggle security rules, create/backup/resize/attach/delete volumes, control power, enroll keys on other PCs, or open a serial console.

> [!CAUTION] **Primary VNIC Immutability** - Moving a VM to another VCN requires terminating with `--preserve-boot-volume true` and relaunching inside the target VCN within the same Availability Domain.

### 1.3 Availability Domain and Fault Domain Placement

Per [OCI Regions and Availability Domains](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/regions.htm), [Compute Best Practices](https://docs.oracle.com/en-us/iaas/Content/Compute/References/bestpracticescompute.htm), and [Block Volume Overview](https://docs.oracle.com/en-us/iaas/Content/Block/Concepts/overview.htm), VCNs and regional subnets span all **ADs** (**A**vailability **D**omains) with `$0.00` intra-region traffic, while VMs and Boot/Block Volumes are AD-scoped (volumes attach only within the same AD, and cross-AD replication is billed).

Each AD contains three **FDs** (**F**ault **D**omains, `FD-1` to `FD-3`), which act as _**isolated hardware racks**_ preventing single-rack failures and simultaneous host maintenance. Oracle recommends splitting independent environments across FDs (**Scenario 1**) while grouping non-HA paired nodes in one FD (**Scenario 2**). Because Always Free pins `VM.Standard.E2.1.Micro` quota to one AD per region, `ydjs-oci` applies a dynamic **single-AD, dual-FD** placement policy.

```mermaid
flowchart TB
    subgraph region["us-ashburn-1 (Home Region)"]
        regNet["Regional VCNs and Subnets (vcn-prod + vcn-nonprod)"]
        regBak[("Regional Backup Pool (5 Free Volume Backups)")]
        otherAd[["AD-1 and AD-2 (No E2 Free Quota)"]]

        subgraph ad3["AD-3 (Dynamic E2-Eligible Fleet Anchor)"]
            subgraph fd1["FD-1 (cmp-prod - Oracle Linux)"]
                vm1(["amd-e2-oracle (1 GB)"])
                bv1[("Boot Vol 47 GB")]
                vm2(["arm-a1-oracle (12 GB)"])
                bv2[("Boot Vol 47 GB")]
            end

            subgraph fd3["FD-3 (cmp-nonprod - Ubuntu)"]
                vm3(["amd-e2-ubuntu (1 GB)"])
                bv3[("Boot Vol 47 GB")]
                vm4(["arm-a1-ubuntu (12 GB)"])
                bv4[("Boot Vol 47 GB")]
            end
        end
    end

    regNet -->|snet-prod VNIC| vm1
    regNet -->|snet-prod VNIC| vm2
    regNet -->|snet-nonprod VNIC| vm3
    regNet -->|snet-nonprod VNIC| vm4

    vm1 -->|same-AD iSCSI| bv1
    vm2 -->|same-AD iSCSI| bv2
    vm3 -->|same-AD iSCSI| bv3
    vm4 -->|same-AD iSCSI| bv4

    bv2 -.->|vol-backup FULL| regBak
    bv4 -.->|vol-backup FULL| regBak
    regNet -.->|spans regionally| otherAd

    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef database  fill:#FAF5FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    class regNet component
    class vm1,vm2,vm3,vm4 process
    class bv1,bv2,bv3,bv4,regBak database
    class otherAd saas
    style region fill:#F8FAFC,stroke:#64748B,stroke-width:2px,color:#111
    style ad3 fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style fd1 fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
    style fd3 fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
```

- **Dynamic Anchor AD** - Queries live `oci limits value list --service-name compute` (zero hardcoded ADs) and anchors all `4` guided VMs to the E2-eligible AD (`US-ASHBURN-AD-3` in this tenancy).
- **Single-AD Benefits** - Keeps `vcn-prod` inside one AD, delivers sub-millisecond intra-AD latency across all `4` VMs, and allows `$0.00` same-AD volume detach-and-attach recovery.
- **Fault Domain Split (`FD-1` vs. `FD-3`)** - Places `vcn-prod` in `FD-1` and `vcn-nonprod` in `FD-3` to isolate racks and maintenance (**Scenario 1**) while keeping each pair together (**Scenario 2**).
- **Capacity Fallback** - Tenancy limits (`LimitExceeded`) are per AD, whereas physical capacity (`Out of host capacity`) is per FD. If a preferred FD is full, `vm-create` retries OCI auto-FD placement inside the same anchor AD (`--ad`, `--ad-order first|last`, and `--fault-domain` override anytime).

| Placement Pattern | Layout in `us-ashburn-1` | Trade-Off Summary |
| :-- | :-- | :-- |
| **Single-AD E2-Anchored + FD Split (Default)** | All `4` VMs in E2 AD (`AD-3`), Prod in `FD-1`, Non-Prod in `FD-3` | Lowest latency, `$0.00` same-AD volume recovery, matches OCI single-AD regions (`39` of `44` commercial regions). Single-AD outage affects both environments |
| **Split-AD A1 Separation** | `arm-a1-oracle` in `AD-1`, remaining `3` VMs in `AD-3` | Isolates `arm-a1-oracle` from `AD-3`, yet splits `vcn-prod` across ADs and blocks same-AD cross-attach recovery. Available via `--ad-order first` |
| **Enterprise Multi-AD HA** | Redundant Prod nodes across `AD-1` and `AD-2` behind a Load Balancer | Survives a full AD outage with zero downtime, yet needs `2+` identical Prod nodes per tier |

> [!WARNING] **Single-AD Blast Radius** - `FD-1` vs. `FD-3` separation survives rack failures and maintenance, not a full data-center outage. Use OCI's `5` regionally stored Always Free volume backups for critical data.

### 1.4 CIS Security Posture and Deviations

Per **CIS** (**C**enter for **I**nternet **S**ecurity) OCI Foundations and [Securing Networking](https://docs.oracle.com/en-us/iaas/Content/Security/Reference/networking_security.htm), workloads should sit outside Root Tenancy, SSH port `22` should never open to `0.0.0.0/0`, and databases or CI servers should run in private subnets behind OCI Bastion and NAT/Service Gateways.

Guided defaults satisfy the compartment and SSH controls while making one deliberate public-subnet trade-off for direct SSH and `FREE_TIER` parity.

| Control Area | Official Standard (`CIS` / OCI) | Guided Default in `ydjs-oci` | Status |
| :-- | :-- | :-- | :-- |
| **Compartment Isolation** | Keep workloads out of Root Tenancy | Creates `cmp-prod` and `cmp-nonprod` (`$0.00`) | Compliant |
| **SSH Port `22` Ingress** | Prohibit `0.0.0.0/0` SSH ingress | Per-VCN `nsg-ssh-admin` allows `<current-ip>/32` + private VCN CIDRs | Compliant |
| **Backend Subnet Visibility** | Place DBs and CI in private subnets | Public subnets on all `4` VMs for direct SSH and `FREE_TIER` parity | **Deliberate deviation** (mitigated by strict NSGs and binding DBs to `127.0.0.1` or `10.x.x.x`) |

> [!WARNING] **Public-Subnet Exposure Risk** - Docker port publishing (`-p 5432:5432`) can bypass host firewalls on public-subnet VMs. Bind databases strictly to `127.0.0.1` or `10.x.x.x`, or use `Custom` mode with private subnets and `$0.00` OCI Bastion on `PAYG`.

### 1.5 Security Lists, Role-Based NSGs, and LPG Scoping

Per [OCI Security Rules](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securityrules.htm), a **Security List**, which acts as a _**subnet-wide firewall**_, applies to every VNIC in a subnet, whereas an **NSG** applies only to explicitly attached VNICs (max `5` NSGs per VNIC, `1,000` per VCN at `$0.00`). Effective OCI firewall permission for any VM equals the **union (logical OR)** of its subnet Security List and its attached NSGs, evaluated before the guest OS firewall (`firewalld` or `ufw`). Oracle recommends keeping Security Lists for universal subnet baselines and moving workload ports into per-tier NSGs.

Because `nsg-web` is attached only to `arm-a1-oracle`, public HTTPS reaches `arm-a1-oracle` while being silently dropped before reaching `amd-e2-oracle` in the very same subnet.

```mermaid
flowchart TB
    inPkt[["Incoming Traffic via igw-vcn-prod"]]

    subgraph snetProd["snet-prod (10.0.0.0/24)"]
        sl["Default Security List (All VNICs: Path MTU ICMP 3/4, Outbound ALL)"]

        subgraph vmE2["amd-e2-oracle (VNIC 10.0.0.108)"]
            nsgE2["nsg-ssh-admin (TCP 22 from Workstation /32)"]
            fwE2["Guest firewalld"]
            appE2(["sshd (Port 22)"])
            dropE2[["TCP 443 Dropped (nsg-web not attached)"]]
        end

        subgraph vmA1["arm-a1-oracle (VNIC 10.0.0.92)"]
            nsgA1["nsg-ssh-admin (TCP 22) + nsg-web (TCP 80, 443)"]
            fwA1["Guest firewalld"]
            appA1(["sshd (22) + Web Proxy (80, 443)"])
        end
    end

    inPkt -->|ingress packet| sl
    sl -->|dest 10.0.0.108| nsgE2
    sl -->|dest 10.0.0.92| nsgA1

    nsgE2 -->|allow TCP 22| fwE2
    fwE2 -->|deliver| appE2
    nsgE2 -.->|no TCP 443 rule| dropE2

    nsgA1 -->|allow TCP 22, 80, 443| fwA1
    fwA1 -->|deliver| appA1

    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class inPkt,dropE2 saas
    class sl,nsgE2,nsgA1,fwE2,fwA1 component
    class appE2,appA1 process
    style snetProd fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
    style vmE2 fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style vmA1 fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
```

#### Default Security List Baseline (All VMs)

`vcn-create` strips blanket `0.0.0.0/0` TCP `22` from each Default Security List, attaches `nsg-ssh-admin` for IP-scoped SSH, and retains three universal rules.

| Rule | Standard Purpose | Role on Every Subnet |
| :-- | :-- | :-- |
| `IN ICMP 0.0.0.0/0 (type=3, code=4)` | **Path MTU** (**M**aximum **T**ransmission **U**nit) Discovery (**RFC 1191**) | Prevents silent hangs across smaller external links (locked in `vcn-secrules`) |
| `IN ICMP <vcn-cidr> (type=3, code=None)` | **VCN Destination Unreachable** (**RFC 792**) | Delivers internal VCN routing errors (locked, while Ping `type=8` is toggled separately) |
| `OUT ALL 0.0.0.0/0` | **Stateful Outbound Egress** | Permits package updates, external APIs, and automatic return traffic |

#### Scoped Presets and Declarative Toggle (`vcn-secrules`)

`[U] Update security rules` (`vcn-secrules`) organizes `18` official **IANA** (**I**nternet **A**ssigned **N**umbers **A**uthority), OCI, and vendor presets inside a multi-select toggle (`checked = active / add`, `unchecked = remove`) scoped by target role.

| Target Scope | Allowed Presets | Default Source CIDR |
| :-- | :-- | :-- |
| **Security List (`Subnet Baseline`)** | **Base** - Internal VCN Ping (`ICMP type=8` health checks, plus locked Path MTU and VCN Unreachable) | `<target-vcn-cidr>` |
| **`nsg-ssh-admin` (`Admin NSG`)** | **Admin** - SSH (`22`), Cockpit/Prometheus (`9090`), Grafana (`3000`), WireGuard (`UDP 51820`) | `<current-ip>/32` (`0.0.0.0/0` for WireGuard) |
| **`nsg-web` (`Web Workload NSG`)** | **Web** - HTTPS (`443`), HTTP (`80`), HTTP/3 QUIC (`UDP 443`), Alt-HTTP/Jenkins (`8080`) | `0.0.0.0/0` (`<target-vcn-cidr>` for `8080`) |
| **`nsg-db` (`DB Workload NSG`)** | **DB** - PostgreSQL (`5432`), MySQL (`3306`), MongoDB (`27017`), Valkey/Redis (`6379`), CouchDB (`5984`), Oracle (`1521`) | `<target-vcn-cidr>` |
| **`nsg-game` (`Game Workload NSG`)** | **Game** - Minecraft Java (`25565`), Bedrock (`UDP 19132`), Geyser NetherNet signaling (`TCP 19132`) | `0.0.0.0/0` |
| **`nsg-app` / Custom (`General Workload`)** | All **Web**, **DB**, **Game**, and **Admin** presets (**Base** ICMP remains on Security Lists) | Per-service least-privilege default |

Built-in safeguards keep firewall changes clean and reversible.

- **Batch Add and Remove** - Active rules load pre-checked, out-of-scope presets are disabled, and misplaced or duplicate legacy rules stay pre-checked so untoggling removes them in one batch.
- **NSG-to-VM VNIC Assignment** - `Assign VMs to an existing NSG` proactively disables non-mutable NSGs right in the picker (and disables the menu item if zero NSGs are mutable), toggles VM VNIC attachments with `5`-NSG cap guards and 5-class detachment locks, and shows attached VMs, private IPs, and VNIC OCIDs in `audit`.
- **One-Step Workload NSGs** - `Create workload NSG` creates `nsg-web`, `nsg-db`, `nsg-game`, `nsg-app`, or a custom NSG, attaches selected VM VNICs (`<= 5` limit), and toggles initial rules together.
- **Workstation IP Sync** - The `/32` SSH sync choice disables automatically when all `nsg-ssh-admin` NSGs match the current IP and re-enables as default with an `<old> -> <new>` diff on IP rotation.
- **Custom Rule Escape Hatch** - Accepts any `TCP`, `UDP`, or `ICMP` rule freely while blocking exact duplicates, warning on scope mismatches or unpeered VCN CIDRs, and flagging sensitive ports (`22`, `1521`, `3306`, `5432`, `5984`, `6379`, `27017`, `9090`) opened to `0.0.0.0/0`.

#### Unsafe-Detachment and Lockout Prevention Policy

Per [OCI Network Security Groups](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/networksecuritygroups.htm), [OCI Security Rules](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securityrules.htm), and [OCI Bastion](https://docs.oracle.com/en-us/iaas/Content/Bastion/Concepts/bastionoverview.htm), effective VNIC permissions equal the union of attached NSGs and subnet Security Lists, and both direct SSH and OCI Bastion Managed SSH require TCP `22` ingress. While OCI exempts `169.254.0.0/16` (iSCSI boot volumes and instance metadata) from security rules, removing the sole TCP `22` rule or detaching an active NSG takes effect immediately.

`vcn-secrules` evaluates live union rule coverage across five safety classes before mutating any VNIC attachment or rule set.

| Hazard Class | Trigger Condition | Enforcement | Policy Rationale |
| :-- | :-- | :-- | :-- |
| **1. Total SSH and Bastion Lockout** | Detaching an NSG or removing TCP `22` rules leaves `0` TCP `22` ingress rules on an active VM | **Hard Lock** (non-mutable NSG disabled in picker, locked in checkbox, blocked on batch removal) | Prevents cutting off both direct SSH and VCN-internal OCI Bastion simultaneously |
| **1b. Partial SSH Reduction** | Direct workstation `/32` SSH is dropped while VCN-internal TCP `22` remains (or vice versa) | **Soft Guard (`y/N`)** with `Direct SSH Notice` or `Bastion SSH Notice` | Allows intentional Bastion-only zero-trust hardening while preventing reflex confirmation |
| **2. OCI Network Infrastructure Baseline** | Removing Path MTU (`ICMP 3/4`), VCN Unreachable (`ICMP 3`), or Stateful Outbound Egress | **Hard Lock** on Security Lists (`egress` preserved untouched) | Prevents silent MTU hangs and preserves `oracle-cloud-agent` TCP `443` telemetry |
| **3. Last-NSG Detachment (`0/5 NSGs`)** | Detaching an NSG drops an active VM VNIC to `0/5` NSGs while a subnet Security List keeps SSH open | **Soft Guard (`y/N`)** with `Last-NSG Notice` | Flags loss of NSG micro-segmentation (aligning with AWS `>= 1` SG and Azure NIC-NSG policy) |
| **4. NSG-to-NSG Reference Breakage** | Another NSG in the same VCN references the target NSG (`NETWORK_SECURITY_GROUP` rule) | **Soft Guard (`y/N`)** with `NSG Reference Notice` | Warns that inter-tier traffic relying on NSG identity breaks immediately on detach |
| **5. Active Detach or Rule Removal** | Any `assign_nsg` detach or `toggle_rules` removal on active resources | **Safe Default (`y/N`)** instead of `(Y/n)` | Purely additive changes default `Yes`, whereas any removal requires explicit `y` |

#### Local Peering Gateway (LPG) Security Rules

Per [OCI Local VCN Peering](https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/localVCNpeering.htm) and [OCI Security Rules](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securityrules.htm), an LPG is a Layer-3 routing gateway with no Security List or NSG of its own, and OCI NSG rules cannot reference NSGs in another VCN.

- **Routes Plus Firewall** - `[C] vcn-peer` creates reciprocal routes only. Cross-VCN traffic remains denied until the receiving VCN's NSG or Security List permits the peered VCN's CIDR.
- **Automatic `LPG Peer CIDRs` Section** - When active `PEERED` LPGs exist, `vcn-secrules` reads each `peer-advertised-cidr` and adds toggleable `[LPG]` rows for eligible private presets (`VCN_INTERNAL` and `WORKSTATION` scopes).
- **Isolation Advisories** - Opening a sensitive Prod port to a peered Non-Prod VCN emits an `Environment Isolation Notice`, and custom rules targeting an unpeered tenancy VCN emit an `LPG Peering Notice`.

### 1.6 Dev/Prod Parity Deviation and Blue-Green Mitigation

Per [The Twelve-Factor App - Factor X (`Dev/Prod Parity`)](https://12factor.net/dev-prod-parity), Non-Prod and Prod should use matching host platforms, backing services, and tooling so defects surface before release.

Pairing **Ubuntu** (`vcn-nonprod`) with **Oracle Linux** (`vcn-prod`) intentionally breaks Factor X to fit `2` Oracle Linux and `2` Ubuntu VMs inside OCI's `4`-VM free ceiling while keeping CPU and RAM identical (`12 GB` to `12 GB`, `1 GB` to `1 GB`).

| Host Layer | `vcn-nonprod` (Ubuntu) | `vcn-prod` (Oracle Linux) | Key Parity Risk |
| :-- | :-- | :-- | :-- |
| **Mandatory Access Control** | `AppArmor` | **SELinux** (`Enforcing`) | Bind mounts passing in Non-Prod fail in Prod without `:Z` relabeling |
| **Container Runtime** | `Docker Engine` | `Podman` (default) or `Docker` | Stacks using `/var/run/docker.sock` break unless standardized |
| **Firewall and Packages** | `ufw`/`iptables`, `apt`, `ubuntu` | `firewalld`/`nftables`, `dnf`, `opc` | Host scripts and firewall rules differ across environments |

> [!WARNING] **Deliberate Deviation From Dev/Prod Parity** - Running different Linux families across Non-Prod and Prod is not _recommended_ for enterprise production. `ydjs-oci` prints a Factor X reminder during guided VCN and VM setup.

#### Blue-Green Deployment Mitigation

Defined by [Martin Fowler](https://martinfowler.com/bliki/BlueGreenDeployment.html) and standardized in [OCI DevOps](https://docs.oracle.com/en-us/iaas/Content/devops/using/deploy_bgstrategy.htm), **Blue-Green Deployment**, which runs _**two identical slices**_ (**Blue** active and **Green** standby), verifies candidate releases on **Green** before an atomic `100%` cutover with instant rollback.

```mermaid
flowchart LR
    clients[["Incoming User Traffic"]]

    subgraph nonprod["vcn-nonprod (arm-a1-ubuntu)"]
        jenkins(["Jenkins CI/CD Builder"])
    end

    subgraph prod["vcn-prod (arm-a1-oracle)"]
        proxy["Reverse Proxy (Nginx / Traefik)"]
        blue(["Blue - Active v1"])
        green(["Green - Standby v2"])
        db[("Shared DB (Expand-and-Contract)")]
    end

    clients -->|100 pct live HTTPS| proxy
    proxy ==>|active traffic| blue
    proxy -.->|atomic cutover on pass| green
    jenkins ==>|deploy arm64 image| green
    jenkins -.->|verify health and SELinux| green
    blue -->|SQL R/W| db
    green -.->|verify schema| db

    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef database  fill:#FAF5FF,stroke:#4F46E5,stroke-width:1px,color:#111
    class clients saas
    class proxy component
    class jenkins,blue,green process
    class db database
    style nonprod fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style prod fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
```

1. **Build in `vcn-nonprod`** - Jenkins on `arm-a1-ubuntu` builds and tests a versioned `arm64` image.
2. **Verify Standby in `vcn-prod`** - Jenkins launches **Green** on `arm-a1-oracle` internally and validates HTTP health, DB access, and SELinux mounts while **Blue** stays untouched.
3. **Switch or Discard** - Passing checks shift `100%` of proxy traffic to **Green** (keeping **Blue** for rollback), while failing checks discard **Green**.

> [!WARNING] **Database Schema Decoupling (Expand-and-Contract)** - Shared databases cannot roll back like stateless containers. Apply backward-compatible schema additions first and drop legacy columns only after **Green** stabilizes.

## 2. Credentials, Keys, and Recovery

### 2.1 Credential Boundaries (`~/.oci` vs. `~/.ssh`)

Local credentials span two independent trust boundaries and are _required_ to stay separate.

```mermaid
flowchart LR
    subgraph local["Local Workstation"]
        ociDir{{"~/.oci/ (IAM API Key + config)"}}
        sshDir{{"~/.ssh/ (vm-oci-*.key / .pub)"}}
    end

    subgraph ctrlPlane["OCI Control Plane (IAM Signed REST API)"]
        iamApi["OCI REST API (Compute, VCN, Storage)"]
        bastion["OCI Bastion ($0.00 Managed SSH)"]
        serial["OCI Serial Console (ttyS0 / ttyAMA0)"]
    end

    subgraph guestVm["OCI Compute VM (Linux Guest OS)"]
        sshd(["sshd (TCP 22 + authorized_keys)"])
        agent(["oracle-cloud-agent (Bastion Plugin)"])
        tty(["Hypervisor Serial Port (GRUB / Kernel)"])
    end

    ociDir -->|RSA-SHA256 REST calls| iamApi
    iamApi -->|vm-bastion-ssh| bastion
    iamApi -->|vm-console| serial
    bastion -.->|enroll key on another PC| agent
    serial -.->|out-of-band console| tty
    sshDir -->|direct SSH TCP 22| sshd

    classDef repo      fill:#FFFBEB,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    class ociDir,sshDir repo
    class iamApi,bastion,serial component
    class sshd,agent,tty process
    style local fill:#FFFBEB,stroke:#4F46E5,stroke-width:1px,color:#111
    style ctrlPlane fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style guestVm fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
```

| Directory | Credential | Created By | Uploaded To | Purpose |
| :-- | :-- | :-- | :-- | :-- |
| **`~/.oci/`** | IAM API Signing Key (`oci_api_key.pem`, `config`) | `scripts/vm-oci.bat` (`oci setup bootstrap`) | OCI IAM User **API Keys** (max `3`) | Signs OCI control-plane REST calls (`oci` CLI and `ydjs-oci`) |
| **`~/.ssh/`** | Guest SSH Key Pair (`vm-oci-...key` / `.pub`) | `ydjs-oci vm-create` or `ssh-keygen` | Guest `authorized_keys` (or Serial Console) | Authenticates Linux SSH shells and Serial Console tunnels |

> [!NOTE] **External Private Keys Without `.pub`** - `doctor` separates `vm-oci-*` keys from external `.pem` or `id_*` files. External private keys without a `.pub` pair work for `ssh -i` but need `ssh-keygen -y -f "<key>" > "<key>.pub"` before OCI launch or console use.

### 2.2 Standardized VM Key Naming

Every VM key pair created by `ydjs-oci` uses one deterministic filename pattern inside `~/.ssh` for auto-discovery by `ydjs-oci` and `ehub.py`.

```text
~/.ssh/vm-oci-<arch>-<shape>-<user>@<public-ip>.key   (private key, chmod 600)
~/.ssh/vm-oci-<arch>-<shape>-<user>@<public-ip>.pub   (public key uploaded to OCI)
```

- **`<arch>`** - `amd` (`x86_64`) or `arm` (`aarch64`), inferred from live shape metadata.
- **`<shape>`** - `e2`, `a1`, or short family token (`e4`, `e5`).
- **`<user>`** - Linux login user (`opc` for Oracle Linux, `ubuntu` for Canonical Ubuntu).
- **`@<public-ip>`** - Primary VNIC public IPv4 once `RUNNING` (omitted for private-only VMs).

### 2.3 Lifecycle Key Synchronization

| Command | Local Credential Sync |
| :-- | :-- |
| **`[C] vm-create`** | Generates 4096-bit RSA keys after confirmation, cleans temp files on failure, and saves `vm-oci-...key` and `.pub` once `RUNNING` (optional backup `.pub`). |
| **`[D] vm-delete`** | Finds unused local `vm-oci-*@<ip>.*` keys, offers **Archive** (`~/.ssh/.archive/`), **Delete**, or **Keep**, and purges `~/.ssh/known_hosts`. |
| **`[D] vcn-delete`** | Enforces a chained VM action (migrate via preserved boot volume with auto key IP rename, or cascade-terminate with `~/.ssh` cleanup) before VCN teardown. |
| **`[D] apikey-delete`** | Deletes an unused IAM API key and offers **Archive**, **Delete**, or **Keep** for matching non-active `~/.oci/*.pem` files. |

### 2.4 Multi-Workstation Access and Serial Console Recovery

OCI never stores or exports SSH private keys. On a computer missing `~/.ssh` keys, IAM commands still work normally while guest SSH access is restored through two native `$0.00` paths.

| Recovery Path | Command | Primary Use Case | Key Constraint |
| :-- | :-- | :-- | :-- |
| **OCI Bastion Managed SSH (`$0.00`)** | `[U] vm-bastion-ssh` | Zero-downtime permanent key enrollment or temporary (`30` to `180` min) SSH session on another PC | Needs running `oracle-cloud-agent` `Bastion` plugin (auto-enabled up to `180` s) |
| **OCI Serial Console (`$0.00`)** | `[C] vm-console` | Out-of-band serial port (`ttyS0`/`ttyAMA0`) for kernel panic, broken `sshd`, locked firewall, or GRUB | Tenancy cap of `10` active connections (delete finished sessions) |

> [!WARNING] **Minimal Image Agent Readiness** - `Oracle Linux 9 Minimal` disables `oracle-cloud-agent-updater` and `Minimal Ubuntu` packages the agent via `snapd`, so `[U] vm-bastion-ssh` may be unavailable if the agent stalls. Keep `[C] vm-console` or a secondary `.pub` key seeded at launch as fallback.

## 3. Always Free Quotas and Guided 2-VCN / 4-VM Workflow

### 3.1 Limits by Account Tier (`FREE_TIER` vs. `PAYG`)

Per [OCI Always Free Resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm), each home region includes `2` AMD `VM.Standard.E2.1.Micro` VMs (in one AD), `1,500` OCPU-hrs / `9,000` GB-hrs per month of Arm `VM.Standard.A1.Flex` (`2` OCPUs / `12 GB` continuous as of June 2026), and `200 GB` of live Boot/Block storage (`47 GB` boot floor) plus `5` volume backups.

At `47 GB` per boot volume, `4` VMs (`4 x 47 GB = 188 / 200 GB`) is the exact boot-storage ceiling across both tiers.

#### Unpaid Free Tier (`FREE_TIER`)

| Resource | Home-Region Free Cap | Guided Default | Enforcement |
| :-- | :-- | :-- | :-- |
| **AMD Micro (`E2.1.Micro`)** | `2` VMs (`1/8` OCPU, `1 GB` RAM, one AD) | `2` VMs (Slots 1 and 3) | Hard cap, zero billing |
| **Arm Ampere (`A1.Flex`)** | `1,500` OCPU-hrs / `9,000` GB-hrs (`2c / 12 GB`) | `2` VMs (`1c/6 GB` each, Slots 2 and 4) | Hard cap above `2c/12 GB` |
| **Block and Boot Storage** | `200 GB` live volumes + `5` volume backups | `4 x 47 GB = 188 / 200 GB` (`12 GB` spare) | Hard `200 GB` cap |
| **Networking** | `2` VCNs, `10 TB/mo` egress, `1` Flex LB, `1` NLB, Bastion | `2/2` non-overlapping VCNs | 3rd VCN blocked |
| **Managed Add-Ons** | `20 GB` Object/Archive, `2` Autonomous DBs (`20 GB`), MySQL (`50 GB`), Vault (`150` secrets) | Separate `$0.00` pools | Independent of VM quota |

> [!WARNING] **Free Tier Idle Reclamation** - Unpaid `FREE_TIER` VMs may be reclaimed after `7` days below `20%` CPU, network, and (on `A1.Flex`) memory use, or after `30` days of account inactivity.

#### Upgraded Pay-As-You-Go (`PAYG`)

| Resource | Home-Region `$0.00` Allowance | Guided Default | Enforcement |
| :-- | :-- | :-- | :-- |
| **AMD Micro (`E2.1.Micro`)** | `2` VMs Always Free (one AD) | `2` VMs (Slots 1 and 3) | Billed beyond `2` VMs |
| **Arm Ampere (`A1.Flex`)** | Documented `2c/12 GB` base, metered `$0.00` up to `4c/24 GB` (late 2026) | `2c/12 GB` each if active `<= $1.00` budget exists, else `1c/6 GB` | Never idle-reclaimed, overages bill live |
| **Block and Boot Storage** | `200 GB` Always Free + `5` volume backups | `4 x 47 GB = 188 / 200 GB` (`12 GB` spare) | Billed above `200 GB` |
| **Networking** | Live regional `vcn-count` limit at `$0.00` (`10` PAYG / `50` UC) + `10 TB/mo` egress | `2` VCNs with `$0.00` headroom | VCNs remain `$0.00` |
| **Managed Add-Ons** | `10 GB` Standard + `10 GB` Infrequent + `10 GB` Archive Object Storage + same free DBs | Separate `$0.00` pools | Billed above free buckets |

> [!CAUTION] **PAYG Arm Billing-Drift Risk** - Running `3` to `4` Arm OCPUs (`13` to `24 GB`) exceeds the documented `2c/12 GB` base. If Oracle realigns `PAYG` billing, the extra `2c/12 GB` costs roughly `$0.90/day` (`~$28/mo`), making an active `$1.00` monthly OCI Budget _required_ for `2c/12 GB` defaults.

### 3.2 Tier-Adaptive Prompting and Budget Guard

`OciCliClient` queries `oci osp-gateway subscription-service subscription list` dynamically to classify the account (`FREE_TIER`, `PAYG`, or `UNKNOWN`).

- **`FREE_TIER` / `UNKNOWN`** - Enforces the `2`-VCN cap and defaults Arm slots to `1 OCPU / 6 GB` each.
- **`PAYG`** - Reads live `vcn-count` and active OCI Budgets, defaulting Arm slots to `2 OCPU / 12 GB` only when an active `<= $1.00` budget exists, and labels each plan `[WITHIN FREE QUOTA]`, `[WITHIN PAYG $0.00 RANGE]`, or `[ABOVE FREE CEILING - PAID ALLOCATION]`.

> [!WARNING] **OCI Budget Alert Latency** - OCI Budgets are notification-only alerts evaluated every `24` hours (`3` days for Forecast Spend) and never stop VMs automatically. Pair budgets with Compartment Quotas for hard caps.

### 3.3 Boot Storage (`188 / 200 GB`) and Online Expansion

OCI enforces a `50 GB` minimum on standalone Block Volumes and custom `--boot-volume-size-in-gbs` values, and volume growth is irreversible. Guided `vm-create` therefore launches `4 x 47 GB = 188 / 200 GB` and reserves `12 GB` for online expansion via `[U] vol-resize` (`vm-boot-resize`). Orphan boot or block volumes left behind by preserved terminations can be reclaimed via `[D] vol-delete`, while `[C] vol-backup` manages the `5` Always Free boot and block backups outside the `200 GB` live pool.

```mermaid
flowchart LR
    subgraph livePool["200 GB Live Storage Pool (AD-Scoped)"]
        b1[("amd-e2-oracle (47 GB)")]
        b2[("arm-a1-oracle (47 GB)")]
        b3[("amd-e2-ubuntu (47 GB)")]
        b4[("arm-a1-ubuntu (47 GB)")]
        spare[["12 GB Unallocated Headroom"]]
    end

    subgraph storageOps["Storage Commands (ydjs-oci)"]
        resize["vol-resize (Online Grow)"]
        backup["vol-backup (FULL Snapshot)"]
        cleanup["vol-delete (Reclaim Orphans)"]
    end

    bakPool[("5 Free Regional Backups (Separate Pool)")]

    spare ==>|expand +12 GB to 59 GB| resize
    resize ==>|irreversible resize| b4
    b2 -.->|snapshot| backup
    b4 -.->|snapshot| backup
    backup -->|store regionally| bakPool
    cleanup -.->|reclaim 47 GB+| spare

    classDef database  fill:#FAF5FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    class b1,b2,b3,b4,bakPool database
    class spare saas
    class resize,backup,cleanup component
    style livePool fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style storageOps fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
```

- **First Resize Target** - Expand `arm-a1-ubuntu` from `47 GB` to `59 GB` (`200 / 200 GB` total) to meet Jenkins' `50 GB+` recommended disk floor.
- **Alternative `200 GB` Splits** - `53 GB` on both `A1` hosts (`+ 2 x 47 GB`), or symmetric `4 x 50 GB`.
- **Guest Filesystem Growth** - After OCI expansion, run `sudo /usr/libexec/oci-growfs -y` on Oracle Linux or `sudo growpart /dev/sda 1 && sudo resize2fs /dev/sda1` on Ubuntu (`cloud-guest-utils`).

### 3.4 Native `$0.00` OS Families and Guided Slots

**Oracle Linux** (`9 Minimal`, `9`, `10`, `STIG 9`) and **Canonical Ubuntu** (`24.04` and `26.04 LTS`, Standard and Minimal) are the only actively maintained `$0.00` native OCI Linux families. Other distros (Debian, Fedora, Alpine, Rocky, Arch) run via containers or Distrobox on the `12 GB` `A1.Flex` hosts without custom image imports.

| Slot | Host Name | VCN and Domain | Shape and Boot Size | Default Image | Role |
| :-- | :-- | :-- | :-- | :-- | :-- |
| **VM 1** | `amd-e2-oracle` | `vcn-prod` (`Anchor AD` / `FD-1`) | `E2.1.Micro` (`1/8c/1 GB`, `47 GB`) | Oracle Linux 9 Minimal (`x86_64`) | Prod lightweight RHEL edge host |
| **VM 2** | `arm-a1-oracle` | `vcn-prod` (`Anchor AD` / `FD-1`) | `A1.Flex` (`2c/12 GB` guarded PAYG, `47 GB`) | Standard Oracle Linux 9 (`aarch64`) | Prod enterprise containers and DBs |
| **VM 3** | `amd-e2-ubuntu` | `vcn-nonprod` (`Anchor AD` / `FD-3`) | `E2.1.Micro` (`1/8c/1 GB`, `47 GB`) | Minimal Ubuntu 26.04 LTS (`x86_64`) | Non-Prod lightweight sandbox |
| **VM 4** | `arm-a1-ubuntu` | `vcn-nonprod` (`Anchor AD` / `FD-3`) | `A1.Flex` (`2c/12 GB` guarded PAYG, `47 GB`) | Standard Ubuntu 24.04 LTS (`aarch64`) | Non-Prod Jenkins CI/CD (`arm64`) |

> [!CAUTION] **Why Jenkins Runs on `arm-a1-ubuntu`** - An idle Jenkins container uses `~669 MiB` RAM (official floor `4 GB+`), causing **OOM** (**O**ut-**O**f-**M**emory) freezes on `1 GB` `E2.1.Micro` hosts.

## 4. CLI Design and Software Architecture

### 4.1 Cached Dashboard and Styled Interactive Menu

Per [clig.dev](https://clig.dev/#subcommands), the [Microsoft Style Guide](https://learn.microsoft.com/en-us/style-guide/capitalization), and [Questionary](https://questionary.readthedocs.io/en/stable/pages/advanced.html), scriptable CLIs use lowercase `kebab-case` subcommands, whereas interactive menus use plain-English, verb-first **sentence-case** labels mapped to typed command objects.

Every interactive menu cycle displays two cached **Rich** status tables (invalidated automatically after any `[C]`, `[U]`, or `[D]` write) above the **Questionary** selector.

| Dashboard Table | Purpose and Key Visual Indicators |
| :-- | :-- |
| **1. Always Free Quota & Budget Satisfaction** | Shows live spend, budget guard, VCNs, AMD Micros, Arm OCPUs/RAM, and the `200 GB` storage pool. |
| **2. Current Status vs Framed 2-VCN / 4-VM Workflow** | Separates VCNs and VMs with a horizontal divider and typed `ComplianceStatus` badges (`[OK]` green = compliant, `[OPEN]` yellow = staged next, `[CUSTOM]` cyan = paid/extra `PAYG` resource numbered `Extra 1..N` with overflow summary, `[VIOLATION]` red = wrong compartment, VCN, shape, AD, FD, or Free Tier overage). |

Commands are grouped into four resource domains with risk-colored **CRUD** (**C**reate, **R**ead, **U**pdate, **D**elete) badges, bold sentence-case labels, dimmed summaries, and muted inline CLI tokens. `[R] audit` renders four color-coded section boxes in the exact same order (`[1] Tenancy, Billing, and IAM Keys`, `[2] Networking` with per-VCN dividers and one unified NSG rules-and-VNICs table, `[3] Storage`, and `[4] Compute Instances` last).

```text
--- [1] Tenancy, billing, and IAM diagnostics ---
  [R] Audit tenancy              - Inspect billing, IAM keys, VCNs, storage, and compute instances [audit]
  [R] Check local environment    - Verify OCI CLI, config, IAM auth, and ~/.ssh / ~/.oci key sync [doctor]
  [D] Delete IAM API key         - Delete an unused IAM API key and sync local ~/.oci .pem files [apikey-delete]
--- [2] Networking (VCNs, peering, and security rules) ---
  [C] Create VCN                 - Step 1: Provision 2-VCN layout (Prod Oracle + Non-Prod Ubuntu) [vcn-create]
  [C] Peer two VCNs              - Step 2 (Optional): Link two VCNs via Local Peering Gateways [vcn-peer]
  [U] Update security rules      - Sync SSH IP, toggle NSG/SL rules, assign VMs, or add NSGs [vcn-secrules]
  [D] Delete VCN                 - Delete a VCN with VM migration or cascade teardown [vcn-delete]
--- [3] Storage (boot volumes, block volumes, and backups) ---
  [C] Create block volume        - Create a block volume (>= 50 GB) with free-pool quota guard [vol-create]
  [C] Manage volume backups      - List, create FULL, or delete boot/block backups (5 free) [vol-backup]
  [U] Resize volume              - Expand a boot or block volume online within the 200 GB pool [vol-resize]
  [U] Attach or detach volume    - Attach a block volume to a same-AD VM or detach it safely [vol-attach]
  [D] Delete volume              - Delete an unused (orphan) boot or block volume to free quota [vol-delete]
--- [4] Compute instances and access (VMs, Bastion, and console) ---
  [C] Create VM                  - Step 3: Launch guided 4-VM fleet with auto-named ~/.ssh keys [vm-create]
  [U] Control VM power           - Start, stop, soft-stop, or reset a compute instance [vm-power]
  [U] Enroll VM SSH via Bastion  - Enroll local SSH key on another PC via free OCI Bastion [vm-bastion-ssh]
  [C] Manage VM serial console   - List, create, or delete emergency out-of-band serial consoles [vm-console]
  [D] Terminate VM               - Permanently terminate a VM and sync local ~/.ssh keys [vm-delete]
```

All `31` legacy and shorthand CLI aliases (`audit-tenancy`, `doctor-local`, `create-vcn`, `peer-vcns`, `vcn-firewall`, `create-volume`, `backup-volume`, `vol-backups`, `vm-boot-resize`, `vm-resize-bv`, `vol-detach`, `delete-volume`, `delete-bv`, `launch-vm`, `vm-enroll-key`, `delete-vm`, `delete-vcn`, `delete-apikey`, `inventory`, `instances`, `network`, `storage`, `billing`, `init-vcn`, `console`, `action`, `open-port`, `enroll-key`, `terminate`, `delete-key`, `keys`) remain supported in headless `argparse` mode.

### 4.2 Seven Design Patterns and Layered Layout

[src/ydjs_env_oci/cli.py](../src/ydjs_env_oci/cli.py) is packaged under the official `uv` `src/` layout ([pyproject.toml](../pyproject.toml)), organized into five strict one-way layers, and covered by offline unit tests in [tests/test_cli.py](../tests/test_cli.py).

```mermaid
flowchart TB
    subgraph l5["Layer 5 - CLI Entry and Interactive Menu"]
        entry(["argparse CLI + Questionary Styled Menu"])
    end

    subgraph l4["Layer 4 - Command Orchestration (Template Method + Registry)"]
        reg["CommandRegistry (17 Commands, 31 Aliases)"]
        tpl["OciCommand Pipeline (resolve, frame, confirm, apply, sync)"]
    end

    subgraph l3["Layer 3 - Presentation and Prompt Adapter"]
        pres["RichPresenter + UnitFormatter"]
        prom["InteractivePrompter (_CANCEL_SENTINEL)"]
    end

    subgraph l2["Layer 2 - Policy, Cloud Facade, and Credential Store"]
        pol["AlwaysFreePolicyEngine + ShapeLaunchStrategy"]
        oci["OciCliClient (Transient Retry Facade)"]
        cred{{"LocalCredentialStore (~/.ssh and ~/.oci)"}}
    end

    subgraph l1["Layer 1 - Pure Domain Models"]
        models["Frozen Dataclasses + Typed Enums (Zero I/O)"]
    end

    ociApi[["OCI REST API (oci CLI subprocess)"]]

    entry -->|dispatch command| reg
    reg -->|execute template| tpl
    tpl -->|render tables| pres
    tpl -->|typed prompts| prom
    tpl -->|evaluate rules| pol
    tpl -->|cloud read/write| oci
    tpl -->|sync keys| cred
    pol -->|pure evaluation| models
    oci -->|parse JSON| models
    oci -->|signed calls| ociApi

    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef repo      fill:#FFFBEB,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef klass     fill:#EEF2FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    class entry process
    class reg,tpl,pres,prom,pol,oci component
    class cred repo
    class models klass
    class ociApi saas
    style l5 fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
    style l4 fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    style l3 fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    style l2 fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    style l1 fill:#EEF2FF,stroke:#4F46E5,stroke-width:1px,color:#111
```

| Design Pattern | Component | Bug Class Prevented |
| :-- | :-- | :-- |
| **Adapter + Sentinel** | `InteractivePrompter`, `_CANCEL_SENTINEL`, `UserCancelled` | Eliminates raw `"Cancel"` strings, disabled-default crashes, and uncaught input casts |
| **Frozen Domain Models** | `ComputeInstance`, `VcnSummary`, `VolumeRecord`, `SkuUsageRow`, `QuotaSnapshot`, `RuleToggleItem` | Eliminates `KeyError` and string-indexing errors from raw OCI JSON dicts |
| **Command + Template Method + Registry** | `OciCommand`, `CommandRegistry` | Enforces `resolve_inputs` -> `frame_quota` -> `confirm_or_dry_run` -> `apply_cloud` -> `sync_local` from one registry |
| **Strategy + Policy Engine** | `ShapeLaunchStrategy`, `AlwaysFreePolicyEngine` | Isolates pure zero-I/O quota math, CIDR checks, E2 AD anchoring, FD rules, and scope checks |
| **Credential Repository** | `LocalCredentialStore` | Centralizes `vm-oci-...` naming, rollback-safe key creation, sync audit, and cleanup |
| **Facade + Typed Exceptions** | `OciCliClient`, `OciTransientCapacityError`, `OciPermanentApiError` | Retries only transient capacity errors, handles `--auth security_token`, and prevents `%` INI bugs |
| **Presenter Separation** | `RichPresenter`, `UnitFormatter` | Separates right-aligned SKU quantities from `no_wrap` units and keeps spinners on `stderr` for `--json` |

### 4.3 Pre-Migration Data Protection Gate

Complete three checks before terminating or migrating any live VM across VCNs or ADs.

1. **Inspect Running Workloads** - Check active services (`docker ps -a`, `systemctl list-units --type=service --state=running`).
2. **Capture Free Boot Volume Backups** - Run `uv run ydjs-oci vol-backup` or `oci bv boot-volume-backup create --boot-volume-id <ocid> --type FULL` (covered by the `5` Always Free volume backups outside the `200 GB` live pool).
3. **Preserve Boot Volumes for Same-AD Moves** - Pass `--preserve-boot-volume true` and relaunch via `--source-boot-volume-id` in the same AD.

> [!WARNING] **Crash-Consistent Volume Backups** - Snapshotting a live database captures a crash-consistent disk image rather than an application-consistent dump. Stop stateful containers or export logical dumps (`pg_dump`, `$JENKINS_HOME`) first.

Moving an instance across VCNs also rotates its ephemeral public IPv4 address unless a Reserved Public IP is attached.

> [!WARNING] **Ephemeral Public IP Rotation** - Relaunching from a preserved boot volume in a new VCN assigns a new ephemeral Public IP. Update DNS records, webhooks, and `~/.ssh/vm-oci-*@<old-ip>.key` filenames after cutover (`[D] vcn-delete` migration renames local keys automatically).

## 5. References

- [Command Line Interface Guidelines (`clig.dev` - Subcommands and Naming)](https://clig.dev/#subcommands)
- [Microsoft Style Guide - Capitalization (Sentence-Style UI Labels)](https://learn.microsoft.com/en-us/style-guide/capitalization)
- [Questionary Documentation - Styled Choice Tuples](https://questionary.readthedocs.io/en/stable/pages/advanced.html)
- [OCI Regions and Availability Domains](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/regions.htm)
- [OCI Best Practices for Your Compute Instances (Fault Domains)](https://docs.oracle.com/en-us/iaas/Content/Compute/References/bestpracticescompute.htm)
- [OCI Creating an Instance (AD and FD Placement)](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/launchinginstance.htm)
- [OCI Architecture Diagram Toolkits](https://docs.oracle.com/en-us/iaas/Content/General/Reference/graphicsfordiagrams.htm)
- [OCI Networking Overview (VCN, Regional Subnets, LPG, Security Rules)](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/overview.htm)
- [OCI Scenario A - Public Subnet](https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/scenarioa.htm)
- [OCI VCN Route Tables (Longest-Prefix Match and Gateways)](https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/managingroutetables.htm)
- [OCI Local VCN Peering using Local Peering Gateways](https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/localVCNpeering.htm)
- [OCI Security Rules (Security Lists vs. Network Security Groups)](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securityrules.htm)
- [OCI Network Security Groups (VNIC Attachment and NSG-to-NSG Rules)](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/networksecuritygroups.htm)
- [OCI Security - Securing Networking](https://docs.oracle.com/en-us/iaas/Content/Security/Reference/networking_security.htm)
- [IANA Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml)
- [OCI Always Free Resources (Compute, Storage, and Limits)](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
- [OCI Overview of Block Volume and Boot Volumes](https://docs.oracle.com/en-us/iaas/Content/Block/Concepts/overview.htm)
- [OCI Working with Boot Volumes](https://docs.oracle.com/en-us/iaas/Content/Block/Concepts/bootvolumes.htm)
- [OCI Block Volume Replication (Cross-AD Billing vs. Intra-Region Network)](https://docs.oracle.com/en-us/iaas/Content/Block/Concepts/volumereplication.htm)
- [OCI Instance Serial Console Connections](https://docs.oracle.com/en-us/iaas/Content/Compute/References/serialconsole.htm)
- [OCI Bastion Overview and Managed SSH Sessions](https://docs.oracle.com/en-us/iaas/Content/Bastion/Concepts/bastionoverview.htm)
- [OCI Token-Based CLI Authentication (`oci session authenticate`)](https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/clitoken.htm)
- [OCI Managing Key Pairs on Linux Instances](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/managingkeypairs.htm)
- [OCI DevOps - Blue-Green Deployment Strategy](https://docs.oracle.com/en-us/iaas/Content/devops/using/deploy_bgstrategy.htm)
- [Martin Fowler - Blue Green Deployment](https://martinfowler.com/bliki/BlueGreenDeployment.html)
- [The Twelve-Factor App - Factor X (`Dev/Prod Parity`)](https://12factor.net/dev-prod-parity)
- [Jenkins Linux Installation Prerequisites (`4 GB+` RAM, `50 GB+` Disk)](https://www.jenkins.io/doc/book/installing/linux/)
