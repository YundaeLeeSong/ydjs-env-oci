# Hosting Free RDBMS and NoSQL Databases on OCI with Docker

Selecting an **OCI** (**O**racle **C**loud **I**nfrastructure) compute host, deploying free multi-architecture (`linux/arm64`) official Docker Hub images for one **RDBMS** (**R**elational **D**atabase **M**anagement **S**ystem) and one **NoSQL** (**N**ot **O**nly **SQL**) database via Docker Compose, and securing remote access without hardcoded IPs or credentials are documented in this guide.

## Contents

- [1. Choosing the Right OCI Compute Host](#1-choosing-the-right-oci-compute-host)
- [2. Free Official Docker Images (`linux/arm64` Ready)](#2-free-official-docker-images-linuxarm64-ready)
- [3. Parameterized Docker Compose Templates](#3-parameterized-docker-compose-templates)
- [4. Network Security and Remote Access](#4-network-security-and-remote-access)
- [5. Storage Quota and Backup Strategy](#5-storage-quota-and-backup-strategy)
- [6. Managed Alternative - Always Free Autonomous AI Database](#6-managed-alternative---always-free-autonomous-ai-database)
- [7. Official References](#7-official-references)

## 1. Choosing the Right OCI Compute Host

An Arm Ampere instance (`VM.Standard.A1.Flex`) is _recommended_ over an AMD micro instance (`VM.Standard.E2.1.Micro`) when hosting two database engines on one VM.

| Shape | Typical Memory | Database Suitability | Reason |
| :-- | :-- | :-- | :-- |
| **`VM.Standard.A1.Flex`** (`aarch64`) | `6 GB` to `12 GB`+ per VM | **Recommended** | Ample RAM headroom for two database containers, OS page cache, and backups |
| **`VM.Standard.E2.1.Micro`** (`x86_64`) | `1 GB` (`~500 MiB` to `900 MiB` usable) | **Avoid for dual-DB** | High **OOM** (**O**ut-**O**f-**M**emory) freeze risk once database buffers and OS agents compete for RAM |

### Inspect Live Candidates Before Deploying

Run the unified tenancy audit first to inspect live VMs, shapes, **VCN** (**V**irtual **C**loud **N**etwork) subnets, and security rules, then verify free RAM, disk, and container runtime over **SSH** (**S**ecure **S**hell).

```powershell
# 1. Inspect live VMs, shapes, VCN/subnet topology, and security rules
uv run ydjs-oci audit

# 2. Check free RAM, free disk, CPU load, and container runtime on a candidate host
ssh -i "$env:USERPROFILE\.ssh\<key-file>" "<ssh-user>@<public-ip>" `
  "hostname && uptime && free -h && df -h / && (docker ps 2>/dev/null || podman ps 2>/dev/null || echo 'no-container-runtime')"
```

| Host Profile | Trade-Off | Best Fit |
| :-- | :-- | :-- |
| **Arm host with Docker installed** | Zero runtime setup, shares host with existing containers | Fastest start when immediate deployment matters most |
| **Idle Arm host in the same VCN as app VMs** | Requires one-time Docker or Podman install, keeps workloads isolated | Cleanest dedicated database host over private VCN IPs |

## 2. Free Official Docker Images (`linux/arm64` Ready)

Per [OCI Ampere Compute](https://docs.oracle.com/en-us/iaas/Content/Compute/References/arm.htm), `VM.Standard.A1.Flex` runs on Ampere Altra 64-bit Arm processors (`ARMv8.2-A`), executing `linux/arm64` container images natively without CPU emulation.

All official Docker Hub images below publish native `linux/arm64` builds for Ampere A1.

| Role | Official Docker Image | License | Default Port | Notes |
| :-- | :-- | :-- | :-- | :-- |
| **RDBMS (Primary)** | `postgres:17-alpine` or `postgres:16-alpine` | PostgreSQL License (Free OSS) | `5432` | Lightweight Alpine build, native `JSONB`, strong Python drivers |
| **RDBMS (MySQL Alternative)** | `mariadb:lts` | GPLv2 (Free OSS) | `3306` | Active **LTS** (**L**ong-**T**erm **S**upport) MySQL-compatible release |
| **NoSQL (Document Store)** | `mongo:8` | **SSPL** (**S**erver **S**ide **P**ublic **L**icense, free to self-host) | `27017` | Full JSON document store, native `linux/arm64` on Ampere A1 (ARMv8.2-A) |
| **NoSQL (Document, Apache 2.0)** | `couchdb:3` | Apache 2.0 (Free OSS) | `5984` | HTTP/REST JSON database with built-in web admin UI |
| **NoSQL (Key-Value / Cache)** | `valkey/valkey:8-alpine` or `valkey/valkey:9-alpine` | BSD-3 (Free OSS) | `6379` | Linux Foundation drop-in Redis-compatible store |

Verify native `arm64` architecture after pulling any image.

```bash
docker image inspect <image>:<tag> --format '{{.Architecture}}'
# Expected on OCI Ampere A1: arm64
```

## 3. Parameterized Docker Compose Templates

Store credentials and bind addresses in a local `.env` file (`chmod 600 .env`) excluded from version control.

### Example `.env` File

```env
# Default to loopback (127.0.0.1) for SSH-tunnel access, or set to the VM private VCN IP
BIND_HOST=127.0.0.1

# RDBMS (PostgreSQL)
POSTGRES_DB=<database_name>
POSTGRES_USER=<db_user>
POSTGRES_PASSWORD=<strong_random_password>
POSTGRES_PORT=5432

# NoSQL Option A (MongoDB)
MONGO_INITDB_ROOT_USERNAME=<mongo_admin>
MONGO_INITDB_ROOT_PASSWORD=<strong_random_password>
MONGO_PORT=27017

# NoSQL Option B (Valkey)
VALKEY_PASSWORD=<strong_random_password>
VALKEY_PORT=6379
```

### Option A - RDBMS and Document NoSQL (`PostgreSQL` and `MongoDB`)

```yaml
services:
  postgres:
    image: postgres:17-alpine
    container_name: db-postgres
    restart: unless-stopped
    env_file:
      - .env
    environment:
      POSTGRES_DB: ${POSTGRES_DB}
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "${BIND_HOST:-127.0.0.1}:${POSTGRES_PORT:-5432}:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER} -d ${POSTGRES_DB}"]
      interval: 15s
      timeout: 5s
      retries: 5

  mongo:
    image: mongo:8
    container_name: db-mongo
    restart: unless-stopped
    env_file:
      - .env
    environment:
      MONGO_INITDB_ROOT_USERNAME: ${MONGO_INITDB_ROOT_USERNAME}
      MONGO_INITDB_ROOT_PASSWORD: ${MONGO_INITDB_ROOT_PASSWORD}
    ports:
      - "${BIND_HOST:-127.0.0.1}:${MONGO_PORT:-27017}:27017"
    volumes:
      - mongo_data:/data/db
    healthcheck:
      test:
        ["CMD", "mongosh", "--quiet", "--eval", "db.adminCommand('ping').ok"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  postgres_data:
  mongo_data:
```

### Option B - RDBMS and Key-Value NoSQL (`PostgreSQL` and `Valkey`)

```yaml
services:
  postgres:
    image: postgres:17-alpine
    container_name: db-postgres
    restart: unless-stopped
    env_file:
      - .env
    environment:
      POSTGRES_DB: ${POSTGRES_DB}
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "${BIND_HOST:-127.0.0.1}:${POSTGRES_PORT:-5432}:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER} -d ${POSTGRES_DB}"]
      interval: 15s
      timeout: 5s
      retries: 5

  valkey:
    image: valkey/valkey:8-alpine
    container_name: db-valkey
    restart: unless-stopped
    command:
      [
        "valkey-server",
        "--appendonly",
        "yes",
        "--requirepass",
        "${VALKEY_PASSWORD}",
      ]
    ports:
      - "${BIND_HOST:-127.0.0.1}:${VALKEY_PORT:-6379}:6379"
    volumes:
      - valkey_data:/data
    healthcheck:
      test:
        ["CMD-SHELL", "valkey-cli -a ${VALKEY_PASSWORD} ping | grep -q PONG"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  postgres_data:
  valkey_data:
```

Deploy and verify container health on the target VM.

```bash
docker compose up -d
docker compose ps
```

## 4. Network Security and Remote Access

Never expose raw database ports (`5432`, `3306`, `27017`, `6379`) to `0.0.0.0/0` on the public internet. Select one of the three access patterns below, noting that direct VCN-internal or `/32` traffic traverses both an OCI **NSG** (**N**etwork **S**ecurity **G**roup) and the guest OS firewall.

```mermaid
flowchart LR
    laptop[["Local Workstation"]]
    appVm(["Same-VCN or Peered App VM"])
    extClient[["Static-IP External Client"]]

    subgraph ociEdge["OCI VCN Perimeter (NSG / Security List)"]
        nsgSsh["nsg-ssh-admin (TCP 22 from /32)"]
        nsgDb["nsg-db (DB Ports from VCN CIDR)"]
        nsgDirect["nsg-db (DB Ports from Trusted /32)"]
    end

    subgraph dbVm["arm-a1 DB Host (Docker Compose)"]
        guestFw["Guest OS Firewall (firewalld / ufw)"]
        sshd(["sshd Local Forward (127.0.0.1)"])
        bindPriv["BIND_HOST = Private VCN IP"]
        bindTls["BIND_HOST = 0.0.0.0 (TLS Required)"]
        dbEng[("PostgreSQL 5432 / MongoDB 27017 / Valkey 6379")]
    end

    laptop -->|1. SSH Tunnel TCP 22| nsgSsh
    nsgSsh -->|allow 22| sshd
    sshd -->|loopback 127.0.0.1| dbEng

    appVm -->|2. Private VCN IP| nsgDb
    nsgDb -->|allow VCN CIDR| guestFw
    guestFw -->|private interface| bindPriv
    bindPriv -->|SQL / NoSQL| dbEng

    extClient -.->|3. Direct TLS /32| nsgDirect
    nsgDirect -.->|allow trusted /32| guestFw
    guestFw -.->|public interface| bindTls
    bindTls -.->|encrypted TLS| dbEng

    classDef saas      fill:#F1F5F9,stroke:#64748B,stroke-width:2px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef database  fill:#FAF5FF,stroke:#4F46E5,stroke-width:1px,color:#111
    class laptop,extClient saas
    class nsgSsh,nsgDb,nsgDirect,guestFw,bindPriv,bindTls component
    class appVm,sshd process
    class dbEng database
    style ociEdge fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
    style dbVm fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,stroke-dasharray:5 5,color:#111
```

| Pattern | Container `BIND_HOST` | OCI Security Rule | When to Use |
| :-- | :-- | :-- | :-- |
| **SSH Tunnel (Recommended)** | `127.0.0.1` | None beyond SSH (`22`) | Safest path for a local laptop or dev workstation |
| **Private VCN-Internal** | VM private IP (from `audit`) | Allow `<VCN_CIDR>` on DB port | Connecting app VMs inside the same or peered VCN |
| **Single-IP Direct Access** | `0.0.0.0` (with **TLS**, **T**ransport **L**ayer **S**ecurity, _required_) | Allow `<TRUSTED_IP>/32` via `uv run ydjs-oci vcn-secrules` | Static-IP external clients when SSH tunneling is not feasible |

Forward PostgreSQL and MongoDB to `localhost` over SSH without opening public DB ports.

```powershell
ssh -N `
  -L 5432:127.0.0.1:5432 `
  -L 27017:127.0.0.1:27017 `
  -i "$env:USERPROFILE\.ssh\<key-file>" `
  "<ssh-user>@<public-ip>"
```

> [!NOTE] **Dual Firewall Path** - Opening a port for VCN-internal or `/32` access requires updating both OCI security rules (`uv run ydjs-oci vcn-secrules`) and the guest OS firewall (`firewalld` on Oracle Linux or `ufw`/`iptables` on Ubuntu).

## 5. Storage Quota and Backup Strategy

Live database container volumes consume space inside the `200 GB` Always Free Boot/Block pool, while application-consistent logical dumps and regional full-volume snapshots offload safely into separate free storage tiers.

```mermaid
flowchart LR
    subgraph liveHost["arm-a1 DB Host (200 GB Live Pool)"]
        containers(["Docker DB Containers"])
        bootVol[("Boot Volume (47 GB or Resized 59 GB)")]
    end

    dumpTool["Logical Export (pg_dump / mongodump / RDB)"]
    volBak["Block Snapshot (ydjs-oci vol-backup)"]
    volDel["Orphan Cleanup (ydjs-oci vol-delete)"]

    objStore[("Object Storage (20 GB Free Tier / 30 GB PAYG)")]
    bakPool[("Regional Backup Pool (5 Free Volume Backups)")]

    containers -->|persist data| bootVol
    containers -.->|consistent dump| dumpTool
    dumpTool -->|oci os object put| objStore
    bootVol -.->|crash-consistent FULL| volBak
    volBak -->|store regionally| bakPool
    volDel -.->|reclaim detached volumes| bootVol

    classDef process   fill:#F0FDFA,stroke:#0D9488,stroke-width:1px,color:#111
    classDef database  fill:#FAF5FF,stroke:#4F46E5,stroke-width:1px,color:#111
    classDef component fill:#EFF6FF,stroke:#4F46E5,stroke-width:1px,color:#111
    class containers process
    class bootVol,objStore,bakPool database
    class dumpTool,volBak,volDel component
    style liveHost fill:#EFF6FF,stroke:#2563EB,stroke-width:2px,color:#111
```

- **Preserve the `200 GB` Block Storage Pool** - Check live boot and block storage totals with `uv run ydjs-oci audit`, and remove detached orphan volumes via `uv run ydjs-oci vol-delete` before creating new storage.
- **Offload Logical Dumps to Object Storage** - Export compressed logical dumps (`pg_dump`, `mongodump`, or Valkey RDB/AOF snapshots) and upload them into OCI's Always Free Object Storage (`10 GB` Standard + `10 GB` Archive) via `oci os object put`.
- **Capture Regional Volume Backups** - Manage up to `5` Always Free `FULL` boot or block volume backups outside the `200 GB` live pool via `uv run ydjs-oci vol-backup` (stop stateful containers or pair with logical dumps for application consistency).

## 6. Managed Alternative - Always Free Autonomous AI Database

Per [OCI Autonomous AI Database](https://docs.oracle.com/en-us/iaas/Content/Database/Concepts/adboverview.htm), OCI provides up to `2` Always Free Autonomous AI Database instances (`20 GB` storage each) supporting both SQL (RDBMS) and MongoDB-compatible JSON document APIs (NoSQL).

Select this managed service whenever zero OS patching and zero container management are _preferred_.

## 7. Official References

- [Docker Hub Official Image - `postgres`](https://hub.docker.com/_/postgres)
- [Docker Hub Official Image - `mariadb`](https://hub.docker.com/_/mariadb)
- [Docker Hub Official Image - `mongo`](https://hub.docker.com/_/mongo)
- [Docker Hub Official Image - `valkey/valkey`](https://hub.docker.com/r/valkey/valkey)
- [Docker Hub Official Image - `couchdb`](https://hub.docker.com/_/couchdb)
- [OCI Always Free Resources and Compute Shapes](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
- [OCI Autonomous AI Database Overview](https://docs.oracle.com/en-us/iaas/Content/Database/Concepts/adboverview.htm)
