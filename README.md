# NetVOLT

Self-hosted Network Discovery, L2/L3 Topology Mapping, Switchport/MAC Tracing, Endpoint Hardware/Software Auditing, and Endpoint Intelligence for Windows and Linux.

All records come exclusively from live network/endpoint scans or explicit user entry. NetVOLT ships with zero mock or sample inventory data and operates 100% offline.

---

## Quick Start (Standalone Local Bundle)

1. Install **Node.js 20 LTS or 22 LTS** (`Node 22.5+` uses built-in `node:sqlite` with WAL mode; older Node 18/20 automatically falls back to embedded pure-WASM SQLite with zero C++ build tools or `node-gyp`).
2. Extract `netvolt-local.zip` and open the `NetVOLT` folder.
3. Run the launcher for your platform:
   - **Windows**: Double-click `start-windows.bat` (or run `npm install` then `set NETVOLT_LOCAL=1 && npm run dev`)
   - **Linux / macOS**: `chmod +x start.sh && ./start.sh`
4. Open **http://127.0.0.1:3000** in your browser and sign in (default credentials: **`admin` / `admin`** — change the password inside **Vault & Ops** after first login).
5. NetVOLT automatically detects active local network interfaces and pre-fills your LAN target subnet on **Discovery**; click **Start Host Discovery** to launch a throttled, cancellable concurrent scan.

> **External Data Persistence:** Standalone launchers set `NETVOLT_LOCAL=1` and store the SQLite database (`netvolt.db`), vault sealing key (`.vault.key`), and logs outside the extracted app directory:
> - Windows: `%LOCALAPPDATA%\NetVOLT\data`
> - Linux / macOS: `~/.netvolt/data`
>
> Override this anytime with `NETVOLT_DATA_DIR`. Extracting a newer NetVOLT bundle never overwrites your database.

---

## Security & Access Control

- **Master Application Login (`admin` / `admin` default):**
  - Every API route (`/api/*`, except `/api/auth/status`, `/api/auth/login`, `/api/health`) is protected by scrypt-hashed password authentication (`scrypt` + per-user salt + `crypto.timingSafeEqual`) and cryptographic Bearer session tokens held in memory.
  - Default account `admin` / `admin` is bootstrapped automatically on first startup when no users exist, and you can rotate credentials anytime in **Vault & Ops**.
- **Credential Vault (`AES-256-GCM` Cipher):**
  - Credentials (SNMPv3 auth/priv keys, SSH passwords/private keys, WinRM secrets) are always encrypted at rest using **AES-256-GCM** authenticated encryption (`device_cipher` sealed 256-bit key stored outside SQLite with `0600` permissions, or upgraded to RAM-only `master_key` when `NETVOLT_VAULT_PASSPHRASE` or a vault Master Passphrase is active).
  - Raw passwords, SNMP community strings, and SSH private keys are never returned by API endpoints or included in exports.
- **Loopback & LAN Binding:** Standalone mode binds to `127.0.0.1:3000` by default, and supports `NETVOLT_BIND=0.0.0.0` for remote LAN access behind authentication.

---

## Endpoint Intelligence Capabilities

Open **Endpoint Intel** in the sidebar to inspect cross-fleet endpoint telemetry collected read-only over SSH (`ss`, `netstat`, `systemctl list-timers`, non-package runtime checks) and WinRM/CIM (`Get-NetTCPConnection`, `Get-ScheduledTask`, portable binary checks):

1. **Fleet Golden-Twin Drift & Outlier Radar:** Clusters peer hosts by hardware model or role/OS family, computes the consensus Golden Baseline (or lets you pin a custom Golden Master endpoint), and pinpoints firmware, OS, kernel, package version, and outlier open-port drift.
2. **Process-to-Peer Live App Dependency Map:** Maps which endpoint processes and PIDs maintain active TCP/UDP connections to discovered peers (`asset_id`, databases, PLCs, servers) and tallies inbound dependents on listening ports.
3. **Pre-Patch Upgrade & Compatibility Blast Simulator:** Simulates Windows/Linux OS upgrades, kernel rollouts, and prerequisite/conflicting packages against live SQLite hardware specs, free disk, ghost runtimes, and inbound app blast radius without touching any target host.
4. **Shadow-Runtime & Non-Installer Ghost Software Hunter:** Surfaces standalone Java/Python/Node/Go runtimes outside OS package managers, portable executables running from `/opt`, `/tmp`, or user directories, and non-OS scheduled tasks/timers.

---

## Protocol & Transport Support Matrix

| Protocol / Capability | Windows Host | Linux / macOS Host | Notes |
|---|---|---|---|
| **ICMP Ping / OS ARP** | Argument-array `ping` (queued at <=24 processes) + `arp -a` | Argument-array `ping` (queued at <=24 processes) + `ip neigh` / `arp -a` | Prevents OS process/rate-limit storms on large subnets; falls back to TCP connect probes if ICMP is unavailable |
| **TCP Banners & TLS X.509** | Built-in Node sockets (capped at 4-10 ports/host) | Built-in Node sockets (capped at 4-10 ports/host) | Extracts SSH/HTTP/RTSP/SMTP banners & TLS certificate CN/issuer/expiry with scan AbortSignal cancellation |
| **Industrial / OT & BMC** | Pure-Node `net` / `dgram` / `https` | Pure-Node `net` / `dgram` / `https` | Handshake-verified: Modbus/TCP MEI 14 (502), EtherNet/IP ListIdentity (44818), OPC-UA `HEL`/`ACKF` (4840), BACnet/IP `I-Am` (47808), IPMI ASF RMCP (623), Redfish BMC (`/redfish/v1`), RTSP banner (554). Passive port-only detection: S7comm (102), DNP3 (20000), MQTT (1883/8883) |
| **UDP Host Discovery** | NetBIOS (137), SSDP (1900), mDNS (5353) | NetBIOS (137), SSDP (1900), mDNS (5353) | Hostname, workgroup/domain, MAC, and device role fingerprinting |
| **SNMP v1 / v2c / v3** | Pure-JS `net-snmp` | Pure-JS `net-snmp` | Sequential per-device subtree walks with auto v2c->v1 fallback, OID loop guards, MIB-II, IF-MIB, BRIDGE/Q-BRIDGE FDB, LLDP, CDP, ENTITY, UPS-MIB, HOST-RESOURCES (requires live vendor MIB testing for non-standard switches) |
| **Linux / Network SSHv2** | Pure-JS `ssh2` | Pure-JS `ssh2` | TOFU SHA-256 host-key pinning, 12 MB output cap, immediate abort support; gathers OS, kernel, uptime, DMI, BIOS, CPU, RAM, disks, NICs, packages, `systemd`, live sockets & ghost runtimes |
| **Windows CIM / WinRM** | PowerShell `New-CimSession` (`-EncodedCommand`) + HTTPS WinRM SOAP | Pure-Node WinRM HTTPS SOAP (`5986`; HTTP Basic disabled) | OS caption/build/arch, domain, uptime, baseboard, CPU, RAM, disks, NICs, software/hotfixes/services, `Get-NetTCPConnection`, `Get-ScheduledTask`, ghost runtimes |
| **Optional Nmap Import** | Auto-detected if `nmap` is in `PATH` | Auto-detected if `nmap` is in `PATH` | Optional; NetVOLT works fully without Nmap |

---

## Modular Codebase Architecture

```text
server/
  app.ts                 # Express application setup and middleware mounting
  core/
    config/              # Runtime configuration & bind environment
    db/                  # SQLite driver (native node:sqlite + WASM fallback) & migrations
    net/                 # IP range math, subnet calc, OUI vendor lookup
    utils/               # Bundle & archive builders
    types/               # Domain type definitions
  collectors/            # Legacy / compatibility collector wrappers
  features/
    ai-advisor/          # Local offline NL query engine + optional Gemini advisor
    assets/              # Asset inventory, normalizer, deduplication, audit repo, diff engine
    auth/                # scrypt authentication service, vault AES-256-GCM crypto, input sanitizer
    credentials/         # Credential profile vault repo and routes
    discovery/           # ARP, ICMP, Nmap, SNMP, SSH, TCP/TLS, UDP, WinRM collectors & host scanner
    endpoint-intel/      # Golden twin, dependency map, patch simulator, and ghost software analyzers
    ops/                 # Master cleanup, backup/export service, settings repo, bundle service
    topology/            # L2/L3 repositories, port mapper, L3 path tracer, topology stitcher
  engines/               # Engine entrypoints
  routes/                # Root router aggregators
  services/              # Scan coordinator & scheduler services
src/
  api/                   # Memory-token Bearer HTTP client
  components/            # Layout chrome, login modal, topology canvas, common UI
  hooks/                 # Polling/SSE workspace state hook
  views/                 # Overview, Topology, Discovery, Devices, Subnets, Security, Analytics, History, AI Assistant, Settings
```

---

## Optional AI Infrastructure Advisor

All discovery, topology, switchport tracing, endpoint intelligence, endpoint auditing, scheduling, and CSV/JSON/GraphML/HTML exports run **100% offline**.

To enable optional Gemini security recommendations in **Reports & Ops**, set `GEMINI_API_KEY` (and optionally `NETVOLT_AI_MODEL`) in `.env`. Never commit `.env` files.
