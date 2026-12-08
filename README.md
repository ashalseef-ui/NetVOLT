# NetVOLT

Self-hosted Network Discovery, L2/L3 Topology Mapping, Switchport/MAC Tracing, Endpoint Hardware/Software Auditing, and Endpoint Intelligence for Windows and Linux.

All records come exclusively from live network/endpoint scans or explicit user entry. NetVOLT ships with zero mock or sample inventory data, never fabricates remote hardware/software telemetry, and operates 100% offline.

---

## Quick Start

### Windows 10 / 11 (Repository Clone)
1. Install **Node.js 20 LTS or 22 LTS** (`Node 22.5+` uses built-in `node:sqlite` with WAL mode; Node 18/20 automatically falls back to embedded pure-WASM SQLite with zero C++ build tools or `node-gyp`).
2. Double-click **`start.bat`** (runs `npm install` and `npm run dev`), or run in Command Prompt / PowerShell:
   ```bat
   npm install
   npm run dev
   ```
3. Open **http://127.0.0.1:3000** in your browser and sign in (default credentials: **`admin` / `admin`** — change the password inside **Settings → Users & Auth** after first login).

### Standalone Local Bundle (Windows / Linux / macOS)
1. Download the local bundle from the top-right user menu (**Download Local Bundle**) and extract `netvolt-local.zip`.
2. Run the platform launcher (`start-windows.bat` on Windows, or `chmod +x start.sh && ./start.sh` on Linux/macOS), or start manually with `NETVOLT_LOCAL=1 npm run dev`.
3. NetVOLT automatically detects active local network interfaces and pre-fills your LAN target subnet inside **Discovery**; when hosted inside a cloud container, **Discovery → Local Collector Agent** generates a zero-dependency Python agent (`netvolt_agent.py`) for scanning your private LAN.

> **External Data Persistence:** Standalone launchers set `NETVOLT_LOCAL=1` and store the SQLite database (`netvolt.db`), vault sealing key (`.vault.key`), and logs outside the extracted app directory:
> - Windows: `%LOCALAPPDATA%\NetVOLT\data`
> - Linux / macOS: `~/.netvolt/data`
>
> Override anytime with `NETVOLT_DATA_DIR`. Extracting a newer NetVOLT bundle never overwrites your database.

### Developer Scripts
- `npm run dev` — Start Express + Vite development server on port `3000` (fails cleanly if `PORT` is already in use)
- `npm test` — Run all unit and security integration tests (`tests/features/*.test.ts`)
- `npm run test:e2e` — Run browser/JSDOM end-to-end flow tests (`tests/e2e/*.test.ts`)
- `npm run lint` — TypeScript static typecheck (`tsc --noEmit`)
- `npm run build` — Compile backend (`dist-server/`) and build production client bundle (`dist/`)
- `npm start` — Run compiled production Node server (`node dist-server/server.js`)

---

## Security & Access Control

- **Master Application Login (`admin` / `admin` default):**
  - Every `/api/*` route (except `/api/auth/status`, `/api/auth/login`, and `/api/health`) is protected by scrypt-hashed password authentication (`scrypt` + per-user salt + `crypto.timingSafeEqual`) and cryptographic Bearer session tokens held in JS memory.
  - Default account `admin` / `admin` is bootstrapped automatically on first startup when no users exist, and you can rotate credentials anytime in **Settings → Users & Auth**.
- **Credential Vault (`AES-256-GCM` Cipher):**
  - Credentials (SNMPv1/v2c/v3 auth/priv keys, SSH passwords/private keys, WinRM secrets) are encrypted at rest using **AES-256-GCM** (`device_cipher` sealed 256-bit key stored outside SQLite with `0600` permissions, or upgraded to RAM-only `master_key` when `NETVOLT_VAULT_PASSPHRASE` or a vault Master Passphrase is active).
  - Raw passwords, SNMP community strings, and SSH private keys are never returned by API endpoints or included in exports.
- **Loopback & LAN Binding:** Standalone mode binds to `127.0.0.1:3000` by default, and supports `NETVOLT_BIND=0.0.0.0` for remote LAN access behind authentication.

---

## Telemetry Integrity & Workspace Capabilities

- **Strictly Real Telemetry (Zero Fabricated Specs):** Remote unauthenticated IPs report only observed reachability, MAC/OUI, open TCP/UDP ports, service banners, TLS certificates, and OT/BMC handshakes. Full OS build, motherboard/CPU/RAM/disk inventory, and installed software packages are populated strictly from authenticated SNMP, SSHv2, WinRM HTTPS/CIM polls, or local OS introspection.
- **NOC Overview (`Command Center` & `Topology & Explorer`):** Distinct, deduplicated operational modes featuring collapsible widget cards, adjustable topology height (`Compact` / `Tall`), user-selectable explorer pagination (`5 / 10 / 20` rows), and responsive SVG health/activity/risk charts.
- **Guided 5-Step Discovery Wizard:** Cleanly separates **Scan Wizard** (`Scope` → `Depth` → `Credentials` → `Review & Schedule` → `Live Scan`) from **Subnets & Schedules** management, with optional recurring schedule creation built into Step 4 and automatic Cloud Agent guidance when running remotely.
- **Dynamic 2D/3D Topology Canvas:** `ResizeObserver`-driven vector canvases automatically fit graphs to viewport dimensions, compact populated L1/L2/L3 hierarchy tiers without empty rows, and consolidate exports (`SVG`, `PNG`, `JSON`, `CSV`, `GraphML`) and protocol/role filters behind clean dropdown menus.
- **Endpoint Intelligence (`Devices → Endpoint Intelligence` & `Security → Ghost Software & Drift`):**
  1. **Fleet Golden-Twin Drift & Outlier Radar:** Clusters peer hosts by hardware model or role/OS family against consensus or pinned Golden Master baselines.
  2. **Process-to-Peer Live App Dependency Map:** Maps active TCP/UDP connections (`ss`/`netstat`, `Get-NetTCPConnection`) between discovered assets and listening services.
  3. **Pre-Patch Upgrade & Compatibility Blast Simulator:** Simulates OS/kernel upgrades and package prerequisites against real SQLite hardware specs and inbound blast radius.
  4. **Shadow-Runtime & Non-Installer Ghost Software Hunter:** Surfaces standalone Java/Python/Node/Go runtimes outside package managers and non-OS scheduled tasks/timers.

---

## Protocol & Transport Support Matrix

| Protocol / Capability | Windows Host | Linux / macOS Host | Notes |
|---|---|---|---|
| **ICMP Ping / OS ARP** | Argument-array `ping` (queued at <=24 processes) + `arp -a` | Argument-array `ping` (queued at <=24 processes) + `ip neigh` / `arp -a` | Prevents OS process/rate-limit storms on large subnets; falls back to TCP connect probes if ICMP is unavailable |
| **TCP Banners & TLS X.509** | Built-in Node sockets (capped at 4-10 ports/host) | Built-in Node sockets (capped at 4-10 ports/host) | Extracts SSH/HTTP/RTSP/SMTP banners & TLS certificate CN/issuer/expiry with scan AbortSignal cancellation |
| **Industrial / OT & BMC** | Pure-Node `net` / `dgram` / `https` | Pure-Node `net` / `dgram` / `https` | Handshake-verified: Modbus/TCP MEI 14 (502), EtherNet/IP ListIdentity (44818), OPC-UA `HEL`/`ACKF` (4840), BACnet/IP `I-Am` (47808), IPMI ASF RMCP (623), Redfish BMC (`/redfish/v1`), RTSP banner (554). Passive port-only detection: S7comm (102), DNP3 (20000), MQTT (1883/8883) |
| **UDP Host Discovery** | NetBIOS (137), SSDP (1900), mDNS (5353) | NetBIOS (137), SSDP (1900), mDNS (5353) | Hostname, workgroup/domain, MAC, and device role fingerprinting |
| **SNMP v1 / v2c / v3** | Pure-JS `net-snmp` | Pure-JS `net-snmp` | Sequential per-device subtree walks with auto v2c->v1 fallback, OID loop guards, MIB-II, IF-MIB, BRIDGE/Q-BRIDGE FDB, LLDP, CDP, ENTITY, UPS-MIB, HOST-RESOURCES |
| **Linux / Network SSHv2** | Pure-JS `ssh2` | Pure-JS `ssh2` | TOFU SHA-256 host-key pinning, 12 MB output cap, immediate abort support; gathers OS, kernel, uptime, DMI, BIOS, CPU, RAM, disks, NICs, packages, `systemd`, live sockets & ghost runtimes |
| **Windows CIM / WinRM** | PowerShell `New-CimSession` (`-EncodedCommand`) + HTTPS WinRM SOAP | Pure-Node WinRM HTTPS SOAP (`5986`; HTTP Basic disabled) | OS caption/build/arch, domain, uptime, baseboard, CPU, RAM, disks, NICs, software/hotfixes/services, `Get-NetTCPConnection`, `Get-ScheduledTask`, ghost runtimes |
| **Optional Nmap Import** | Auto-detected if `nmap` is in `PATH` | Auto-detected if `nmap` is in `PATH` | Optional; NetVOLT works fully without Nmap |

---

## Modular Codebase Architecture

```text
start.bat                    # Windows 10/11 quick launcher (npm install + npm run dev)
server.ts                    # Server entrypoint (Express + Vite dev middleware / static prod)
shared/
  agentScript.ts             # Standalone cross-platform LAN Python agent generator
  types.ts                   # Shared API & collector domain contracts
server/
  app.ts                     # Express setup, cookie/Bearer auth & CSRF middleware, CSP, feature routers
  core/
    config/                  # Runtime configuration & bind environment
    db/                      # SQLite driver (native node:sqlite + sql.js WASM fallback) & migrations (v15)
    net/                     # IP range math, subnet calc, OUI vendor lookup
    types/                   # Server context & shared service interfaces
    utils/                   # Bundle & archive builders
    validation/              # Runtime request schema validators
  features/
    ai-advisor/              # Local offline NL query engine + optional Gemini advisor
    assets/                  # Inventory, normalizer, deduplication, audit repo, diff engine, analytics routes
    auth/                    # scrypt authentication service, HTTP-only cookie + Bearer sessions, vault AES-256-GCM crypto
    credentials/             # Credential profile vault repo and routes
    discovery/               # ARP, ICMP, Nmap, SNMP, SSH, TCP/TLS, UDP, WinRM, Industrial collectors & ScanCoordinator
    endpoint-intel/          # Golden twin, dependency map, patch simulator, ghost software analyzers
    ops/                     # Master cleanup, backup/export service, security audit log repo, settings repo, bundle service
    topology/                # L2/L3 repositories, port mapper, L3 path tracer, topology stitcher
src/
  App.tsx                    # Workspace shell, lazy-loaded views, sidebar/topbar chrome, collapsible AI advisor rail
  shared/
    api/                     # Cookie + Bearer HTTP client & SSE ticket fetcher
    components/              # Charts, confirm dialogs, empty states, status labels, toasts
    hooks/                   # Workspace state & polling/SSE hooks (with reconnect & AbortController)
    state/                   # Centralized workspace reducer
    types/                   # Frontend TypeScript interfaces
    utils/                   # Security insight computation, cockpit local state helpers
  features/
    ai-advisor/              # AI Assistant view & right-hand collapsible rail
    analytics/               # Throughput, open ports, L1 errors, vendor/OS breakdowns
    assets/                  # Devices table/cards/subnet views, endpoint dossiers, modular detail drawer tabs
    auth/                    # Login gate modal
    credentials/             # Credential Vault manager
    discovery/               # Guided 5-step Scan Wizard, Subnets & Schedules, Local Agent card, presets
    endpoint-intel/          # Golden-Twin Drift, App Dependencies, Patch Simulator, Ghost Software
    history/                 # Change timeline, scan runs, snapshot diff
    layout/                  # Sidebar, TopBar, CommandPalette (Ctrl+K)
    overview/                # Command Center, Topology & Explorer, KPI cards, inline wizards/tables
    port-tracer/             # Switchport & MAC tracer
    security/                # Security posture findings & Ghost Software switch
    settings/                # General limits, Vault, Auth, SQLite backup/restore, Master Cleanup
    subnets/                 # L3 subnet utilization, CIDR capacity calculator, subnet bookmarks
    topology/                # Responsive 2D/3D Topology canvases, inspector panel, filters, exports, L1/L2/L3 tables
tests/
  e2e/                       # Browser/JSDOM end-to-end flow tests
  features/                  # Node test suites covering auth, vault, schemas, startup, parsers, collectors, DB & analytics
```

---

## Optional AI Infrastructure Advisor

All discovery, topology, switchport tracing, endpoint intelligence, endpoint auditing, scheduling, and CSV/JSON/GraphML/HTML exports run **100% offline**.

To enable optional Gemini security recommendations in **AI Advisor**, set `GEMINI_API_KEY` (and optionally `NETVOLT_AI_MODEL`) in `.env`. Never commit `.env` files.

---

## Recent Updates

- **Graceful Port Collision Handling (`server.ts`):** Added an HTTP server `error` listener to catch `EADDRINUSE` and listen failures cleanly, log actionable port-conflict guidance, close the scheduler and SQLite handle, and exit cleanly instead of crashing with an unhandled exception.
- **Production Build & Hardening:** Compiled server startup via `npm run build` (`dist-server/server.js`) and `npm start`, runtime schema validation (`server/core/validation/schemas.ts`), security audit logging, cookie/CSRF + Bearer auth, and browser E2E test coverage (`tests/e2e/browserFlows.test.ts`).
- **Windows 10/11 Launcher (`start.bat`):** Added root `start.bat` for one-click dependency installation and startup on Windows PCs.
- **Telemetry Accuracy & Analytics Fix:** Removed fabricated remote hardware/software profiles so unauthenticated remote targets display only verified protocol/port telemetry; aligned `/api/analytics/traffic` response payloads (`points` + `series`).
- **Workspace Streamlining & Deduplication:** Eliminated redundant launcher strips and duplicated Overview KPIs/charts; consolidated Topology export buttons and filter controls into compact dropdowns; separated the Discovery **Scan Wizard** from **Subnets & Schedules** while restoring the cloud **Local Collector Agent** workflow.
- **Responsive Canvas & Layout Alignment:** Replaced fixed SVG topology bounds with dynamic `ResizeObserver` viewports, compacted empty hierarchy tiers, defaulted the right AI rail collapsed, and enforced single-line button/tab/label alignment across all views.

