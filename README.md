# NetVOLT

Self-hosted Network Discovery, L2/L3 Topology Mapping, Switchport/MAC Tracing, Endpoint Hardware/Software Auditing & Licensing, and CMDB for Windows and Linux.

All records come exclusively from live network/endpoint scans or explicit user entry. NetVOLT ships with zero mock or sample inventory data and operates 100% offline.

---

## Quick Start (Standalone Local Bundle)

1. Install **Node.js 20 LTS or 22 LTS** (`Node 22.5+` uses built-in `node:sqlite` with WAL mode; older Node 18/20 automatically falls back to embedded pure-WASM SQLite with zero C++ build tools or `node-gyp`).
2. Extract `netvolt-local.zip` and open the `NetVOLT` folder.
3. Run the launcher for your platform:
   - **Windows**: Double-click `start-windows.bat` (or run `npm install` then `set NETVOLT_LOCAL=1 && npm run dev`)
   - **Linux / macOS**: `chmod +x start.sh && ./start.sh`
4. Open **http://127.0.0.1:3000** in your browser.
5. Select your detected LAN subnet on the **Overview** or **Discovery** workspace and run a scan.

> **External Data Persistence:** Standalone launchers set `NETVOLT_LOCAL=1` and store the SQLite database (`netvolt.db`) and logs outside the extracted app directory:
> - Windows: `%LOCALAPPDATA%\NetVOLT\data`
> - Linux / macOS: `~/.netvolt/data`
>
> Override this anytime with `NETVOLT_DATA_DIR`. Extracting a newer NetVOLT bundle never overwrites your database.

---

## Security & Access Control

- **Loopback Default:** Standalone mode binds strictly to `127.0.0.1:3000`.
- **Remote Interface Binding:** To expose NetVOLT on a LAN interface (e.g. `NETVOLT_BIND=0.0.0.0`), NetVOLT automatically enforces scrypt-hashed account authentication and Bearer session tokens (configure your first-run admin account on launch).
- **Credential Vault (`AES-256-GCM`):**
  - Set `NETVOLT_VAULT_PASSPHRASE` before launching (or unlock/set a passphrase inside **Vault & Ops**) for real AES-256-GCM encryption at rest.
  - If no master passphrase is active, NetVOLT clearly reports **Obfuscated Mode** in the UI.
  - Raw passwords, SNMP community strings, and SSH private keys are never returned by API endpoints or included in exports.

---

## Protocol & Transport Support Matrix

| Protocol / Capability | Windows Host | Linux / macOS Host | Notes |
|---|---|---|---|
| **ICMP Ping / OS ARP** | Argument-array `ping` + `arp -a` | Argument-array `ping` + `ip neigh` / `arp -a` | Falls back gracefully to TCP connect probes if ICMP is blocked |
| **TCP Banners & TLS X.509** | Built-in Node sockets | Built-in Node sockets | Extracts SSH/HTTP/SMTP banners & TLS certificate CN/issuer/expiry |
| **UDP Discovery** | NetBIOS (137), SSDP (1900), mDNS (5353) | NetBIOS (137), SSDP (1900), mDNS (5353) | Multi-protocol name & device fingerprinting |
| **SNMP v1 / v2c / v3** | Pure-JS `net-snmp` | Pure-JS `net-snmp` | MIB-II, IF-MIB, IP-MIB ARP, BRIDGE/Q-BRIDGE FDB, LLDP, CDP, ENTITY, HOST-RESOURCES |
| **Linux / Network SSHv2** | Pure-JS `ssh2` | Pure-JS `ssh2` | TOFU SHA-256 host-key pinning; gathers DMI, CPU, RAM, disks, `dpkg`/`rpm`/`apk`, `systemd` |
| **Windows CIM / WinRM** | PowerShell `New-CimSession` (`-EncodedCommand`, Negotiate/NTLM/Kerberos) + HTTP(S) WinRM SOAP | Pure-Node WinRM HTTP/HTTPS SOAP (`5985`/`5986`, Basic/NTLM over TLS) | Kerberos/DCOM requires running NetVOLT on Windows; enable WinRM on targets via `winrm quickconfig` |
| **Optional Nmap Import** | Auto-detected if `nmap` is in `PATH` | Auto-detected if `nmap` is in `PATH` | Optional; NetVOLT works fully without Nmap |

---

## Optional AI Infrastructure Advisor

All discovery, topology, switchport tracing, endpoint auditing, license compliance, scheduling, CMDB impact analysis, and CSV/JSON/GraphML/HTML exports run **100% offline**.

To enable optional Gemini security recommendations in **Reports & Ops**, set `GEMINI_API_KEY` (and optionally `NETVOLT_AI_MODEL`) in `.env`. Never commit `.env` files.
