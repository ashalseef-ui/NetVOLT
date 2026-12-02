# Project Specification: Network Device Management Tool (NetVOLT)

**Purpose of this document**  
This is a complete product + technical specification. Use it as a prompt to build a production-ready Network Device Discovery & Management application.

---

## 1. Project Overview

**Name:** NetVOLT  
**Type:** Web-based Network Device Management & Discovery Tool  
**Goal:** Allow network administrators to add IP ranges / subnets, scan the network, discover devices, and view detailed information about each device in a clean modern web interface.

### Core Value Proposition
- Fast and accurate network discovery
- Multiple scanning methods in one tool
- Simple, modern web UI (no complex setup)
- Suitable for home labs, small-medium businesses, and network engineers

---

## 2. Main Features (Must Have)

### 2.1 Subnet / IP Range Management
- Users can add, edit, and delete named subnets or IP ranges
- Supported formats:
  - CIDR notation: `192.168.1.0/24`
  - IP Range: `10.0.0.1-10.0.0.50`
  - Single IP: `172.16.5.10`
- Ability to quickly use a saved subnet for scanning

### 2.2 Network Scanning
Support **multiple scanning methods** (user can select one or more):

1. **nmap** (Primary / Recommended)
   - Host discovery
   - Port scanning
   - Service/version detection (optional)
   - MAC address + vendor (when possible)

2. **Scapy / Pure Python ARP Scan**
   - Fast Layer-2 discovery on local networks
   - Good for finding devices that don't respond to ICMP

3. **TCP Port Scanner**
   - Customizable list of ports
   - Concurrent scanning for speed

4. **SNMP Discovery** (v1 / v2c)
   - Query sysName, sysDescr, sysLocation, sysUpTime, etc.
   - Community string configurable (default: `public`)

### 2.3 Device Inventory
After scanning, show a list of discovered devices with:
- IP Address
- Hostname
- MAC Address
- Vendor (from MAC OUI if available)
- Open Ports (with service names)
- SNMP information (if available)
- Last seen timestamp
- Discovery source (nmap / scapy / snmp etc.)

Users should be able to click on a device to see full details in a modal or detail page.

### 2.4 Scan Management
- Start a scan in the background
- Show real-time progress (or polling-based status)
- Display scan status: running / completed / failed
- Show number of devices found

### 2.5 Web User Interface
- Clean, modern, dark-themed UI
- Responsive (works on desktop and tablet)
- Key sections:
  - Scan configuration panel (left side)
  - Device table / inventory (main area)
  - Saved subnets list
  - Device detail modal

---

## 3. Recommended Tech Stack

### Backend
- **Language**: Python 3.11+
- **Framework**: FastAPI
- **ASGI Server**: Uvicorn
- **Scanning Libraries**:
  - `python-nmap`
  - `scapy`
  - `pysnmp`
  - `netaddr` (for IP range handling)

### Frontend
- **Approach**: Server-rendered + light interactivity
  - Jinja2 templates
  - Tailwind CSS (via CDN)
  - HTMX + Alpine.js (for interactivity without heavy SPA framework)
- Alternative (if preferred): React or Vue SPA + FastAPI backend

### Data Storage (Phase 1)
- In-memory (simple dicts) is acceptable for MVP
- Later: SQLite or PostgreSQL for persistence

### Other
- Pydantic for data validation
- Background tasks for long-running scans

---

## 4. API Endpoints (Suggested)

```
POST   /api/scan                 → Start a new scan
GET    /api/scan/{scan_id}       → Get scan status + results
GET    /api/scans                → List recent scans

GET    /api/devices              → List all discovered devices
GET    /api/devices/{ip}         → Get single device details

GET    /api/subnets              → List saved subnets
POST   /api/subnets              → Add new subnet
DELETE /api/subnets/{id}         → Delete subnet
```

### Example Scan Request Body
```json
{
  "targets": ["192.168.1.0/24", "10.0.0.1-10.0.0.30"],
  "methods": ["nmap", "snmp", "ports"],
  "ports": "22,80,443,161,3389,8080",
  "snmp_community": "public"
}
```

---

## 5. Data Models

### Device
```json
{
  "ip": "192.168.1.10",
  "hostname": "router.local",
  "mac": "aa:bb:cc:dd:ee:ff",
  "vendor": "Cisco Systems",
  "state": "up",
  "open_ports": [
    {"port": 22, "name": "ssh", "product": "OpenSSH"},
    {"port": 80, "name": "http"}
  ],
  "snmp": {
    "sysName": "core-switch",
    "sysDescr": "Cisco IOS Software...",
    "sysLocation": "Server Room"
  },
  "source": "nmap+snmp",
  "last_seen": "2026-12-02T08:30:00Z"
}
```

### Subnet
```json
{
  "id": "uuid",
  "name": "Office LAN",
  "cidr": "192.168.1.0/24",
  "description": "Main office network",
  "created_at": "..."
}
```

---

## 6. User Interface Requirements

### Design Style
- Dark theme (slate / cyan accents)
- Clean and professional
- Minimalist but informative
- Good typography and spacing

### Main Page Layout
- **Top**: App logo + name + device count
- **Left Panel**:
  - Scan configuration form
  - Target input (textarea)
  - Method checkboxes (nmap, scapy, ports, snmp)
  - Ports input
  - SNMP community input
  - "Start Scan" button
  - Saved Subnets list
- **Main Area**:
  - Current scan status + progress bar
  - Table of discovered devices
  - Clickable rows that open a detail modal

### Device Detail Modal
Show all available information in a clean card format.

---

## 7. Non-Functional Requirements

- Scanning should run in the background (non-blocking)
- Support concurrent scanning for speed
- Graceful handling when nmap or scapy is not available
- Clear error messages
- Security note: Running ARP/ICMP scans often requires elevated privileges
- Code should be well-structured and easy to extend

---

## 8. Project Structure (Recommended)

```
NetVOLT/
├── app/
│   ├── main.py
│   ├── routers/
│   │   ├── scan.py
│   │   ├── devices.py
│   │   └── subnets.py
│   ├── services/
│   │   ├── scan_manager.py
│   │   └── subnet_manager.py
│   ├── templates/
│   │   └── index.html
│   └── static/
├── scanner/
│   ├── nmap_scanner.py
│   ├── scapy_scanner.py
│   ├── snmp_scanner.py
│   └── port_scanner.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## 9. Future Enhancements (Nice to Have)

- Persistent database (SQLite → PostgreSQL)
- Scheduled / recurring scans
- Device tagging and notes
- Export results (CSV / JSON / Excel)
- User authentication
- Docker support
- WebSocket for real-time progress instead of polling
- Topology visualization
- Alerting when new devices appear

---

## 10. Instructions for the AI

Please build this application according to the specification above.

**Priorities:**
1. Make it functional and clean
2. Prefer FastAPI + modern dark UI
3. Include all four scanning methods
4. Make the code modular and easy to understand
5. Provide a good README with installation and usage instructions
6. Handle errors gracefully

Start by creating the full project structure and core functionality.  
After the MVP is working, we can improve the UI and add persistence.

---

**End of Specification**
