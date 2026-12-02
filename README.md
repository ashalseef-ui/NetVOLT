# NetVOLT

Cross-platform Network Device Discovery & Management Tool with real ICMP, TCP port + banner, SNMP v1/v2c, OS ARP, and optional Nmap scanning.

## Running Locally (Recommended for LAN Scanning)

1. Install **Node.js 20+** (and optionally `nmap` if you want Nmap XML scanning).
2. Extract `netvolt-local.zip` and open the `NetVOLT` folder.
3. **Windows**: Double-click `start-windows.bat`, or run in PowerShell/CMD:
   ```cmd
   npm install
   npm run dev
   ```
   **macOS / Linux**:
   ```bash
   chmod +x start.sh && ./start.sh
   ```
   (or `npm install && npm run dev`)
4. Open **http://localhost:3000** in your browser.
5. Select **Server Host** — NetVOLT will automatically detect your local network interface CIDRs (e.g., `10.10.102.0/24` or `192.168.1.0/24`) for one-click LAN scanning.

## Optional: AI Security Advisor

Copy `.env.example` to `.env` and set `GEMINI_API_KEY` if you want to use the Security Advisor tab. All network scanning, subnet management, and CSV/JSON exports work offline without an API key.
