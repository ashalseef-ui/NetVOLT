// Pure string constant shared by server.ts and src/App.tsx
export const PYTHON_LOCAL_AGENT_SCRIPT = `#!/usr/bin/env python3
"""
NetVOLT Local Network Agent
---------------------------
Runs on your local machine (Windows, macOS, or Linux) using Python 3 standard library only.
Executes real ICMP ping, TCP port + banner scan, SNMP v1/v2c, reverse DNS, and OS ARP table
discovery directly on your LAN, and serves a local loopback API (http://127.0.0.1:8765)
so the NetVOLT Web UI can scan your private subnets directly from your browser.

Usage:
  python3 netvolt_agent.py
  python3 netvolt_agent.py --port 8765
  python3 netvolt_agent.py --scan <cidr> --out scan.json
"""

import argparse
import concurrent.futures
import datetime
import hmac
import html as html_mod
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AGENT_TOKEN = os.environ.get("NETVOLT_AGENT_TOKEN") or secrets.token_urlsafe(24)
ALLOWED_ORIGINS = set()
AGENT_PORT = 8765

OUI_MAP = {
    "00:00:0C": "Cisco Systems",
    "00:1B:63": "Apple, Inc.",
    "00:1C:42": "Parallels, Inc.",
    "00:1D:D8": "Microsoft Corporation",
    "00:1E:67": "Intel Corporate",
    "00:25:90": "Super Micro Computer",
    "00:50:56": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:15:5D": "Microsoft Hyper-V",
    "02:42:AC": "Docker Container",
    "08:00:27": "Oracle VirtualBox",
    "18:E8:29": "Ubiquiti Inc.",
    "24:5A:4C": "Ubiquiti Inc.",
    "52:54:00": "QEMU / KVM",
    "60:22:32": "Ubiquiti Inc.",
    "70:69:79": "Synology Incorporated",
    "00:11:32": "Synology Incorporated",
    "74:AC:B9": "Ubiquiti Inc.",
    "78:8A:20": "Ubiquiti Inc.",
    "80:2A:A8": "Ubiquiti Inc.",
    "B4:FB:E4": "Ubiquiti Inc.",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "D8:3A:DD": "Raspberry Pi Trading",
    "00:1E:C9": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "94:57:A5": "Hewlett Packard Enterprise",
    "F4:5C:89": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "CC:2D:E0": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "50:C7:BF": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "20:4E:7F": "Netgear",
    "A0:40:A0": "Netgear",
}

WELL_KNOWN_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    514: "syslog",
    636: "ldaps",
    1433: "mssql",
    3000: "http-alt",
    3306: "mysql",
    3389: "rdp",
    5000: "upnp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    9100: "jetdirect",
    27017: "mongodb",
}

HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8081, 8888, 9000}

SCANS = {}
SCANS_LOCK = threading.Lock()
SCAN_RETENTION_SECONDS = 3600
MAX_RETAINED_SCANS = 20
MAX_ACTIVE_AGENT_SCANS = 2
MAX_AGENT_PORTS = 2000


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def mask_community(val):
    s = (val or "").strip()
    if not s or s == "public":
        return s or "public"
    return "••••"


def cleanup_scans_locked(now_ts=None):
    if now_ts is None:
        now_ts = time.time()
    expired = [
        sid
        for sid, s in SCANS.items()
        if s.get("status") != "running"
        and s.get("finished_ts") is not None
        and (now_ts - s["finished_ts"]) > SCAN_RETENTION_SECONDS
    ]
    for sid in expired:
        SCANS.pop(sid, None)

    finished = [
        (sid, s.get("finished_ts") or 0)
        for sid, s in SCANS.items()
        if s.get("status") != "running"
    ]
    if len(finished) > MAX_RETAINED_SCANS:
        finished.sort(key=lambda item: item[1])
        for sid, _ in finished[: len(finished) - MAX_RETAINED_SCANS]:
            SCANS.pop(sid, None)


def lookup_vendor(mac):
    if not mac or mac in ("Unknown", "N/A"):
        return "N/A"
    norm = mac.strip().upper().replace("-", ":")
    prefix = norm[:8]
    if prefix in OUI_MAP:
        return OUI_MAP[prefix]
    if len(norm) > 1 and norm[1] in ("2", "6", "A", "E"):
        return "Locally Administered / Private MAC"
    return "N/A"


def get_primary_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_suggested_cidr(ip):
    if ip == "127.0.0.1":
        return "127.0.0.1"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return ip


def expand_targets(targets):
    ips = []
    seen = set()
    for raw in targets:
        t = raw.strip()
        if not t:
            continue
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses > 1024:
                raise ValueError(f"CIDR {t} exceeds 1024 host limit")
            hosts = list(net.hosts()) if net.prefixlen < 31 else list(net)
            for h in hosts:
                s = str(h)
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
        elif "-" in t:
            start_s, end_s = [x.strip() for x in t.split("-", 1)]
            start_ip = ipaddress.ip_address(start_s)
            if "." not in end_s and end_s.isdigit():
                octets = start_s.split(".")
                end_s = f"{octets[0]}.{octets[1]}.{octets[2]}.{end_s}"
            end_ip = ipaddress.ip_address(end_s)
            if int(end_ip) < int(start_ip):
                raise ValueError(f"Invalid range {t}")
            if int(end_ip) - int(start_ip) + 1 > 1024:
                raise ValueError(f"Range {t} exceeds 1024 host limit")
            for val in range(int(start_ip), int(end_ip) + 1):
                s = str(ipaddress.ip_address(val))
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
        else:
            try:
                ipaddress.ip_address(t)
                resolved = t
            except ValueError:
                resolved = socket.gethostbyname(t)
            if resolved not in seen:
                seen.add(resolved)
                ips.append(resolved)
    return ips


def parse_ports(ports_str):
    ports = set()
    for token in (ports_str or "").split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            a_str, b_str = token.split("-", 1)
            a, b = int(a_str), int(b_str)
            if a < 1 or b > 65535 or a > b or (b - a) > 1000:
                raise ValueError(f"Invalid or oversized port range: {token}")
            for p in range(a, b + 1):
                ports.add(p)
                if len(ports) > MAX_AGENT_PORTS:
                    raise ValueError(f"Total ports exceed {MAX_AGENT_PORTS} port limit")
        else:
            p = int(token)
            if 1 <= p <= 65535:
                ports.add(p)
                if len(ports) > MAX_AGENT_PORTS:
                    raise ValueError(f"Total ports exceed {MAX_AGENT_PORTS} port limit")
    return sorted(ports)


def ping_host(ip):
    sys_name = platform.system().lower()
    if sys_name == "windows":
        cmd = ["ping", "-n", "1", "-w", "700", ip]
    elif sys_name == "darwin":
        cmd = ["ping", "-c", "1", "-t", "1", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=2.5)
        if res.returncode == 0:
            m = re.search(r"time[=<]\\s*([\\d.]+)\\s*ms", res.stdout, re.IGNORECASE)
            latency = float(m.group(1)) if m else None
            return True, latency
    except Exception:
        pass
    return False, None


def reverse_dns(ip):
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


def probe_tcp_port(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=0.6) as sock:
            sock.settimeout(0.4)
            banner = ""
            if port in HTTP_PORTS:
                try:
                    sock.sendall(f"HEAD / HTTP/1.0\\r\\nHost: {ip}\\r\\nConnection: close\\r\\n\\r\\n".encode())
                    banner = sock.recv(512).decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass
            else:
                try:
                    banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass

            product = None
            if banner:
                if banner.startswith("HTTP/"):
                    m = re.search(r"^Server:\\s*(.+)$", banner, re.IGNORECASE | re.MULTILINE)
                    product = m.group(1).strip()[:64] if m else banner.splitlines()[0][:48]
                else:
                    product = banner.splitlines()[0][:64]

            return {
                "port": port,
                "protocol": "tcp",
                "name": WELL_KNOWN_PORTS.get(port, f"tcp-{port}"),
                "product": product,
                "banner": banner[:200] if banner else None,
            }
    except Exception:
        return None


def read_os_arp_table():
    arp = {}
    sys_name = platform.system().lower()
    if sys_name == "linux" and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[2] != "0x0":
                        mac = parts[3].upper()
                        if mac != "00:00:00:00:00:00":
                            arp[parts[0]] = mac
        except Exception:
            pass
    try:
        res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3)
        for line in res.stdout.splitlines():
            ip_m = re.search(r"(\\d+\\.\\d+\\.\\d+\\.\\d+)", line)
            mac_m = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
            if ip_m and mac_m:
                raw_mac = mac_m.group(0).replace("-", ":").upper()
                octets = [o.zfill(2) for o in raw_mac.split(":")]
                norm_mac = ":".join(octets)
                if norm_mac != "00:00:00:00:00:00" and norm_mac != "FF:FF:FF:FF:FF:FF":
                    arp[ip_m.group(1)] = norm_mac
    except Exception:
        pass
    return arp


# --- Pure Python SNMP v2c/v1 BER Query ---
def _ber_len(n):
    if n < 128:
        return bytes([n])
    b = []
    while n:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(b)] + b)


def _ber_tlv(tag, val):
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(v):
    if v == 0:
        return _ber_tlv(0x02, b"\\x00")
    b = []
    while v:
        b.insert(0, v & 0xFF)
        v >>= 8
    if b[0] & 0x80:
        b.insert(0, 0)
    return _ber_tlv(0x02, bytes(b))


def _ber_oid(oid_s):
    parts = [int(x) for x in oid_s.split(".")]
    out = [parts[0] * 40 + parts[1]]
    for val in parts[2:]:
        if val == 0:
            out.append(0)
        else:
            sub = []
            while val:
                sub.insert(0, val & 0x7F)
                val >>= 7
            for i in range(len(sub) - 1):
                sub[i] |= 0x80
            out.extend(sub)
    return _ber_tlv(0x06, bytes(out))


def _read_tlv(buf, off):
    if off >= len(buf):
        return None
    tag = buf[off]
    off += 1
    if off >= len(buf):
        return None
    ln = buf[off]
    off += 1
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(buf[off : off + nb], "big")
        off += nb
    return tag, buf[off : off + ln], off + ln


def _decode_oid(buf):
    parts = [buf[0] // 40, buf[0] % 40]
    i = 1
    while i < len(buf):
        val = 0
        while i < len(buf):
            b = buf[i]
            i += 1
            val = (val << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        parts.append(val)
    return ".".join(str(x) for x in parts)


def query_snmp(ip, community="public"):
    oids = [
        "1.3.6.1.2.1.1.1.0",
        "1.3.6.1.2.1.1.3.0",
        "1.3.6.1.2.1.1.5.0",
        "1.3.6.1.2.1.1.6.0",
    ]
    vbs = b"".join(_ber_tlv(0x30, _ber_oid(o) + _ber_tlv(0x05, b"")) for o in oids)
    vbl = _ber_tlv(0x30, vbs)
    pdu = _ber_tlv(0xA0, _ber_int(int(time.time() * 100) & 0x7FFF) + _ber_int(0) + _ber_int(0) + vbl)
    pkt = _ber_tlv(0x30, _ber_int(1) + _ber_tlv(0x04, community.encode()) + pdu)

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.8)
        sock.sendto(pkt, (ip, 161))
        data, _ = sock.recvfrom(4096)
        sock.close()
    except Exception:
        return None

    try:
        root = _read_tlv(data, 0)
        ver = _read_tlv(root[1], 0)
        comm = _read_tlv(root[1], ver[2])
        rpdu = _read_tlv(root[1], comm[2])
        if rpdu[0] != 0xA2:
            return None
        r1 = _read_tlv(rpdu[1], 0)
        r2 = _read_tlv(rpdu[1], r1[2])
        r3 = _read_tlv(rpdu[1], r2[2])
        rvbl = _read_tlv(rpdu[1], r3[2])
        off = 0
        vals = {}
        while off < len(rvbl[1]):
            vb = _read_tlv(rvbl[1], off)
            off = vb[2]
            o_node = _read_tlv(vb[1], 0)
            v_node = _read_tlv(vb[1], o_node[2])
            oid_s = _decode_oid(o_node[1])
            if v_node[0] == 0x04:
                vals[oid_s] = v_node[1].decode("utf-8", errors="ignore").strip()
            elif v_node[0] == 0x43:
                ticks = int.from_bytes(v_node[1], "big") // 100
                vals[oid_s] = f"{ticks // 86400}d {(ticks % 86400) // 3600:02d}:{(ticks % 3600) // 60:02d}:{ticks % 60:02d}"
        info = {}
        if vals.get("1.3.6.1.2.1.1.5.0"):
            info["sysName"] = vals["1.3.6.1.2.1.1.5.0"]
        if vals.get("1.3.6.1.2.1.1.1.0"):
            info["sysDescr"] = vals["1.3.6.1.2.1.1.1.0"]
        if vals.get("1.3.6.1.2.1.1.6.0"):
            info["sysLocation"] = vals["1.3.6.1.2.1.1.6.0"]
        if vals.get("1.3.6.1.2.1.1.3.0"):
            info["sysUpTime"] = vals["1.3.6.1.2.1.1.3.0"]
        return info or None
    except Exception:
        return None


def run_scan_job(scan_id, targets, methods, ports_str, snmp_community):
    with SCANS_LOCK:
        scan = SCANS[scan_id]

    try:
        ips = expand_targets(targets)
        ports = parse_ports(ports_str) if ("ports" in methods or "nmap" in methods) else []
    except Exception as exc:
        with SCANS_LOCK:
            scan["status"] = "failed"
            scan["finished_ts"] = time.time()
            scan["stage"] = str(exc)
            scan["logs"].append({"timestamp": now_iso(), "level": "error", "message": str(exc)})
            cleanup_scans_locked()
        return

    with SCANS_LOCK:
        scan["resolved_host_count"] = len(ips)
        scan["stage"] = f"Probing {len(ips)} host(s) from local LAN..."
        scan["logs"].append({
            "timestamp": now_iso(),
            "level": "info",
            "message": f"Local agent probing {len(ips)} IP(s) via {', '.join(methods)}"
        })

    discovered = {}
    lock = threading.Lock()

    def probe_one(ip):
        with SCANS_LOCK:
            if scan["status"] == "cancelled":
                return

        alive = False
        latency = None
        hostname = None
        open_ports = []
        snmp_info = None
        sources = []

        if "icmp" in methods:
            ok, lat = ping_host(ip)
            if ok:
                alive = True
                latency = lat
                sources.append("local-icmp")

        if "ports" in methods or "nmap" in methods:
            if ports:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(ports))) as ppool:
                    results = list(ppool.map(lambda p: probe_tcp_port(ip, p), ports))
                open_ports = sorted([r for r in results if r], key=lambda x: x["port"])
                if open_ports:
                    alive = True
                    sources.append("local-tcp")

        if "snmp" in methods:
            snmp_info = query_snmp(ip, snmp_community)
            if snmp_info:
                alive = True
                sources.append("local-snmp")

        if alive:
            resolved_name = reverse_dns(ip) or (snmp_info.get("sysName") if snmp_info else None) or ""
            hostname = resolved_name if resolved_name and resolved_name != ip else ""

        with lock:
            if alive:
                discovered[ip] = {
                    "ip": ip,
                    "hostname": hostname,
                    "mac": "N/A",
                    "vendor": "N/A",
                    "state": "up",
                    "latency_ms": latency,
                    "open_ports": open_ports,
                    "snmp": snmp_info,
                    "source": "+".join(sources) or "local-probe",
                    "last_seen": now_iso(),
                    "tags": [],
                    "notes": "",
                }

        with SCANS_LOCK:
            scan["hosts_scanned"] += 1
            scan["devices_found"] = len(discovered)
            scan["progress"] = min(95, max(5, int((scan["hosts_scanned"] / max(1, len(ips))) * 90)))
            scan["stage"] = f"Checked {scan['hosts_scanned']}/{len(ips)} hosts ({len(discovered)} responsive)"

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, max(1, len(ips)))) as pool:
        list(pool.map(probe_one, ips))

    arp_table = read_os_arp_table()
    local_ip = get_primary_local_ip()
    for ip, dev in discovered.items():
        mac = arp_table.get(ip)
        if mac:
            dev["mac"] = mac
            dev["vendor"] = lookup_vendor(mac)
            if ("scapy" in methods or "arp" in methods) and "local-arp" not in dev["source"]:
                dev["source"] += "+local-arp"

    if "scapy" in methods or "arp" in methods:
        ip_set = set(ips)
        for ip, mac in arp_table.items():
            if ip in ip_set and ip not in discovered:
                rev = reverse_dns(ip) or ""
                discovered[ip] = {
                    "ip": ip,
                    "hostname": rev if rev != ip else "",
                    "mac": mac,
                    "vendor": lookup_vendor(mac),
                    "state": "up",
                    "open_ports": [],
                    "source": "local-arp",
                    "last_seen": now_iso(),
                    "tags": [],
                    "notes": "",
                }

    device_list = sorted(discovered.values(), key=lambda d: ipaddress.ip_address(d["ip"]))

    with SCANS_LOCK:
        if scan["status"] != "cancelled":
            scan["status"] = "completed"
            scan["progress"] = 100
            scan["devices"] = device_list
            scan["devices_found"] = len(device_list)
            scan["completed_at"] = now_iso()
            scan["stage"] = f"Completed from {local_ip}: {len(device_list)} active device(s) discovered."
            scan["logs"].append({"timestamp": now_iso(), "level": "info", "message": scan["stage"]})
        scan["finished_ts"] = time.time()
        cleanup_scans_locked()


class AgentHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _is_valid_host(self):
        host = (self.headers.get("Host") or "").strip().lower()
        allowed_hosts = {
            f"127.0.0.1:{AGENT_PORT}",
            f"localhost:{AGENT_PORT}",
            f"[::1]:{AGENT_PORT}",
            "127.0.0.1",
            "localhost",
            "[::1]",
        }
        return host in allowed_hosts

    def _validated_origin(self):
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return None
        parsed = urllib.parse.urlparse(origin)
        norm = f"{parsed.scheme}://{parsed.netloc}".lower()
        if norm in ALLOWED_ORIGINS:
            return origin
        if parsed.scheme in ("http", "https") and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            return origin
        return "__INVALID__"

    def _send_cors(self, validated_origin=None):
        if validated_origin and validated_origin != "__INVALID__":
            self.send_header("Access-Control-Allow-Origin", validated_origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-NetVOLT-Token")
            self.send_header("Access-Control-Allow-Private-Network", "true")

    def _check_request_security(self, require_token=True):
        if not self._is_valid_host():
            self._json(403, {"error": "Invalid Host header"}, None)
            return False, None
        origin = self._validated_origin()
        if origin == "__INVALID__":
            self._json(403, {"error": "Origin not allowed. Restart agent with --allow-origin <url>."}, None)
            return False, None
        if require_token:
            auth_hdr = (self.headers.get("Authorization") or "").strip()
            token = ""
            if auth_hdr.startswith("Bearer "):
                token = auth_hdr[7:].strip()
            if not token:
                token = (self.headers.get("X-NetVOLT-Token") or "").strip()
            if not token or not hmac.compare_digest(token, AGENT_TOKEN):
                self._json(401, {"error": "Unauthorized: missing or invalid NetVOLT agent token."}, origin)
                return False, origin
        return True, origin

    def _json(self, code, payload, validated_origin=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self._send_cors(validated_origin)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if not self._is_valid_host():
            self.send_response(403)
            self.end_headers()
            return
        origin = self._validated_origin()
        if origin == "__INVALID__":
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(204)
        self._send_cors(origin)
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/" or parsed.path == "/index.html":
            ok, origin = self._check_request_security(require_token=False)
            if not ok:
                return
            local_ip = get_primary_local_ip()
            suggested = get_suggested_cidr(local_ip)
            token_js = json.dumps(AGENT_TOKEN)
            html = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<title>NetVOLT Local Agent</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #020617; color: #f1f5f9; margin: 0; padding: 32px; }}
  .card {{ max-width: 720px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 24px; }}
  h1 {{ margin: 0 0 8px; font-size: 20px; }}
  p {{ color: #94a3b8; font-size: 14px; line-height: 1.5; }}
  code, pre {{ font-family: ui-monospace, monospace; background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 10px 12px; font-size: 13px; color: #22d3ee; }}
  .row {{ display: flex; gap: 8px; margin-top: 16px; flex-wrap: wrap; }}
  input {{ flex: 1; min-width: 220px; background: #020617; border: 1px solid #334155; color: #f8fafc; border-radius: 8px; padding: 8px 12px; font-family: ui-monospace, monospace; font-size: 13px; }}
  button {{ background: #0891b2; color: #fff; border: 0; border-radius: 8px; padding: 8px 16px; font-size: 13px; font-weight: 600; cursor: pointer; }}
  button:hover {{ background: #06b6d4; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #1e293b; font-family: ui-monospace, monospace; }}
  th {{ color: #94a3b8; font-family: system-ui, sans-serif; font-size: 12px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>NetVOLT Local Agent is running</h1>
    <p>Local IP: <strong>{html_mod.escape(local_ip)}</strong> &middot; Suggested Subnet: <strong>{html_mod.escape(suggested)}</strong> &middot; Host: <strong>{html_mod.escape(socket.gethostname())}</strong></p>
    <p>Return to your NetVOLT web tab, paste your Agent Token, and run a local LAN scan. You can also run a quick local scan directly below:</p>
    <div class="row">
      <input id="target" value="{html_mod.escape(suggested, quote=True)}" placeholder="Enter target CIDR or IP" />
      <button onclick="runScan()">Scan Local Network</button>
      <button id="dlBtn" style="display:none;background:#1e293b" onclick="downloadJson()">Download scan.json</button>
    </div>
    <p id="status"></p>
    <table id="tbl" style="display:none">
      <thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th><th>Open Ports</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>
  <script>
    const AGENT_TOKEN = {token_js};
    let lastDevices = [];
    async function runScan() {{
      const target = document.getElementById('target').value.trim();
      const st = document.getElementById('status');
      const tbl = document.getElementById('tbl');
      const tbody = document.getElementById('tbody');
      const dl = document.getElementById('dlBtn');
      st.textContent = 'Starting scan...';
      dl.style.display = 'none';
      const res = await fetch('/scan', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json', 'X-NetVOLT-Token': AGENT_TOKEN }},
        body: JSON.stringify({{ targets: [target], methods: ['icmp', 'ports', 'snmp', 'arp'], ports: '22,80,443,161,3000,3389,5432,8080' }})
      }});
      const job = await res.json();
      if (!res.ok) {{
        st.textContent = job.error || 'Scan rejected';
        return;
      }}
      const poll = setInterval(async () => {{
        try {{
          const r = await fetch('/scan/' + encodeURIComponent(job.id), {{ headers: {{ 'X-NetVOLT-Token': AGENT_TOKEN }} }});
          const s = await r.json();
          if (!r.ok) {{
            clearInterval(poll);
            st.textContent = s.error || 'Polling failed';
            return;
          }}
          st.textContent = s.progress + '% - ' + s.stage;
          if (s.status !== 'running') {{
            clearInterval(poll);
            lastDevices = s.devices || [];
            tbl.style.display = lastDevices.length ? 'table' : 'none';
            dl.style.display = lastDevices.length ? 'inline-block' : 'none';
            tbody.replaceChildren();
            for (const d of lastDevices) {{
              const tr = document.createElement('tr');
              const portsText = (d.open_ports || []).map(p => p.port + '/' + p.name).join(', ');
              for (const val of [d.ip, d.hostname, d.mac, d.vendor, portsText]) {{
                const td = document.createElement('td');
                td.textContent = val == null ? '' : String(val);
                tr.appendChild(td);
              }}
              tbody.appendChild(tr);
            }}
          }}
        }} catch (err) {{
          clearInterval(poll);
          st.textContent = (err && err.message) ? err.message : 'Lost connection to agent';
        }}
      }}, 800);
    }}
    function downloadJson() {{
      const blob = new Blob([JSON.stringify({{ devices: lastDevices }}, null, 2)], {{ type: 'application/json' }});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'scan.json';
      a.click();
    }}
  </script>
</body>
</html>"""
            body = html.encode("utf-8")
            self.send_response(200)
            self._send_cors(origin)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        ok, origin = self._check_request_security(require_token=True)
        if not ok:
            return

        if parsed.path == "/health":
            local_ip = get_primary_local_ip()
            self._json(200, {
                "status": "ok",
                "local_ip": local_ip,
                "suggested_cidr": get_suggested_cidr(local_ip),
                "hostname": socket.gethostname(),
                "platform": platform.system(),
            }, origin)
            return

        if parsed.path.startswith("/scan/"):
            scan_id = parsed.path.split("/scan/", 1)[1]
            with SCANS_LOCK:
                cleanup_scans_locked()
                scan = SCANS.get(scan_id)
                snapshot = dict(scan) if scan else None
            if not snapshot:
                self._json(404, {"error": "Scan not found"}, origin)
            else:
                snapshot.pop("finished_ts", None)
                self._json(200, snapshot, origin)
            return

        self._json(404, {"error": "Not found"}, origin)

    def do_POST(self):
        ok, origin = self._check_request_security(require_token=True)
        if not ok:
            return
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 1_048_576:
            self._json(413, {"error": "Payload too large"}, origin)
            return
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._json(400, {"error": "Invalid JSON"}, origin)
            return

        if parsed.path == "/scan":
            targets = body.get("targets") or []
            methods = body.get("methods") or ["icmp", "ports"]
            ports = body.get("ports") or "22,80,443,161,3000,3389,5432,8080"
            snmp_comm = str(body.get("snmp_community") or "public")
            if not targets:
                self._json(400, {"error": "No targets specified"}, origin)
                return

            scan_id = f"local-{int(time.time() * 1000)}-{secrets.token_hex(2)}"
            with SCANS_LOCK:
                cleanup_scans_locked()
                active_count = sum(1 for s in SCANS.values() if s.get("status") == "running")
                if active_count >= MAX_ACTIVE_AGENT_SCANS:
                    self._json(429, {"error": f"Maximum {MAX_ACTIVE_AGENT_SCANS} concurrent local agent scans reached."}, origin)
                    return
                SCANS[scan_id] = {
                    "id": scan_id,
                    "targets": targets,
                    "resolved_host_count": 0,
                    "methods": methods,
                    "ports": ports,
                    "snmp_community": mask_community(snmp_comm),
                    "status": "running",
                    "progress": 2,
                    "stage": "Starting local LAN scan...",
                    "devices_found": 0,
                    "hosts_scanned": 0,
                    "devices": [],
                    "logs": [],
                    "created_at": now_iso(),
                }
                initial_snapshot = dict(SCANS[scan_id])

            t = threading.Thread(
                target=run_scan_job,
                args=(scan_id, targets, methods, ports, snmp_comm),
                daemon=True,
            )
            t.start()
            self._json(202, initial_snapshot, origin)
            return

        if parsed.path.endswith("/cancel") and parsed.path.startswith("/scan/"):
            scan_id = parsed.path[len("/scan/"):-len("/cancel")]
            with SCANS_LOCK:
                if scan_id in SCANS:
                    SCANS[scan_id]["status"] = "cancelled"
                    SCANS[scan_id]["finished_ts"] = time.time()
                    SCANS[scan_id]["stage"] = "Cancelled by operator"
                    cleanup_scans_locked()
                    self._json(200, {"success": True}, origin)
                    return
            self._json(404, {"error": "Scan not found"}, origin)
            return

        self._json(404, {"error": "Not found"}, origin)


def main():
    global AGENT_PORT
    parser = argparse.ArgumentParser(description="NetVOLT Local LAN Scanner Agent")
    parser.add_argument("--port", type=int, default=8765, help="Loopback HTTP port (default: 8765)")
    parser.add_argument("--allow-origin", action="append", default=[], help="Explicit NetVOLT UI origin URL to allow via CORS (e.g. https://...)")
    parser.add_argument("--scan", type=str, help="Run a one-off CLI scan (e.g. 10.10.102.0/24) and exit")
    parser.add_argument("--ports", type=str, default="22,80,443,161,3000,3389,5432,8080")
    parser.add_argument("--out", type=str, help="Write CLI scan devices JSON to file")
    args = parser.parse_args()
    AGENT_PORT = args.port

    for orig in args.allow_origin:
        p = urllib.parse.urlparse(orig.strip())
        if p.scheme in ("http", "https") and p.netloc:
            ALLOWED_ORIGINS.add(f"{p.scheme}://{p.netloc}".lower())
    env_origin = os.environ.get("NETVOLT_AGENT_ALLOW_ORIGIN", "").strip()
    if env_origin:
        for orig in env_origin.split(","):
            p = urllib.parse.urlparse(orig.strip())
            if p.scheme in ("http", "https") and p.netloc:
                ALLOWED_ORIGINS.add(f"{p.scheme}://{p.netloc}".lower())

    local_ip = get_primary_local_ip()
    suggested = get_suggested_cidr(local_ip)

    if args.scan:
        scan_id = "cli-scan"
        SCANS[scan_id] = {
            "id": scan_id,
            "targets": [args.scan],
            "resolved_host_count": 0,
            "methods": ["icmp", "ports", "snmp", "arp"],
            "ports": args.ports,
            "snmp_community": "public",
            "status": "running",
            "progress": 0,
            "stage": "Starting...",
            "devices_found": 0,
            "hosts_scanned": 0,
            "devices": [],
            "logs": [],
            "created_at": now_iso(),
        }
        print(f"Scanning {args.scan} from {local_ip}...")
        run_scan_job(scan_id, [args.scan], ["icmp", "ports", "snmp", "arp"], args.ports, "public")
        devs = SCANS[scan_id].get("devices", [])
        print(f"Discovered {len(devs)} device(s).")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump({"devices": devs}, f, indent=2)
            print(f"Saved results to {args.out}")
        else:
            print(json.dumps(devs, indent=2))
        return

    server = ThreadingHTTPServer(("127.0.0.1", args.port), AgentHandler)
    print(f"NetVOLT Local Agent listening on http://127.0.0.1:{args.port}")
    print(f"Detected Local IP: {local_ip} (Suggested LAN subnet: {suggested})")
    print(f"Agent Auth Token (paste into NetVOLT UI): {AGENT_TOKEN}")
    if ALLOWED_ORIGINS:
        print(f"Allowed UI Origins: {', '.join(sorted(ALLOWED_ORIGINS))}")
    else:
        print("Allowed UI Origins: localhost / 127.0.0.1 only (pass --allow-origin <NetVOLT URL> for remote web UI)")
    print("Keep this terminal open and select 'Local Agent' in the NetVOLT web UI.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\\nStopping NetVOLT Local Agent.")
        server.shutdown()


if __name__ == "__main__":
    main()
`;
