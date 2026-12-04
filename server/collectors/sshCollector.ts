import { Client } from "ssh2";
import {
  AssetInterface,
  CredentialProfileSecret,
  EndpointArtifact,
  EndpointConnection,
  HardwareComponent,
  IpRouteEntry,
  SoftwareItem,
  VlanDefinition,
} from "../types/domain.js";
import { computeCidr, isValidIPv4, prefixLenToNetmask } from "../ipRange.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../security/inputSanitizer.js";

export interface EndpointAuditResult {
  success: boolean;
  error?: string;
  sshHostKey?: string;
  sshHostKeyStatus?: "first_seen" | "verified" | "mismatch";
  osFamily?: string;
  osVersion?: string;
  kernelVersion?: string;
  architecture?: string;
  firmwareVersion?: string;
  domainWorkgroup?: string;
  uptime?: string;
  hostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>;
  software: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">>;
  connections?: Array<Omit<EndpointConnection, "id" | "asset_id" | "last_seen">>;
  artifacts?: Array<Omit<EndpointArtifact, "id" | "asset_id" | "last_seen">>;
  interfaces?: Array<Omit<AssetInterface, "id" | "asset_id" | "last_seen">>;
  ipRoutes?: Array<Omit<IpRouteEntry, "id" | "asset_id" | "stale" | "last_seen">>;
  arpTable?: Array<{ ip_address: string; mac_address: string; interface_name: string }>;
  vlans?: Array<Omit<VlanDefinition, "id" | "asset_id" | "last_seen">>;
}

const LINUX_AUDIT_CMD = [
  "echo '===HOSTNAME==='; hostname -f 2>/dev/null || hostname 2>/dev/null || true",
  "echo '===OS==='; cat /etc/os-release 2>/dev/null | grep -E '^(NAME|PRETTY_NAME|VERSION_ID)=' || uname -a",
  "echo '===KERNEL==='; uname -r 2>/dev/null || true; uname -m 2>/dev/null || true; (uptime -p 2>/dev/null || uptime 2>/dev/null || true)",
  "echo '===DMI==='; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name /sys/class/dmi/id/product_serial /sys/class/dmi/id/bios_version /sys/class/dmi/id/board_vendor /sys/class/dmi/id/board_name 2>/dev/null || true",
  "echo '===CPU==='; grep -m1 'model name' /proc/cpuinfo 2>/dev/null || sysctl -n machdep.cpu.brand_string 2>/dev/null || true; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || true",
  "echo '===MEM==='; free -b 2>/dev/null | awk '/^Mem:/{print $2}' || sysctl -n hw.memsize 2>/dev/null || true",
  "echo '===DISK==='; df -B1 -P -x tmpfs -x devtmpfs 2>/dev/null | tail -n +2 || true",
  "echo '===NIC==='; for d in /sys/class/net/*; do n=$(basename \"$d\"); [ \"$n\" = \"lo\" ] && continue; m=$(basename \"$(readlink $d/master 2>/dev/null)\" 2>/dev/null); echo \"$n|$(cat $d/address 2>/dev/null)|$(cat $d/operstate 2>/dev/null)|$(cat $d/speed 2>/dev/null)|$(cat $d/ifindex 2>/dev/null)|$(cat $d/mtu 2>/dev/null)|$(cat $d/duplex 2>/dev/null)|$(cat $d/carrier 2>/dev/null)|$(cat $d/statistics/rx_errors 2>/dev/null)|$(cat $d/statistics/tx_errors 2>/dev/null)|$(cat $d/statistics/rx_dropped 2>/dev/null)|$(cat $d/statistics/tx_dropped 2>/dev/null)|$(cat $d/statistics/rx_bytes 2>/dev/null)|$(cat $d/statistics/tx_bytes 2>/dev/null)|$m\"; done 2>/dev/null || true",
  "echo '===IP4==='; ip -o -4 addr show 2>/dev/null || true",
  "echo '===ROUTE==='; ip -4 route show 2>/dev/null || netstat -rn 2>/dev/null || true",
  "echo '===NEIGH==='; ip -4 neigh show 2>/dev/null || arp -an 2>/dev/null || true",
  "echo '===VLAN==='; (bridge vlan show 2>/dev/null || cat /proc/net/vlan/config 2>/dev/null || true) | head -n 120",
  "echo '===PKG==='; (dpkg-query -W -f='${Package}\\t${Version}\\t${Maintainer}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n' 2>/dev/null || apk info -v 2>/dev/null || true) | head -n 400",
  "echo '===SVC==='; systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}' | head -n 100 || true",
  "echo '===SOCKETS==='; (ss -tunapH 2>/dev/null || ss -tunap 2>/dev/null | tail -n +2 || netstat -tunap 2>/dev/null | tail -n +3 || true) | head -n 150",
  "echo '===TIMERS==='; (systemctl list-timers --all --no-pager --no-legend 2>/dev/null | head -n 40; for f in /etc/cron.d/* /etc/cron.daily/* /etc/cron.hourly/*; do [ -e \"$f\" ] && echo \"CRON|$f\"; done 2>/dev/null) || true",
  "echo '===GHOST==='; for rt in python3 python java node go ruby php docker podman; do p=$(command -v $rt 2>/dev/null); if [ -n \"$p\" ]; then v=$($rt --version 2>&1 | head -n 1); [ -z \"$v\" ] && v=$($rt -version 2>&1 | head -n 1); [ -z \"$v\" ] && v=$($rt version 2>&1 | head -n 1); echo \"RT|$rt|$p|$v\"; fi; done; ps -eo pid,comm,args 2>/dev/null | awk '$3 ~ /^\\/(opt|tmp|home|var\\/tmp|srv)\\//{print \"PROC|\" $1 \"|\" $2 \"|\" $3}' | head -n 40; find /opt /usr/local/bin /srv -maxdepth 2 -type f -executable 2>/dev/null | head -n 50 | while read -r bin; do echo \"BIN|$bin\"; done || true",
].join("; ");

function splitAddrPort(endpoint: string): { ip: string; port: number | null } {
  const cleaned = endpoint.trim();
  if (!cleaned || cleaned === "*" || cleaned === "*:*") return { ip: "", port: null };
  // IPv6 bracket format [::1]:443
  const bracketMatch = cleaned.match(/^\[([^\]]+)\]:(\d+|\*)$/);
  if (bracketMatch) {
    return {
      ip: bracketMatch[1],
      port: bracketMatch[2] === "*" ? null : Number(bracketMatch[2]),
    };
  }
  const lastColon = cleaned.lastIndexOf(":");
  if (lastColon > 0) {
    const hostPart = cleaned.slice(0, lastColon).replace(/^::ffff:/, "");
    const portPart = cleaned.slice(lastColon + 1);
    const portNum = portPart === "*" ? null : Number(portPart);
    return {
      ip: hostPart === "*" ? "0.0.0.0" : hostPart,
      port: Number.isFinite(portNum) ? portNum : null,
    };
  }
  return { ip: cleaned, port: null };
}

function parseSocketLines(rawSockets: string): Array<Omit<EndpointConnection, "id" | "asset_id" | "last_seen">> {
  const results: Array<Omit<EndpointConnection, "id" | "asset_id" | "last_seen">> = [];
  for (const rawLine of rawSockets.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("Netid") || line.startsWith("Proto")) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;

    const protoRaw = cols[0].toLowerCase();
    const protocol: "tcp" | "udp" = protoRaw.startsWith("udp") ? "udp" : "tcp";

    // Detect `ss` vs `netstat` format
    let state = "OTHER";
    let localStr = "";
    let remoteStr = "";
    let procChunk = "";

    if (cols[1] && /^(LISTEN|ESTAB|ESTABLISHED|UNCONN|TIME-WAIT|SYN-|CLOSE)/i.test(cols[1])) {
      // ss -tunapH: Netid State Recv-Q Send-Q Local Remote Process
      state = cols[1].toUpperCase().startsWith("ESTAB")
        ? "ESTABLISHED"
        : cols[1].toUpperCase() === "UNCONN"
        ? "LISTEN"
        : cols[1].toUpperCase();
      localStr = cols[4] || "";
      remoteStr = cols[5] || "";
      procChunk = cols.slice(6).join(" ");
    } else if (cols.length >= 6) {
      // netstat -tunap: Proto Recv-Q Send-Q Local Foreign State PID/Program
      localStr = cols[3] || "";
      remoteStr = cols[4] || "";
      const maybeState = (cols[5] || "").toUpperCase();
      state = maybeState.startsWith("ESTAB") ? "ESTABLISHED" : maybeState || "ESTABLISHED";
      procChunk = cols.slice(6).join(" ");
    } else {
      continue;
    }

    const local = splitAddrPort(localStr);
    const remote = splitAddrPort(remoteStr);
    if (!local.port && !remote.port) continue;

    let processName = "";
    let pid: number | null = null;
    const ssProc = procChunk.match(/\("([^"]+)",pid=(\d+)/);
    if (ssProc) {
      processName = sanitizeNetworkText(ssProc[1], 128);
      pid = Number(ssProc[2]) || null;
    } else {
      const nsProc = procChunk.match(/(\d+)\/([^\s]+)/);
      if (nsProc) {
        pid = Number(nsProc[1]) || null;
        processName = sanitizeNetworkText(nsProc[2], 128);
      }
    }

    results.push({
      protocol,
      state,
      local_ip: sanitizeNetworkText(local.ip, 64),
      local_port: local.port ?? 0,
      remote_ip: sanitizeNetworkText(remote.ip === "0.0.0.0" || remote.ip === "::" ? "" : remote.ip, 64),
      remote_port: remote.port,
      pid,
      process_name: processName,
      process_path: "",
    });
  }
  return results;
}

export function parseSshAuditOutput(raw: string, hostKey?: string): EndpointAuditResult {
  const sections: Record<string, string> = {};
  const markers = [
    "HOSTNAME",
    "OS",
    "KERNEL",
    "DMI",
    "CPU",
    "MEM",
    "DISK",
    "NIC",
    "IP4",
    "ROUTE",
    "NEIGH",
    "VLAN",
    "PKG",
    "SVC",
    "SOCKETS",
    "TIMERS",
    "GHOST",
  ];
  for (let i = 0; i < markers.length; i++) {
    const cur = `===${markers[i]}===`;
    const start = raw.indexOf(cur);
    if (start === -1) continue;
    let end = raw.length;
    for (let j = i + 1; j < markers.length; j++) {
      const nxt = raw.indexOf(`===${markers[j]}===`, start);
      if (nxt !== -1) {
        end = nxt;
        break;
      }
    }
    sections[markers[i]] = raw.slice(start + cur.length, end).trim();
  }

  const hostnameRaw = sections.HOSTNAME
    ? sanitizeNetworkText(sections.HOSTNAME.split(/\r?\n/)[0], 128)
    : undefined;
  const hostname = hostnameRaw ? hostnameRaw.split(".")[0] : undefined;
  const domainWorkgroup =
    hostnameRaw && hostnameRaw.includes(".")
      ? sanitizeNetworkText(hostnameRaw.slice(hostnameRaw.indexOf(".") + 1), 128)
      : undefined;

  let osVersion = "";
  let osFamily = "Linux";
  if (sections.OS) {
    const pretty = sections.OS.match(/PRETTY_NAME="([^"]+)"/);
    if (pretty) {
      osVersion = sanitizeNetworkText(pretty[1], 128);
    } else {
      osVersion = sanitizeNetworkText(sections.OS.split(/\r?\n/)[0], 128);
    }
    if (osVersion.toLowerCase().includes("darwin")) osFamily = "macOS";
    else if (osVersion.toLowerCase().includes("freebsd")) osFamily = "FreeBSD";
  }

  const kernelLines = (sections.KERNEL || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const kernelVersion = kernelLines[0] ? sanitizeNetworkText(kernelLines[0], 128) : undefined;
  const architecture = kernelLines[1] ? sanitizeNetworkText(kernelLines[1], 64) : undefined;
  const uptime = kernelLines[2] ? sanitizeNetworkText(kernelLines[2], 128) : undefined;

  const dmiLines = (sections.DMI || "").split(/\r?\n/).map((l) => l.trim());
  const manufacturer = dmiLines[0] ? sanitizeNetworkText(dmiLines[0], 128) : undefined;
  const model = dmiLines[1] ? sanitizeNetworkText(dmiLines[1], 128) : undefined;
  const serialNumber = dmiLines[2] ? sanitizeNetworkText(dmiLines[2], 128) : undefined;
  const biosVersion = dmiLines[3] ? sanitizeNetworkText(dmiLines[3], 128) : undefined;
  const boardVendor = dmiLines[4] ? sanitizeNetworkText(dmiLines[4], 128) : undefined;
  const boardName = dmiLines[5] ? sanitizeNetworkText(dmiLines[5], 128) : undefined;

  const hardware: EndpointAuditResult["hardware"] = [];

  if (biosVersion) {
    hardware.push({
      component_type: "bios",
      name: `System BIOS ${biosVersion}`,
      manufacturer: manufacturer || "",
      model: model || "",
      serial_number: serialNumber || "",
      capacity_bytes: null,
      details: { version: biosVersion },
    });
  }

  if (boardName || boardVendor) {
    hardware.push({
      component_type: "chassis",
      name: boardName || "System Baseboard",
      manufacturer: boardVendor || manufacturer || "",
      model: boardName || "",
      serial_number: serialNumber || "",
      capacity_bytes: null,
      details: { architecture: architecture || null },
    });
  }

  if (sections.CPU) {
    const lines = sections.CPU.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const cpuModelLine = lines[0]?.replace(/^model name\s*:\s*/i, "") || "Processor";
    const cores = Number(lines[1]) || null;
    hardware.push({
      component_type: "cpu",
      name: sanitizeNetworkText(cpuModelLine, 128),
      manufacturer: "",
      model: sanitizeNetworkText(cpuModelLine, 128),
      serial_number: "",
      capacity_bytes: null,
      details: { cores, architecture: architecture || null },
    });
  }

  const memBytes = Number((sections.MEM || "").trim());
  if (Number.isFinite(memBytes) && memBytes > 0) {
    hardware.push({
      component_type: "memory",
      name: `System RAM (${(memBytes / 1024 ** 3).toFixed(1)} GB)`,
      manufacturer: "",
      model: "Physical Memory",
      serial_number: "",
      capacity_bytes: memBytes,
      details: {},
    });
  }

  if (sections.DISK) {
    for (const line of sections.DISK.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 6) {
        const sizeBytes = Number(parts[1]);
        const usedBytes = Number(parts[2]);
        const availBytes = Number(parts[3]);
        const mount = parts[5];
        if (Number.isFinite(sizeBytes) && sizeBytes > 0) {
          hardware.push({
            component_type: "disk",
            name: `${parts[0]} (${mount})`,
            manufacturer: "",
            model: mount,
            serial_number: "",
            capacity_bytes: sizeBytes,
            details: {
              mount,
              used_bytes: Number.isFinite(usedBytes) ? usedBytes : null,
              free_bytes: Number.isFinite(availBytes) ? availBytes : null,
            },
          });
        }
      }
    }
  }

  // Parse IPv4 addresses per interface from `ip -o -4 addr show`
  const ip4ByIf = new Map<string, { ip: string; prefixLen: number; mask: string; cidr: string }>();
  if (sections.IP4) {
    for (const line of sections.IP4.split(/\r?\n/)) {
      const m = line.match(/^\d+:\s+([^\s@]+)(?:@[^\s]+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})/);
      if (m) {
        const ifName = m[1].trim();
        const ip = m[2];
        const prefix = Number(m[3]);
        if (isValidIPv4(ip) && prefix >= 0 && prefix <= 32) {
          const cidr = computeCidr(ip, prefix) || `${ip}/${prefix}`;
          ip4ByIf.set(ifName, {
            ip,
            prefixLen: prefix,
            mask: prefixLenToNetmask(prefix),
            cidr,
          });
        }
      }
    }
  }

  // Parse VLANs from `bridge vlan show` or `/proc/net/vlan/config`
  const ifTaggedVlans = new Map<string, Set<number>>();
  const ifPvid = new Map<string, number>();
  const vlanPorts = new Map<number, { tagged: Set<string>; untagged: Set<string> }>();
  if (sections.VLAN) {
    let currentBridgePort = "";
    for (const rawLine of sections.VLAN.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("port") || line.startsWith("VLAN Dev name")) continue;
      const procMatch = line.match(/^([^\s|]+)\s*\|\s*(\d+)\s*\|\s*([^\s|]+)/);
      if (procMatch) {
        const vid = Number(procMatch[2]);
        const parentDev = procMatch[3].trim();
        if (vid >= 1 && vid <= 4094) {
          if (!ifTaggedVlans.has(parentDev)) ifTaggedVlans.set(parentDev, new Set());
          ifTaggedVlans.get(parentDev)!.add(vid);
          if (!vlanPorts.has(vid)) vlanPorts.set(vid, { tagged: new Set(), untagged: new Set() });
          vlanPorts.get(vid)!.tagged.add(parentDev);
        }
        continue;
      }
      // `bridge vlan show` lines
      const tokens = line.split(/\s+/);
      let vidToken = "";
      if (/^\d+(-\d+)?$/.test(tokens[0])) {
        vidToken = tokens[0];
      } else if (tokens.length >= 2 && /^\d+(-\d+)?$/.test(tokens[1])) {
        currentBridgePort = tokens[0];
        vidToken = tokens[1];
      }
      if (currentBridgePort && vidToken) {
        const [startStr, endStr] = vidToken.split("-");
        const start = Number(startStr);
        const end = Number(endStr || startStr);
        const isPvid = /\bPVID\b/i.test(line);
        const isUntagged = /\bEgress Untagged\b/i.test(line);
        for (let v = start; v <= Math.min(end, start + 128); v++) {
          if (v < 1 || v > 4094) continue;
          if (!vlanPorts.has(v)) vlanPorts.set(v, { tagged: new Set(), untagged: new Set() });
          if (isPvid) ifPvid.set(currentBridgePort, v);
          if (isUntagged) {
            vlanPorts.get(v)!.untagged.add(currentBridgePort);
          } else {
            vlanPorts.get(v)!.tagged.add(currentBridgePort);
            if (!ifTaggedVlans.has(currentBridgePort)) ifTaggedVlans.set(currentBridgePort, new Set());
            ifTaggedVlans.get(currentBridgePort)!.add(v);
          }
        }
      }
    }
  }

  const interfaces: NonNullable<EndpointAuditResult["interfaces"]> = [];
  if (sections.NIC) {
    let fallbackIdx = 1;
    for (const line of sections.NIC.split(/\r?\n/)) {
      const cols = line.split("|").map((s) => s.trim());
      const [
        ifName,
        ifMac,
        ifState,
        ifSpeed,
        ifIndexStr,
        mtuStr,
        duplexStr,
        carrierStr,
        rxErrStr,
        txErrStr,
        rxDropStr,
        txDropStr,
        rxBytesStr,
        txBytesStr,
        masterStr,
      ] = cols;
      if (!ifName) continue;
      const speedNum = Number(ifSpeed);
      const cleanSpeed = Number.isFinite(speedNum) && speedNum > 0 ? speedNum : null;
      const operNorm =
        ifState?.toLowerCase() === "up"
          ? "up"
          : ifState?.toLowerCase() === "down"
          ? "down"
          : carrierStr === "1"
          ? "up"
          : "unknown";
      const ipInfo = ip4ByIf.get(ifName);
      const ifIdxNum = Number(ifIndexStr);
      const mtuNum = Number(mtuStr);
      const tagged = Array.from(ifTaggedVlans.get(ifName) || []).sort((a, b) => a - b);

      hardware.push({
        component_type: "nic",
        name: sanitizeNetworkText(ifName, 64),
        manufacturer: "",
        model: ifState || "interface",
        serial_number: sanitizeNetworkText(ifMac || "", 32),
        capacity_bytes: null,
        details: {
          mac: ifMac || null,
          oper_state: ifState || null,
          speed_mbps: cleanSpeed,
          mtu: Number.isFinite(mtuNum) && mtuNum > 0 ? mtuNum : null,
          duplex: duplexStr || null,
        },
      });

      interfaces.push({
        if_index: Number.isFinite(ifIdxNum) && ifIdxNum > 0 ? ifIdxNum : fallbackIdx++,
        name: sanitizeNetworkText(ifName, 64),
        description: ipInfo ? `${ipInfo.cidr}` : sanitizeNetworkText(ifState || "", 128),
        mac: ifMac ? normalizeMacAddress(ifMac) : "",
        speed_mbps: cleanSpeed,
        admin_status: operNorm === "up" ? "up" : "unknown",
        oper_status: operNorm,
        vlan_id: ifPvid.get(ifName) ?? null,
        duplex: sanitizeNetworkText(duplexStr || "", 32),
        ip_address: ipInfo?.ip || "",
        subnet_mask: ipInfo?.mask || "",
        cidr: ipInfo?.cidr || "",
        is_uplink: Boolean(masterStr || tagged.length > 0),
        if_type: masterStr ? "lag-member" : "ethernetCsmacd",
        mtu: Number.isFinite(mtuNum) && mtuNum > 0 ? mtuNum : null,
        media_type: cleanSpeed && cleanSpeed >= 10000 ? "10G+ NIC" : "Ethernet",
        in_errors: Number(rxErrStr) || 0,
        out_errors: Number(txErrStr) || 0,
        in_discards: Number(rxDropStr) || 0,
        out_discards: Number(txDropStr) || 0,
        in_octets: Number(rxBytesStr) || 0,
        out_octets: Number(txBytesStr) || 0,
        lag_group: sanitizeNetworkText(masterStr || "", 64),
        tagged_vlans: tagged,
      });
    }
  }

  // Parse L3 routes from `ip -4 route show` or `netstat -rn`
  const ipRoutes: NonNullable<EndpointAuditResult["ipRoutes"]> = [];
  if (sections.ROUTE) {
    for (const rawLine of sections.ROUTE.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("Kernel") || line.startsWith("Destination")) continue;
      if (line.startsWith("default ") || /^\d+\.\d+\.\d+\.\d+/.test(line)) {
        const tokens = line.split(/\s+/);
        let destination = "";
        let prefixLen = 32;
        if (tokens[0] === "default") {
          destination = "0.0.0.0";
          prefixLen = 0;
        } else if (tokens[0].includes("/")) {
          const [d, p] = tokens[0].split("/");
          destination = d;
          prefixLen = Number(p);
        } else if (isValidIPv4(tokens[0]) && isValidIPv4(tokens[2] || "")) {
          // netstat -rn format: Dest Gateway Genmask Flags ... Iface
          destination = tokens[0];
          const computed = computeCidr(destination, tokens[2]);
          prefixLen = computed ? Number(computed.split("/")[1]) : 24;
          const gw = tokens[1] === "0.0.0.0" || tokens[1] === "*" ? "" : tokens[1];
          const iface = tokens[tokens.length - 1] || "";
          ipRoutes.push({
            destination,
            prefix_len: prefixLen,
            cidr: `${destination}/${prefixLen}`,
            next_hop: gw,
            interface_name: sanitizeNetworkText(iface, 64),
            protocol: gw ? "static" : "local",
            metric: 0,
          });
          continue;
        } else if (isValidIPv4(tokens[0])) {
          destination = tokens[0];
          prefixLen = 32;
        } else {
          continue;
        }

        const viaIdx = tokens.indexOf("via");
        const devIdx = tokens.indexOf("dev");
        const protoIdx = tokens.indexOf("proto");
        const metricIdx = tokens.indexOf("metric");
        const nextHop = viaIdx !== -1 && isValidIPv4(tokens[viaIdx + 1] || "") ? tokens[viaIdx + 1] : "";
        const ifName = devIdx !== -1 ? tokens[devIdx + 1] || "" : "";
        const proto = protoIdx !== -1 ? tokens[protoIdx + 1] || "" : nextHop ? "static" : "connected";
        const metric = metricIdx !== -1 ? Number(tokens[metricIdx + 1]) || 0 : 0;

        ipRoutes.push({
          destination,
          prefix_len: Number.isFinite(prefixLen) ? prefixLen : 24,
          cidr: `${destination}/${Number.isFinite(prefixLen) ? prefixLen : 24}`,
          next_hop: nextHop,
          interface_name: sanitizeNetworkText(ifName, 64),
          protocol: sanitizeNetworkText(proto, 32),
          metric,
        });
      }
    }
  }

  // Parse L3/L2 ARP neighbors from `ip -4 neigh show` or `arp -an`
  const arpTable: NonNullable<EndpointAuditResult["arpTable"]> = [];
  if (sections.NEIGH) {
    for (const rawLine of sections.NEIGH.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const ipMatch = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
      const macMatch = line.match(/\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b/);
      const devMatch = line.match(/\bdev\s+([^\s]+)/);
      if (ipMatch && macMatch && isValidIPv4(ipMatch[1])) {
        arpTable.push({
          ip_address: ipMatch[1],
          mac_address: normalizeMacAddress(macMatch[1]),
          interface_name: sanitizeNetworkText(devMatch ? devMatch[1] : "", 64),
        });
      }
    }
  }

  const vlans: NonNullable<EndpointAuditResult["vlans"]> = [];
  for (const [vid, sets] of vlanPorts.entries()) {
    vlans.push({
      vlan_id: vid,
      name: `VLAN ${vid}`,
      status: "active",
      tagged_ports: Array.from(sets.tagged),
      untagged_ports: Array.from(sets.untagged),
    });
  }

  const software: EndpointAuditResult["software"] = [];
  if (sections.PKG) {
    for (const line of sections.PKG.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const cols = trimmed.split("\t");
      if (cols.length >= 2) {
        software.push({
          name: sanitizeNetworkText(cols[0], 180),
          version: sanitizeNetworkText(cols[1], 128),
          publisher: sanitizeNetworkText(cols[2] || "", 128),
          install_date: "",
          source_type: "package",
        });
      } else {
        const apkMatch = trimmed.match(/^(.+?)-(\d[\w.\-~]*)$/);
        software.push({
          name: sanitizeNetworkText(apkMatch ? apkMatch[1] : trimmed, 180),
          version: apkMatch ? sanitizeNetworkText(apkMatch[2], 128) : "",
          publisher: "",
          install_date: "",
          source_type: "package",
        });
      }
    }
  }

  if (sections.SVC) {
    for (const line of sections.SVC.split(/\r?\n/)) {
      const svc = sanitizeNetworkText(line, 128);
      if (svc) {
        software.push({
          name: svc,
          version: "running",
          publisher: "systemd",
          install_date: "",
          source_type: "service",
        });
      }
    }
  }

  const connections = sections.SOCKETS ? parseSocketLines(sections.SOCKETS) : [];

  const pkgNamesLower = software.map((s) => s.name.toLowerCase());
  const artifacts: NonNullable<EndpointAuditResult["artifacts"]> = [];

  if (sections.TIMERS) {
    for (const rawLine of sections.TIMERS.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith("CRON|")) {
        const cronPath = line.slice(5).trim();
        const cronName = cronPath.split("/").pop() || cronPath;
        artifacts.push({
          artifact_kind: "scheduled_task",
          name: sanitizeNetworkText(cronName, 180),
          version: "",
          path: sanitizeNetworkText(cronPath, 320),
          publisher: "cron",
          trigger_schedule: cronPath.includes("daily")
            ? "daily"
            : cronPath.includes("hourly")
            ? "hourly"
            : "cron.d",
          is_unmanaged: !cronPath.startsWith("/etc/cron."),
          details: {},
        });
      } else {
        // systemctl list-timers line usually ends with `<UNIT>.timer <ACTIVATES>.service`
        const tokens = line.split(/\s+/);
        const timerUnit = tokens.find((t) => t.endsWith(".timer"));
        if (timerUnit) {
          artifacts.push({
            artifact_kind: "systemd_timer",
            name: sanitizeNetworkText(timerUnit, 180),
            version: "",
            path: `/etc/systemd/system/${sanitizeNetworkText(timerUnit, 140)}`,
            publisher: "systemd",
            trigger_schedule: sanitizeNetworkText(tokens.slice(0, 3).join(" "), 128),
            is_unmanaged: false,
            details: {},
          });
        }
      }
    }
  }

  if (sections.GHOST) {
    const seenPaths = new Set<string>();
    for (const rawLine of sections.GHOST.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith("RT|")) {
        const [, rtName, rtPath, rtVer] = line.split("|");
        if (!rtName || !rtPath) continue;
        seenPaths.add(rtPath);
        const nonStdPath =
          rtPath.startsWith("/opt/") ||
          rtPath.startsWith("/usr/local/") ||
          rtPath.startsWith("/home/") ||
          rtPath.startsWith("/srv/") ||
          rtPath.includes("/.nvm/") ||
          rtPath.includes("/.pyenv/");
        const hasPkg = pkgNamesLower.some(
          (p) => p === rtName.toLowerCase() || p.includes(rtName.toLowerCase())
        );
        artifacts.push({
          artifact_kind: "runtime",
          name: sanitizeNetworkText(rtName, 128),
          version: sanitizeNetworkText(rtVer || "", 128),
          path: sanitizeNetworkText(rtPath, 320),
          publisher: nonStdPath ? "Unmanaged / Custom Path" : "System Runtime",
          trigger_schedule: "",
          is_unmanaged: nonStdPath || !hasPkg,
          details: { non_standard_path: nonStdPath },
        });
      } else if (line.startsWith("PROC|")) {
        const [, pidStr, comm, fullPath] = line.split("|");
        if (!fullPath || seenPaths.has(fullPath)) continue;
        seenPaths.add(fullPath);
        artifacts.push({
          artifact_kind: "portable_binary",
          name: sanitizeNetworkText(comm || fullPath.split("/").pop() || "process", 180),
          version: "",
          path: sanitizeNetworkText(fullPath, 320),
          publisher: "Running Non-Package Process",
          trigger_schedule: pidStr ? `PID ${pidStr}` : "",
          is_unmanaged: true,
          details: { pid: Number(pidStr) || null, active_process: true },
        });
      } else if (line.startsWith("BIN|")) {
        const binPath = line.slice(4).trim();
        if (!binPath || seenPaths.has(binPath)) continue;
        seenPaths.add(binPath);
        const binName = binPath.split("/").pop() || binPath;
        const hasPkg = pkgNamesLower.some((p) => p === binName.toLowerCase());
        artifacts.push({
          artifact_kind: "portable_binary",
          name: sanitizeNetworkText(binName, 180),
          version: "",
          path: sanitizeNetworkText(binPath, 320),
          publisher: "Standalone Executable",
          trigger_schedule: "",
          is_unmanaged: !hasPkg,
          details: {},
        });
      }
    }
  }

  return {
    success: true,
    sshHostKey: hostKey,
    osFamily,
    osVersion,
    kernelVersion,
    architecture,
    firmwareVersion: biosVersion,
    domainWorkgroup,
    uptime,
    hostname: hostnameRaw || hostname,
    manufacturer,
    model,
    serialNumber,
    hardware,
    software,
    connections,
    artifacts,
    interfaces,
    ipRoutes,
    arpTable,
    vlans,
  };
}

export async function collectSshAudit(
  ip: string,
  secret: CredentialProfileSecret,
  expectedHostKey?: string | null,
  port = 22
): Promise<EndpointAuditResult> {
  if (!secret.username) {
    return {
      success: false,
      error: "SSH credential profile requires a username",
      hardware: [],
      software: [],
    };
  }

  return new Promise((resolve) => {
    const conn = new Client();
    let recordedHostKey: string | undefined;
    let hostKeyStatus: "first_seen" | "verified" | "mismatch" | undefined;
    let settled = false;

    const finish = (res: EndpointAuditResult) => {
      if (settled) return;
      settled = true;
      try {
        conn.end();
      } catch {
        // ignore
      }
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        success: false,
        error: `SSH audit timeout connecting to ${ip}:${port}`,
        sshHostKey: recordedHostKey,
        sshHostKeyStatus: hostKeyStatus,
        hardware: [],
        software: [],
      });
    }, 12000);

    conn.on("ready", () => {
      conn.exec(LINUX_AUDIT_CMD, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return finish({
            success: false,
            error: err.message,
            sshHostKey: recordedHostKey,
            sshHostKeyStatus: hostKeyStatus,
            hardware: [],
            software: [],
          });
        }
        let stdout = "";
        let stderr = "";
        stream.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
        });
        stream.stderr.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        stream.on("close", () => {
          clearTimeout(timer);
          if (!stdout.trim() && stderr.trim()) {
            return finish({
              success: false,
              error: sanitizeNetworkText(stderr, 256),
              sshHostKey: recordedHostKey,
              sshHostKeyStatus: hostKeyStatus,
              hardware: [],
              software: [],
            });
          }
          const parsed = parseSshAuditOutput(stdout, recordedHostKey);
          parsed.sshHostKeyStatus = hostKeyStatus;
          finish(parsed);
        });
      });
    });

    conn.on("error", (err) => {
      clearTimeout(timer);
      const errMsg =
        hostKeyStatus === "mismatch"
          ? `SSH host key mismatch for ${ip}: expected ${expectedHostKey}, received ${recordedHostKey}. Connection aborted.`
          : err.message;
      finish({
        success: false,
        error: errMsg,
        sshHostKey: recordedHostKey,
        sshHostKeyStatus: hostKeyStatus,
        hardware: [],
        software: [],
      });
    });

    conn.connect({
      host: ip,
      port,
      username: secret.username,
      password: secret.password,
      privateKey: secret.privateKey,
      passphrase: secret.passphrase,
      readyTimeout: 8000,
      hostHash: "sha256",
      hostVerifier: (hash: string) => {
        recordedHostKey = `sha256:${hash}`;
        if (!expectedHostKey) {
          hostKeyStatus = "first_seen";
          return true; // TOFU accept on first seen (caller logs warning)
        }
        if (expectedHostKey !== recordedHostKey) {
          hostKeyStatus = "mismatch";
          return false; // Reject changed SSH host key
        }
        hostKeyStatus = "verified";
        return true;
      },
    });
  });
}
