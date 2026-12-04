import { computeCidr, isValidIPv4, prefixLenToNetmask } from "../../../../core/net/ipRange.js";
import { EndpointConnection } from "../../../../core/types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { EndpointAuditResult } from "./ssh.scripts.js";

function splitAddrPort(endpoint: string): { ip: string; port: number | null } {
  const cleaned = endpoint.trim();
  if (!cleaned || cleaned === "*" || cleaned === "*:*") return { ip: "", port: null };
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

    let state = "OTHER";
    let localStr = "";
    let remoteStr = "";
    let procChunk = "";

    if (cols[1] && /^(LISTEN|ESTAB|ESTABLISHED|UNCONN|TIME-WAIT|SYN-|CLOSE)/i.test(cols[1])) {
      state = cols[1].toUpperCase().startsWith("ESTAB")
        ? "ESTABLISHED"
        : cols[1].toUpperCase() === "UNCONN"
        ? "LISTEN"
        : cols[1].toUpperCase();
      localStr = cols[4] || "";
      remoteStr = cols[5] || "";
      procChunk = cols.slice(6).join(" ");
    } else if (cols.length >= 6) {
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
    "MEM_SLOTS",
    "DISK",
    "BLKDEV",
    "GPU",
    "NIC",
    "IP4",
    "ROUTE",
    "NEIGH",
    "VLAN",
    "PKG",
    "EXTRA_PKG",
    "SVC",
    "SOCKETS",
    "TIMERS",
    "POSTURE",
    "GHOST",
  ];
  const markerPositions = markers
    .map((m) => ({ name: m, tag: `===${m}===`, idx: raw.indexOf(`===${m}===`) }))
    .filter((x) => x.idx !== -1)
    .sort((a, b) => a.idx - b.idx);

  for (let i = 0; i < markerPositions.length; i++) {
    const cur = markerPositions[i];
    const start = cur.idx + cur.tag.length;
    const end = i + 1 < markerPositions.length ? markerPositions[i + 1].idx : raw.length;
    sections[cur.name] = raw.slice(start, end).trim();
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
    const lscpuMap = new Map<string, string>();
    for (const l of lines) {
      const m = l.match(/^([^:]+):\s*(.+)$/);
      if (m) lscpuMap.set(m[1].trim().toLowerCase(), m[2].trim());
    }
    const cpuModelLine =
      lscpuMap.get("model name") ||
      lines[0]?.replace(/^model name\s*:\s*/i, "").trim() ||
      "";
    const coresLine = lines.find((l) => /^\d+$/.test(l));
    const sockets = Number(lscpuMap.get("socket(s)") || 1);
    const coresPerSock = Number(lscpuMap.get("core(s) per socket") || 0);
    const threadsPerCore = Number(lscpuMap.get("thread(s) per core") || 0);
    const totalLogical = coresLine ? Number(coresLine) : sockets * coresPerSock * Math.max(1, threadsPerCore);
    const physCores = coresPerSock > 0 ? sockets * coresPerSock : totalLogical || null;
    const clockStr = lscpuMap.get("cpu max mhz") || lscpuMap.get("cpu mhz") || "";
    const clockMhz = clockStr ? Math.round(Number(clockStr)) : null;

    if (cpuModelLine && !/^\d+$/.test(cpuModelLine)) {
      hardware.push({
        component_type: "cpu",
        name: sanitizeNetworkText(cpuModelLine, 128),
        manufacturer: sanitizeNetworkText(lscpuMap.get("vendor id") || "", 64),
        model: sanitizeNetworkText(cpuModelLine, 128),
        serial_number: "",
        capacity_bytes: null,
        details: {
          cores: physCores,
          threads: totalLogical || null,
          clock_mhz: clockMhz && Number.isFinite(clockMhz) ? clockMhz : null,
          l3_cache: lscpuMap.get("l3 cache") || null,
          architecture: architecture || null,
        },
      });
    }
  }

  if (sections.MEM) {
    const memRaw = sections.MEM.trim();
    const numericDirect = Number(memRaw);
    if (Number.isFinite(numericDirect) && numericDirect > 0) {
      hardware.push({
        component_type: "memory",
        name: `System RAM (${(numericDirect / 1024 ** 3).toFixed(1)} GB)`,
        manufacturer: "",
        model: "Physical Memory",
        serial_number: "",
        capacity_bytes: numericDirect,
        details: { total_bytes: numericDirect },
      });
    } else {
      const memLine = memRaw.split(/\r?\n/).find((l) => /^Mem:\s+/i.test(l.trim()));
      const swapLine = memRaw.split(/\r?\n/).find((l) => /^Swap:\s+/i.test(l.trim()));
      if (memLine) {
        const cols = memLine.trim().split(/\s+/);
        const totalB = Number(cols[1]);
        const usedB = Number(cols[2]);
        const freeB = Number(cols[3]);
        const availB = cols[6] ? Number(cols[6]) : freeB;
        let swapTotalB: number | null = null;
        let swapUsedB: number | null = null;
        if (swapLine) {
          const sCols = swapLine.trim().split(/\s+/);
          if (Number.isFinite(Number(sCols[1]))) swapTotalB = Number(sCols[1]);
          if (Number.isFinite(Number(sCols[2]))) swapUsedB = Number(sCols[2]);
        }
        if (Number.isFinite(totalB) && totalB > 0) {
          hardware.push({
            component_type: "memory",
            name: `System RAM (${(totalB / 1024 ** 3).toFixed(1)} GB)`,
            manufacturer: "",
            model: "Physical Memory",
            serial_number: "",
            capacity_bytes: totalB,
            details: {
              total_bytes: totalB,
              used_bytes: Number.isFinite(usedB) ? usedB : null,
              free_bytes: Number.isFinite(availB) ? availB : Number.isFinite(freeB) ? freeB : null,
              swap_total_bytes: swapTotalB,
              swap_used_bytes: swapUsedB,
            },
          });
        }
      }
    }
  }

  if (sections.MEM_SLOTS) {
    const blocks = sections.MEM_SLOTS.split(/Memory Device\s*\r?\n/i).slice(1);
    for (const blk of blocks) {
      const kv = new Map<string, string>();
      for (const line of blk.split(/\r?\n/)) {
        const m = line.match(/^\s*([^:]+):\s*(.+)$/);
        if (m) kv.set(m[1].trim().toLowerCase(), m[2].trim());
      }
      const sizeStr = kv.get("size") || "";
      if (!sizeStr || /no module/i.test(sizeStr)) continue;
      const sizeMatch = sizeStr.match(/(\d+)\s*(GB|MB)/i);
      if (!sizeMatch) continue;
      const bytes =
        sizeMatch[2].toUpperCase() === "GB"
          ? Number(sizeMatch[1]) * 1024 ** 3
          : Number(sizeMatch[1]) * 1024 ** 2;
      const slot = sanitizeNetworkText(kv.get("locator") || "DIMM", 64);
      const memType = sanitizeNetworkText(kv.get("type") || "DRAM", 32);
      const speedMatch = (kv.get("speed") || "").match(/(\d+)/);
      hardware.push({
        component_type: "memory",
        name: `${slot} · ${(bytes / 1024 ** 3).toFixed(0)} GB ${memType}`,
        manufacturer: sanitizeNetworkText(kv.get("manufacturer") || "", 64),
        model: sanitizeNetworkText(kv.get("part number") || memType, 128),
        serial_number: sanitizeNetworkText(kv.get("serial number") || "", 64),
        capacity_bytes: bytes,
        details: {
          is_module: true,
          slot,
          speed_mhz: speedMatch ? Number(speedMatch[1]) : null,
          memory_type: memType,
        },
      });
    }
  }

  if (sections.DISK) {
    for (const line of sections.DISK.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      // 7-col df -T: fs, fstype, size, used, avail, pct, mount
      if (parts.length >= 7 && !/^\d+$/.test(parts[1]) && /^\d+$/.test(parts[2])) {
        const fsType = sanitizeNetworkText(parts[1], 32);
        const sizeBytes = Number(parts[2]);
        const usedBytes = Number(parts[3]);
        const availBytes = Number(parts[4]);
        const mount = parts.slice(6).join(" ");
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
              filesystem: fsType,
              used_bytes: Number.isFinite(usedBytes) ? usedBytes : null,
              free_bytes: Number.isFinite(availBytes) ? availBytes : null,
            },
          });
        }
      } else if (parts.length >= 6 && /^\d+$/.test(parts[1])) {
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

  if (sections.BLKDEV) {
    for (const line of sections.BLKDEV.split(/\r?\n/)) {
      const m = line.trim().match(/^(\S+)\s+(\d+)\s*(\S*)\s*([01]?)\s*(\S*)\s*(.*)$/);
      if (!m) continue;
      const devName = m[1];
      const sizeBytes = Number(m[2]);
      if (!Number.isFinite(sizeBytes) || sizeBytes <= 0 || devName.startsWith("loop")) continue;
      const tran = sanitizeNetworkText(m[3] || "", 32);
      const rota = m[4];
      const serial = sanitizeNetworkText(m[5] || "", 64);
      const blkModel = sanitizeNetworkText(m[6] || devName, 128);
      hardware.push({
        component_type: "disk",
        name: blkModel ? `${blkModel} (/dev/${devName})` : `/dev/${devName}`,
        manufacturer: "",
        model: blkModel,
        serial_number: serial,
        capacity_bytes: sizeBytes,
        details: {
          is_physical_drive: true,
          device_id: `/dev/${devName}`,
          interface_type: tran || null,
          media_type: rota === "0" ? "SSD / NVMe" : rota === "1" ? "HDD" : null,
        },
      });
    }
  }

  if (sections.GPU) {
    for (const line of sections.GPU.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const cleanName = sanitizeNetworkText(trimmed.replace(/^[0-9a-f:.]+\s+[^:]+:\s*/i, ""), 128);
      if (!cleanName) continue;
      hardware.push({
        component_type: "gpu",
        name: cleanName,
        manufacturer: "",
        model: cleanName,
        serial_number: "",
        capacity_bytes: null,
        details: {},
      });
    }
  }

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

  if (sections.EXTRA_PKG) {
    for (const line of sections.EXTRA_PKG.split(/\r?\n/)) {
      const cols = line.trim().split("\t");
      if (cols.length >= 2 && cols[0]) {
        software.push({
          name: sanitizeNetworkText(cols[0], 180),
          version: sanitizeNetworkText(cols[1], 128),
          publisher: sanitizeNetworkText(cols[2] || "Snap / Flatpak", 128),
          install_date: "",
          source_type: "snap",
        });
      }
    }
  }

  if (sections.SVC) {
    for (const line of sections.SVC.split(/\r?\n/)) {
      const trimmed = line.trim().replace(/^●\s*/, "");
      if (!trimmed) continue;
      const cols = trimmed.split(/\s+/);
      if (cols.length === 1) {
        software.push({
          name: sanitizeNetworkText(cols[0], 128),
          version: "running",
          publisher: "systemd",
          install_date: "",
          source_type: "service",
        });
      } else if (cols.length >= 4) {
        const unit = sanitizeNetworkText(cols[0], 128);
        const sub = sanitizeNetworkText(cols[3], 32);
        const desc = cols.slice(4).join(" ");
        software.push({
          name: unit,
          version: sub,
          publisher: desc ? sanitizeNetworkText(`systemd · ${desc}`, 128) : "systemd",
          install_date: "",
          source_type: "service",
        });
      }
    }
  }

  const connections = sections.SOCKETS ? parseSocketLines(sections.SOCKETS) : [];

  const pkgNamesLower = software.map((s) => s.name.toLowerCase());
  const artifacts: NonNullable<EndpointAuditResult["artifacts"]> = [];

  if (sections.POSTURE) {
    for (const rawLine of sections.POSTURE.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const parts = line.split("|");
      const kind = parts[0];
      if (kind === "FW" && parts[1] && parts[1] !== "unavailable") {
        artifacts.push({
          artifact_kind: "security_control",
          name: "Host Firewall (UFW / firewalld)",
          version: sanitizeNetworkText(parts[1], 64),
          path: "/etc/ufw",
          publisher: "Linux Security",
          trigger_schedule: "Firewall",
          is_unmanaged: false,
          details: {},
        });
      } else if (kind === "MAC" && parts[1] && parts[1] !== "unavailable") {
        artifacts.push({
          artifact_kind: "security_control",
          name: "SELinux / AppArmor",
          version: sanitizeNetworkText(parts[1], 64),
          path: "/etc/selinux",
          publisher: "Kernel MAC",
          trigger_schedule: "Mandatory Access Control",
          is_unmanaged: false,
          details: {},
        });
      } else if (kind === "USER" && parts[1]) {
        artifacts.push({
          artifact_kind: "local_admin",
          name: `${sanitizeNetworkText(parts[1], 64)} (Logged On)`,
          version: "Active Session",
          path: sanitizeNetworkText(parts[2] || "", 64),
          publisher: "Interactive Session",
          trigger_schedule: sanitizeNetworkText(parts[3] || "", 64),
          is_unmanaged: false,
          details: {},
        });
      } else if (kind === "LOCALUSER" && parts[1]) {
        artifacts.push({
          artifact_kind: "local_admin",
          name: sanitizeNetworkText(parts[1], 64),
          version: "Interactive Account",
          path: sanitizeNetworkText(parts[2] || "", 128),
          publisher: "/etc/passwd",
          trigger_schedule: sanitizeNetworkText(parts[3] || "", 64),
          is_unmanaged: false,
          details: {},
        });
      } else if (kind === "EXPORT" && parts[1]) {
        artifacts.push({
          artifact_kind: "share",
          name: sanitizeNetworkText(parts[1], 180),
          version: "NFS Export",
          path: sanitizeNetworkText(parts[1], 260),
          publisher: "NFS",
          trigger_schedule: sanitizeNetworkText(parts[2] || "*", 128),
          is_unmanaged: false,
          details: {},
        });
      }
    }
  }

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
