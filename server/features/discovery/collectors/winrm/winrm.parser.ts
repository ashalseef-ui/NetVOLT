import { computeCidr, isValidIPv4, prefixLenToNetmask } from "../../../../core/net/ipRange.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { EndpointAuditResult } from "../ssh/ssh.scripts.js";

export function parseWindowsAuditJson(rawJson: string): EndpointAuditResult {
  try {
    const data = JSON.parse(rawJson) as {
      hostname?: string;
      domain?: string;
      osCaption?: string;
      osName?: string;
      osVersion?: string;
      osBuild?: string;
      osArchitecture?: string;
      uptime?: string;
      manufacturer?: string;
      model?: string;
      serialNumber?: string;
      biosVersion?: string;
      baseboard?: { manufacturer?: string; product?: string; serialNumber?: string };
      cpus?: Array<{ name?: string; cores?: number; clockMhz?: number }>;
      memoryBytes?: number;
      disks?: Array<{ name?: string; sizeBytes?: number; freeBytes?: number; model?: string }>;
      nics?: Array<{
        name?: string;
        mac?: string;
        speedMbps?: number | null;
        ifIndex?: number | null;
        mtu?: number | null;
        duplex?: string | null;
        operStatus?: string | null;
        inErrors?: number | null;
        outErrors?: number | null;
        inDiscards?: number | null;
        outDiscards?: number | null;
        inOctets?: number | null;
        outOctets?: number | null;
        ipAddress?: string | null;
        prefixLength?: number | null;
      }>;
      routes?: Array<{
        destinationPrefix?: string;
        nextHop?: string;
        interfaceAlias?: string;
        routeMetric?: number;
        protocol?: string;
      }>;
      arp?: Array<{
        ipAddress?: string;
        linkLayerAddress?: string;
        interfaceAlias?: string;
      }>;
      software?: Array<{ name?: string; version?: string; publisher?: string; installDate?: string }>;
      hotfixes?: Array<{ id?: string; installedOn?: string; description?: string }>;
      services?: Array<{ name?: string; displayName?: string; state?: string }>;
      sockets?: Array<{
        protocol?: string;
        state?: string;
        localAddr?: string;
        localPort?: number;
        remoteAddr?: string;
        remotePort?: number | null;
        pid?: number | null;
        processName?: string;
        processPath?: string;
      }>;
      scheduledTasks?: Array<{
        name?: string;
        path?: string;
        state?: string;
        execute?: string;
        trigger?: string;
      }>;
      ghostRuntimes?: Array<{
        name?: string;
        version?: string;
        path?: string;
        kind?: "runtime" | "portable_binary" | "startup_script";
        publisher?: string;
        pid?: number | null;
      }>;
    };

    const hardware: EndpointAuditResult["hardware"] = [];
    if (data.biosVersion) {
      hardware.push({
        component_type: "bios",
        name: `BIOS ${sanitizeNetworkText(data.biosVersion, 64)}`,
        manufacturer: sanitizeNetworkText(data.manufacturer || "", 128),
        model: sanitizeNetworkText(data.model || "", 128),
        serial_number: sanitizeNetworkText(data.serialNumber || "", 128),
        capacity_bytes: null,
        details: { version: data.biosVersion },
      });
    }

    if (data.baseboard && (data.baseboard.product || data.baseboard.manufacturer)) {
      hardware.push({
        component_type: "chassis",
        name: sanitizeNetworkText(data.baseboard.product || "Baseboard", 128),
        manufacturer: sanitizeNetworkText(data.baseboard.manufacturer || "", 128),
        model: sanitizeNetworkText(data.baseboard.product || "", 128),
        serial_number: sanitizeNetworkText(data.baseboard.serialNumber || "", 128),
        capacity_bytes: null,
        details: {},
      });
    }

    for (const cpu of data.cpus || []) {
      const cpuName = sanitizeNetworkText(cpu.name || "", 128);
      if (!cpuName) continue;
      hardware.push({
        component_type: "cpu",
        name: cpuName,
        manufacturer: "",
        model: cpuName,
        serial_number: "",
        capacity_bytes: null,
        details: { cores: cpu.cores ?? null, clock_mhz: cpu.clockMhz ?? null },
      });
    }

    if (data.memoryBytes && data.memoryBytes > 0) {
      hardware.push({
        component_type: "memory",
        name: `Physical RAM (${(data.memoryBytes / 1024 ** 3).toFixed(1)} GB)`,
        manufacturer: "",
        model: "System Memory",
        serial_number: "",
        capacity_bytes: data.memoryBytes,
        details: {},
      });
    }

    for (const d of data.disks || []) {
      hardware.push({
        component_type: "disk",
        name: sanitizeNetworkText(d.name || d.model || "Disk", 128),
        manufacturer: "",
        model: sanitizeNetworkText(d.model || "", 128),
        serial_number: "",
        capacity_bytes: d.sizeBytes ?? null,
        details: { free_bytes: d.freeBytes ?? null },
      });
    }

    const interfaces: NonNullable<EndpointAuditResult["interfaces"]> = [];
    let winIfFallbackIdx = 1;
    for (const nic of data.nics || []) {
      if (!nic.name) continue;
      hardware.push({
        component_type: "nic",
        name: sanitizeNetworkText(nic.name, 128),
        manufacturer: "",
        model: "Network Adapter",
        serial_number: sanitizeNetworkText(nic.mac || "", 32),
        capacity_bytes: null,
        details: {
          mac: nic.mac || null,
          speed_mbps: nic.speedMbps ?? null,
          mtu: nic.mtu ?? null,
          duplex: nic.duplex ?? null,
        },
      });
      const ip = nic.ipAddress && isValidIPv4(nic.ipAddress) ? nic.ipAddress : "";
      const prefix = typeof nic.prefixLength === "number" ? nic.prefixLength : null;
      const mask = prefix !== null ? prefixLenToNetmask(prefix) : "";
      const cidr = ip && prefix !== null ? computeCidr(ip, prefix) || `${ip}/${prefix}` : "";
      const operNorm =
        String(nic.operStatus || "").toLowerCase() === "up"
          ? "up"
          : String(nic.operStatus || "").toLowerCase() === "down"
          ? "down"
          : "unknown";
      interfaces.push({
        if_index: nic.ifIndex && nic.ifIndex > 0 ? nic.ifIndex : winIfFallbackIdx++,
        name: sanitizeNetworkText(nic.name, 128),
        description: cidr || sanitizeNetworkText(nic.operStatus || "", 128),
        mac: nic.mac ? normalizeMacAddress(nic.mac) : "",
        speed_mbps: nic.speedMbps ?? null,
        admin_status: operNorm === "up" ? "up" : "unknown",
        oper_status: operNorm,
        vlan_id: null,
        duplex: sanitizeNetworkText(nic.duplex || "", 32),
        ip_address: ip,
        subnet_mask: mask,
        cidr,
        is_uplink: false,
        if_type: "ethernetCsmacd",
        mtu: nic.mtu ?? null,
        media_type: nic.speedMbps && nic.speedMbps >= 10000 ? "10G+ NIC" : "Ethernet",
        in_errors: nic.inErrors ?? 0,
        out_errors: nic.outErrors ?? 0,
        in_discards: nic.inDiscards ?? 0,
        out_discards: nic.outDiscards ?? 0,
        in_octets: nic.inOctets ?? 0,
        out_octets: nic.outOctets ?? 0,
      });
    }

    const ipRoutes: NonNullable<EndpointAuditResult["ipRoutes"]> = [];
    for (const r of data.routes || []) {
      if (!r.destinationPrefix || !r.destinationPrefix.includes("/")) continue;
      const [dest, pStr] = r.destinationPrefix.split("/");
      const prefixLen = Number(pStr);
      if (!isValidIPv4(dest) || !Number.isFinite(prefixLen)) continue;
      const nh = r.nextHop && r.nextHop !== "0.0.0.0" && isValidIPv4(r.nextHop) ? r.nextHop : "";
      ipRoutes.push({
        destination: dest,
        prefix_len: prefixLen,
        cidr: `${dest}/${prefixLen}`,
        next_hop: nh,
        interface_name: sanitizeNetworkText(r.interfaceAlias || "", 64),
        protocol: sanitizeNetworkText(r.protocol || (nh ? "static" : "local"), 32),
        metric: Number(r.routeMetric || 0),
      });
    }

    const arpTable: NonNullable<EndpointAuditResult["arpTable"]> = [];
    for (const a of data.arp || []) {
      if (!a.ipAddress || !isValidIPv4(a.ipAddress) || !a.linkLayerAddress) continue;
      const cleanMac = a.linkLayerAddress.replace(/-/g, ":");
      if (!/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/.test(cleanMac)) continue;
      arpTable.push({
        ip_address: a.ipAddress,
        mac_address: normalizeMacAddress(cleanMac),
        interface_name: sanitizeNetworkText(a.interfaceAlias || "", 64),
      });
    }

    const software: EndpointAuditResult["software"] = [];
    for (const s of data.software || []) {
      if (!s.name) continue;
      software.push({
        name: sanitizeNetworkText(s.name, 180),
        version: sanitizeNetworkText(s.version || "", 128),
        publisher: sanitizeNetworkText(s.publisher || "", 128),
        install_date: sanitizeNetworkText(s.installDate || "", 64),
        source_type: "registry",
      });
    }
    for (const hf of data.hotfixes || []) {
      if (!hf.id) continue;
      software.push({
        name: sanitizeNetworkText(hf.id, 64),
        version: sanitizeNetworkText(hf.description || "Hotfix", 64),
        publisher: "Microsoft Windows Update",
        install_date: sanitizeNetworkText(hf.installedOn || "", 64),
        source_type: "hotfix",
      });
    }
    for (const svc of data.services || []) {
      if (!svc.name) continue;
      software.push({
        name: sanitizeNetworkText(svc.displayName || svc.name, 128),
        version: sanitizeNetworkText(svc.state || "Running", 32),
        publisher: "Windows Service",
        install_date: "",
        source_type: "service",
      });
    }

    const connections: NonNullable<EndpointAuditResult["connections"]> = [];
    for (const s of data.sockets || []) {
      if (!s.localPort && !s.remotePort) continue;
      connections.push({
        protocol: s.protocol === "udp" ? "udp" : "tcp",
        state: sanitizeNetworkText(String(s.state || "ESTABLISHED").toUpperCase(), 32),
        local_ip: sanitizeNetworkText(s.localAddr || "", 64),
        local_port: Number(s.localPort || 0),
        remote_ip: sanitizeNetworkText(
          s.remoteAddr === "0.0.0.0" || s.remoteAddr === "::" ? "" : s.remoteAddr || "",
          64
        ),
        remote_port: s.remotePort !== undefined && s.remotePort !== null ? Number(s.remotePort) : null,
        pid: s.pid !== undefined && s.pid !== null ? Number(s.pid) : null,
        process_name: sanitizeNetworkText(s.processName || "", 128),
        process_path: sanitizeNetworkText(s.processPath || "", 260),
      });
    }

    const registryNames = software.map((s) => s.name.toLowerCase());
    const artifacts: NonNullable<EndpointAuditResult["artifacts"]> = [];
    for (const t of data.scheduledTasks || []) {
      if (!t.name) continue;
      artifacts.push({
        artifact_kind: "scheduled_task",
        name: sanitizeNetworkText(t.name, 180),
        version: sanitizeNetworkText(t.state || "Ready", 64),
        path: sanitizeNetworkText(t.execute || t.path || "", 320),
        publisher: "Task Scheduler",
        trigger_schedule: sanitizeNetworkText(t.trigger || t.path || "", 180),
        is_unmanaged: Boolean(
          t.execute &&
            !/^C:\\Windows/i.test(t.execute) &&
            !/^C:\\Program Files/i.test(t.execute)
        ),
        details: { task_path: t.path || null },
      });
    }

    for (const g of data.ghostRuntimes || []) {
      if (!g.name) continue;
      const matchedRegistry = registryNames.some((n) => n.includes(g.name!.toLowerCase()));
      const nonStdWinPath = Boolean(
        g.path &&
          !/^C:\\Windows/i.test(g.path) &&
          !/^C:\\Program Files/i.test(g.path)
      );
      artifacts.push({
        artifact_kind: g.kind || "portable_binary",
        name: sanitizeNetworkText(g.name, 180),
        version: sanitizeNetworkText(g.version || "", 128),
        path: sanitizeNetworkText(g.path || "", 320),
        publisher: sanitizeNetworkText(g.publisher || "Portable / Non-Installer", 128),
        trigger_schedule: g.pid ? `PID ${g.pid}` : "",
        is_unmanaged: nonStdWinPath || !matchedRegistry,
        details: { pid: g.pid ?? null },
      });
    }

    const rawOsName = data.osCaption || data.osName || "";
    const osLabel = [rawOsName, data.osVersion ? `(${data.osVersion})` : ""]
      .filter(Boolean)
      .join(" ");

    return {
      success: true,
      osFamily: "Windows",
      osVersion: osLabel ? sanitizeNetworkText(osLabel, 128) : undefined,
      kernelVersion: data.osBuild
        ? sanitizeNetworkText(`Build ${data.osBuild}`, 64)
        : data.osVersion
        ? sanitizeNetworkText(data.osVersion, 64)
        : undefined,
      architecture: data.osArchitecture ? sanitizeNetworkText(data.osArchitecture, 64) : undefined,
      firmwareVersion: data.biosVersion ? sanitizeNetworkText(data.biosVersion, 128) : undefined,
      domainWorkgroup: data.domain ? sanitizeNetworkText(data.domain, 128) : undefined,
      uptime: data.uptime ? sanitizeNetworkText(data.uptime, 128) : undefined,
      hostname: data.hostname ? sanitizeNetworkText(data.hostname, 128) : undefined,
      manufacturer: data.manufacturer ? sanitizeNetworkText(data.manufacturer, 128) : undefined,
      model: data.model ? sanitizeNetworkText(data.model, 128) : undefined,
      serialNumber: data.serialNumber ? sanitizeNetworkText(data.serialNumber, 128) : undefined,
      hardware,
      software,
      connections,
      artifacts,
      interfaces,
      ipRoutes,
      arpTable,
    };
  } catch (err: any) {
    return {
      success: false,
      error: err?.message || "Failed to parse Windows audit payload",
      hardware: [],
      software: [],
    };
  }
}
