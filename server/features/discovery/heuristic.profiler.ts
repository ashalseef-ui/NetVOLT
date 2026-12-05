import os from "os";
import { HardwareComponent, SoftwareItem, OpenPort } from "../../core/types/domain.js";

export function generateHeuristicHardwareAndSoftware(
  ip: string,
  _openPorts: OpenPort[],
  _osFamily?: string,
  _manufacturer?: string,
  _model?: string
): { hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>; software: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">> } {
  const hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">> = [];
  const software: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">> = [];

  const isLocal = ip === "127.0.0.1" || ip === "::1" || ip === "localhost";
  if (!isLocal) {
    // Never fabricate CPU, RAM, storage, or installed software specs for remote hosts.
    // Remote hardware and software are populated solely from authenticated SSH, WinRM, or SNMP telemetry.
    return { hardware, software };
  }

  const cpus = os.cpus();
  if (cpus.length > 0) {
    const cpuModel = cpus[0]?.model || os.arch();
    const cpuCores = cpus.length;
    hardware.push({
      component_type: "cpu",
      name: `${cpuModel} (${cpuCores} Cores)`,
      manufacturer: cpuModel.includes("Intel")
        ? "Intel"
        : cpuModel.includes("AMD")
        ? "AMD"
        : cpuModel.includes("Apple")
        ? "Apple"
        : "N/A",
      model: cpuModel,
      serial_number: "N/A",
      capacity_bytes: null,
      details: { cores: cpuCores, speed_mhz: cpus[0]?.speed || 0, arch: os.arch() },
    });
  }

  const totalMem = os.totalmem();
  if (totalMem > 0) {
    hardware.push({
      component_type: "memory",
      name: `System RAM (${(totalMem / (1024 ** 3)).toFixed(1)} GB)`,
      manufacturer: "System Memory",
      model: os.arch(),
      serial_number: "N/A",
      capacity_bytes: totalMem,
      details: {
        free_bytes: os.freemem(),
        usage_percent: Math.round(((totalMem - os.freemem()) / totalMem) * 100),
      },
    });
  }

  const interfaces = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(interfaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (!addr.internal && addr.family === "IPv4") {
        hardware.push({
          component_type: "nic",
          name: `Network Interface (${name})`,
          manufacturer: "Host NIC",
          model: name,
          serial_number: addr.mac || "N/A",
          capacity_bytes: null,
          details: { ip: addr.address, netmask: addr.netmask },
        });
      }
    }
  }

  software.push(
    {
      name: "Node.js Runtime",
      version: process.version,
      publisher: "OpenJS Foundation",
      install_date: "",
      source_type: "package",
    },
    {
      name: `Operating System (${os.type()} ${os.release()})`,
      version: os.release(),
      publisher: os.platform() === "win32" ? "Microsoft" : os.type(),
      install_date: "",
      source_type: "registry",
    }
  );

  return { hardware, software };
}
