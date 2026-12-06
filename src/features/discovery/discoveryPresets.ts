import { ScanMethod } from "../../shared/types/netvolt";

export type ScopeModeId =
  | "local_net"
  | "saved_subnet"
  | "cidr"
  | "ip_range"
  | "import_targets"
  | "single_device";

export type DiscoveryDepthId =
  | "quick_discovery"
  | "standard_inventory"
  | "full_audit"
  | "endpoint_intelligence"
  | "industrial_ot";

export interface DepthPreset {
  id: DiscoveryDepthId;
  title: string;
  subtitle: string;
  impact: "Low" | "Medium" | "High";
  credHint: string;
  methods: ScanMethod[];
  ports: string;
}

export const DEPTH_PRESETS: DepthPreset[] = [
  {
    id: "quick_discovery",
    title: "Quick discovery",
    subtitle: "Identify responsive hosts, RTT latency, mDNS/SSDP mobile & LAN names, and ARP MAC vendors.",
    impact: "Low",
    credHint: "No credentials required",
    methods: ["icmp", "arp", "udp_discovery"],
    ports: "22,80,443,445,3389,5555,8008,62078",
  },
  {
    id: "standard_inventory",
    title: "Standard inventory",
    subtitle: "Map routers, switches, LLDP/CDP uplinks, Bridge FDB MAC tables, mDNS/SSDP devices, and ports.",
    impact: "Medium",
    credHint: "SNMP / SNMPv3 profile recommended",
    methods: ["icmp", "ports", "arp", "udp_discovery", "snmp"],
    ports: "22,80,443,161,445,3389,5555,5985,8008,8080,62078",
  },
  {
    id: "full_audit",
    title: "Full infrastructure audit",
    subtitle: "Comprehensive sweep combining L2/L3 switch tables, OS telemetry, software, mobile/IoT, and OT probes.",
    impact: "High",
    credHint: "SSH, WinRM HTTPS & SNMP profiles",
    methods: ["icmp", "ports", "arp", "udp_discovery", "snmp", "ssh", "winrm"],
    ports: "21,22,80,102,135,139,161,443,445,502,623,1433,3306,3389,5432,5555,5985,5986,7000,8008,8009,8080,8443,62078",
  },
  {
    id: "endpoint_intelligence",
    title: "Endpoint intelligence",
    subtitle: "Collect hardware specs, packages, live socket maps, scheduled tasks, and ghost runtimes.",
    impact: "High",
    credHint: "SSH or WinRM HTTPS Vault profile required",
    methods: ["icmp", "ports", "ssh", "winrm"],
    ports: "22,80,135,139,443,445,1433,3306,3389,5432,5900,5985,5986,8080",
  },
  {
    id: "industrial_ot",
    title: "Industrial / OT scan",
    subtitle: "Probe Modbus, EtherNet/IP, BACnet, OPC-UA, S7comm, IPMI/Redfish, and switches.",
    impact: "Medium",
    credHint: "Optional SNMP for managed OT switches",
    methods: ["icmp", "ports", "udp_discovery", "snmp"],
    ports: "22,80,102,161,443,502,554,623,1883,2222,4840,8883,20000,44818,47808",
  },
];

export const PORT_PRESETS = [
  { label: "IT Core + Mobile", ports: "22,80,443,161,445,3389,5555,5985,8008,8080,62078" },
  {
    label: "Endpoints",
    ports: "21,22,80,135,139,443,445,1433,3306,3389,5432,5900,5985,5986,8080",
  },
  {
    label: "Industrial / OT",
    ports: "22,80,102,161,443,502,554,623,1883,2222,4840,8883,20000,44818,47808",
  },
  {
    label: "Full Suite",
    ports:
      "21,22,23,80,102,135,139,161,443,445,502,554,623,1433,1883,2222,3306,3389,4840,5432,5555,5900,5985,5986,7000,8008,8009,8080,8443,8883,9100,20000,44818,47808,62078",
  },
];

export function estimateTargetHostCount(input: string): number {
  const parts = input
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  let total = 0;
  for (const part of parts) {
    if (part.includes("/")) {
      const prefix = Number(part.split("/")[1]);
      if (!Number.isNaN(prefix) && prefix >= 0 && prefix <= 32) {
        total += Math.pow(2, 32 - prefix);
      }
    } else if (part.includes("-")) {
      const [startStr, endStr] = part.split("-").map((x) => x.trim());
      if (startStr && endStr && /^\d+$/.test(endStr)) {
        const lastOctet = Number(startStr.split(".")[3] || "1");
        total += Math.max(1, Number(endStr) - lastOctet + 1);
      } else {
        total += 16;
      }
    } else {
      total += 1;
    }
  }
  return total;
}

export function estimateScanDurationLabel(
  hostCount: number,
  methods: ScanMethod[],
  portsInput: string
): { durationLabel: string; impact: "Low" | "Medium" | "High" } {
  const portCount = portsInput
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean).length;
  const weightPerHost =
    0.18 +
    (methods.includes("ports") ? Math.min(2.5, portCount * 0.06) : 0) +
    (methods.includes("snmp") ? 0.55 : 0) +
    (methods.includes("ssh") || methods.includes("winrm") ? 1.8 : 0) +
    (methods.includes("udp_discovery") ? 0.45 : 0);

  const effectiveWorkers = Math.min(64, Math.max(1, hostCount));
  const estimatedSeconds = Math.max(
    3,
    Math.round((hostCount * weightPerHost) / Math.max(1, effectiveWorkers * 0.6))
  );
  const durationLabel =
    estimatedSeconds < 60
      ? `~${estimatedSeconds}s`
      : estimatedSeconds < 3600
      ? `~${Math.ceil(estimatedSeconds / 60)}m`
      : `~${(estimatedSeconds / 3600).toFixed(1)}h`;

  const impact: "Low" | "Medium" | "High" =
    hostCount > 512 || (hostCount > 32 && (methods.includes("ssh") || methods.includes("winrm")))
      ? "High"
      : hostCount > 64 || methods.includes("snmp") || methods.includes("udp_discovery")
      ? "Medium"
      : "Low";

  return { durationLabel, impact };
}
