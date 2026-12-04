import { Asset, ChangeEvent, TopologyLink } from "../types/netvolt";

export interface SecurityFinding {
  id: string;
  severity: "critical" | "warning" | "exposure";
  category:
    | "Risky Port"
    | "TLS Certificate"
    | "Infrastructure Offline"
    | "SSH Trust"
    | "Unknown Device"
    | "Drift / Alert";
  asset_id: string;
  asset_ip: string;
  asset_hostname: string;
  title: string;
  detail: string;
  remediation: string;
}

const CRITICAL_PORTS: Record<number, { label: string; reason: string; fix: string }> = {
  23: {
    label: "Telnet (23/tcp)",
    reason: "Cleartext administrative shell exposed on LAN",
    fix: "Disable Telnet and enforce SSHv2 key authentication.",
  },
  5555: {
    label: "ADB Debug Bridge (5555/tcp)",
    reason: "Remote Android debug bridge reachable without USB authorization",
    fix: "Disable wireless ADB or isolate to an engineering VLAN.",
  },
  3389: {
    label: "RDP (3389/tcp)",
    reason: "Windows Remote Desktop service exposed across network",
    fix: "Restrict RDP behind VPN/bastion and verify NLA enforcement.",
  },
  5900: {
    label: "VNC (5900/tcp)",
    reason: "Screen-sharing RFB service exposed",
    fix: "Tunnel VNC over SSH or disable when unused.",
  },
};

const EXPOSURE_PORTS: Record<number, { label: string; reason: string; fix: string }> = {
  21: {
    label: "FTP (21/tcp)",
    reason: "Unencrypted file transfer control channel",
    fix: "Migrate workloads to SFTP/SCP over SSH.",
  },
  161: {
    label: "SNMP UDP/161",
    reason: "Management plane exposed; prefer SNMPv3 authPriv over v1/v2c",
    fix: "Restrict SNMP ACLs to NetVOLT collector IP and enforce SNMPv3.",
  },
  445: {
    label: "SMB (445/tcp)",
    reason: "Windows file sharing / RPC lateral movement surface",
    fix: "Restrict SMB access to authorized management subnets.",
  },
  5985: {
    label: "WinRM HTTP (5985/tcp)",
    reason: "Unencrypted WinRM listener port open",
    fix: "Prefer WinRM over HTTPS (5986/tcp) with certificate verification.",
  },
  502: {
    label: "Modbus/TCP (502/tcp)",
    reason: "Unauthenticated industrial PLC protocol exposed",
    fix: "Isolate OT PLC controllers behind an industrial firewall/DMZ.",
  },
};

export function computeSecurityFindings(
  assets: Asset[],
  changes: ChangeEvent[],
  vaultUnlocked = true
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  if (!vaultUnlocked) {
    findings.push({
      id: "vault-locked",
      severity: "critical",
      category: "Drift / Alert",
      asset_id: "",
      asset_ip: "127.0.0.1",
      asset_hostname: "NetVOLT Vault",
      title: "Credential Vault Locked",
      detail: "Master passphrase required before deep SSH, WinRM, or SNMPv3 sweeps.",
      remediation: "Unlock the Credential Vault under Settings.",
    });
  }

  for (const a of assets) {
    const label = a.hostname && a.hostname !== a.ip ? a.hostname : a.ip;

    if (
      (a.role === "switch" || a.role === "router" || a.role === "firewall") &&
      a.state === "down"
    ) {
      findings.push({
        id: `infra-down-${a.id}`,
        severity: "critical",
        category: "Infrastructure Offline",
        asset_id: a.id,
        asset_ip: a.ip,
        asset_hostname: label,
        title: `Core ${a.role.toUpperCase()} unreachable`,
        detail: `${label} (${a.ip}) failed reachability checks`,
        remediation: "Verify uplink fiber/copper, power status, and gateway health.",
      });
    }

    for (const p of a.open_ports) {
      if (CRITICAL_PORTS[p.port]) {
        const meta = CRITICAL_PORTS[p.port];
        findings.push({
          id: `port-crit-${a.id}-${p.port}`,
          severity: "critical",
          category: "Risky Port",
          asset_id: a.id,
          asset_ip: a.ip,
          asset_hostname: label,
          title: `${meta.label} exposed on ${label}`,
          detail: meta.reason,
          remediation: meta.fix,
        });
      } else if (EXPOSURE_PORTS[p.port]) {
        const meta = EXPOSURE_PORTS[p.port];
        findings.push({
          id: `port-exp-${a.id}-${p.port}`,
          severity: "exposure",
          category: "Risky Port",
          asset_id: a.id,
          asset_ip: a.ip,
          asset_hostname: label,
          title: `${meta.label} open on ${label}`,
          detail: meta.reason,
          remediation: meta.fix,
        });
      }

      if (p.tlsExpiresAt) {
        const expMs = new Date(p.tlsExpiresAt).getTime();
        if (!Number.isNaN(expMs)) {
          const daysLeft = Math.round((expMs - Date.now()) / 86_400_000);
          if (daysLeft < 0) {
            findings.push({
              id: `tls-exp-${a.id}-${p.port}`,
              severity: "critical",
              category: "TLS Certificate",
              asset_id: a.id,
              asset_ip: a.ip,
              asset_hostname: label,
              title: `Expired TLS cert on ${label}:${p.port}`,
              detail: `Subject ${p.tlsSubject || label} expired ${Math.abs(daysLeft)}d ago`,
              remediation: "Renew and deploy a valid TLS certificate immediately.",
            });
          } else if (daysLeft <= 30) {
            findings.push({
              id: `tls-soon-${a.id}-${p.port}`,
              severity: "warning",
              category: "TLS Certificate",
              asset_id: a.id,
              asset_ip: a.ip,
              asset_hostname: label,
              title: `TLS certificate expiring in ${daysLeft}d`,
              detail: `${label}:${p.port} (${p.tlsSubject || "TLS service"})`,
              remediation: "Schedule certificate renewal before expiration.",
            });
          }
        }
      }
    }

    if (
      a.role === "unknown" ||
      (!a.vendor || a.vendor === "Unknown" || a.vendor === "Unknown Vendor" || a.vendor === "N/A") ||
      (!a.os_version && !a.os_family)
    ) {
      findings.push({
        id: `unknown-${a.id}`,
        severity: "warning",
        category: "Unknown Device",
        asset_id: a.id,
        asset_ip: a.ip,
        asset_hostname: label,
        title: `Unclassified host ${label}`,
        detail: [
          a.role === "unknown" ? "Unknown role" : null,
          !a.vendor || a.vendor === "Unknown" || a.vendor === "Unknown Vendor" || a.vendor === "N/A"
            ? "Vendor N/A"
            : null,
          !a.os_version && !a.os_family ? "OS N/A" : null,
        ]
          .filter(Boolean)
          .join(" · "),
        remediation: "Run an authenticated SSH/WinRM/SNMP audit or assign a role tag.",
      });
    }

    if (a.ssh_host_key && /mismatch|changed/i.test(a.notes || "")) {
      findings.push({
        id: `ssh-trust-${a.id}`,
        severity: "warning",
        category: "SSH Trust",
        asset_id: a.id,
        asset_ip: a.ip,
        asset_hostname: label,
        title: `SSH host key review (${label})`,
        detail: `Fingerprint ${a.ssh_host_key}`,
        remediation: "Verify host identity out-of-band before trusting key rotation.",
      });
    }
  }

  for (const ev of changes.filter((c) => c.severity === "critical").slice(0, 8)) {
    findings.push({
      id: `chg-crit-${ev.id}`,
      severity: "critical",
      category: "Drift / Alert",
      asset_id: ev.asset_id,
      asset_ip: ev.asset_ip,
      asset_hostname: ev.asset_hostname || ev.asset_ip,
      title: ev.summary,
      detail: `${ev.event_type} detected at ${new Date(ev.created_at).toLocaleString()}`,
      remediation: "Review host dossier and recent change history.",
    });
  }

  const order: Record<SecurityFinding["severity"], number> = {
    critical: 0,
    warning: 1,
    exposure: 2,
  };
  return findings.sort((a, b) => order[a.severity] - order[b.severity]);
}

export function computeNetworkHealthScore(
  assets: Asset[],
  links: TopologyLink[],
  findings: SecurityFinding[]
): { score: number; label: "Healthy" | "Attention" | "At Risk" } {
  if (assets.length === 0) {
    return { score: 100, label: "Healthy" };
  }
  const upCount = assets.filter((a) => a.state === "up").length;
  const onlineRatio = upCount / assets.length;

  const linkedIds = new Set<string>();
  for (const l of links) {
    linkedIds.add(l.source_asset_id);
    linkedIds.add(l.target_asset_id);
  }
  const linkedRatio = assets.length > 1 ? linkedIds.size / assets.length : 1;

  const critCount = findings.filter((f) => f.severity === "critical").length;
  const warnCount = findings.filter((f) => f.severity === "warning").length;
  const penalty = Math.min(35, critCount * 7 + warnCount * 2);

  const raw = Math.round(onlineRatio * 75 + linkedRatio * 25 - penalty);
  const score = Math.max(0, Math.min(100, raw));
  const label = score >= 85 ? "Healthy" : score >= 60 ? "Attention" : "At Risk";
  return { score, label };
}

export interface DeviceCategoryGroup {
  key: "server" | "workstation" | "network" | "other";
  label: string;
  count: number;
  pct: number;
  color: string;
}

export function computeDeviceDistribution(assets: Asset[]): DeviceCategoryGroup[] {
  const counts = { server: 0, workstation: 0, network: 0, other: 0 };
  for (const a of assets) {
    if (a.role === "server" || a.role === "storage" || a.role === "bmc") {
      counts.server += 1;
    } else if (a.role === "workstation" || a.role === "mobile") {
      counts.workstation += 1;
    } else if (a.role === "switch" || a.role === "router" || a.role === "firewall" || a.role === "ap") {
      counts.network += 1;
    } else {
      counts.other += 1;
    }
  }
  const total = Math.max(1, assets.length);
  return [
    {
      key: "server",
      label: "Servers",
      count: counts.server,
      pct: Math.round((counts.server / total) * 100),
      color: "#3B82F6",
    },
    {
      key: "workstation",
      label: "Workstations",
      count: counts.workstation,
      pct: Math.round((counts.workstation / total) * 100),
      color: "#22C55E",
    },
    {
      key: "network",
      label: "Network Devices",
      count: counts.network,
      pct: Math.round((counts.network / total) * 100),
      color: "#F59E0B",
    },
    {
      key: "other",
      label: "Others",
      count: counts.other,
      pct: Math.round((counts.other / total) * 100),
      color: "#A855F7",
    },
  ];
}

export interface SecurityRiskTierSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
  riskLabel: "Low Risk" | "Medium Risk" | "High Risk";
}

export function computeSecurityRiskTiers(
  changes: ChangeEvent[],
  findings: SecurityFinding[]
): SecurityRiskTierSummary {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;

  for (const f of findings) {
    if (f.severity === "critical") {
      critical += 1;
    } else if (f.severity === "warning") {
      if (f.category === "TLS Certificate" || f.category === "SSH Trust" || f.category === "Risky Port") {
        high += 1;
      } else {
        medium += 1;
      }
    } else {
      medium += 1;
    }
  }

  for (const ev of changes) {
    if (ev.severity === "warning") {
      medium += 1;
    } else if (ev.severity === "info") {
      low += 1;
    }
  }

  const total = critical + high + medium + low;
  const riskLabel: SecurityRiskTierSummary["riskLabel"] =
    critical > 0 ? "High Risk" : high > 0 || medium > 3 ? "Medium Risk" : "Low Risk";

  return { critical, high, medium, low, total, riskLabel };
}

export function computeOsDistribution(assets: Asset[]) {
  const counts = { linux: 0, windows: 0, netos: 0, other: 0 };
  for (const a of assets) {
    const fam = `${a.os_family || ""} ${a.os_version || ""}`.toLowerCase();
    const isNetRole = a.role === "switch" || a.role === "router" || a.role === "firewall" || a.role === "ap";
    if (fam.includes("windows")) {
      counts.windows += 1;
    } else if (
      isNetRole ||
      fam.includes("ios") ||
      fam.includes("nx-os") ||
      fam.includes("junos") ||
      fam.includes("routeros") ||
      fam.includes("eos")
    ) {
      counts.netos += 1;
    } else if (fam.includes("linux") || fam.includes("ubuntu") || fam.includes("debian") || fam.includes("centos") || fam.includes("rhel") || fam.includes("mac")) {
      counts.linux += 1;
    } else {
      counts.other += 1;
    }
  }
  const total = Math.max(1, assets.length);
  return [
    {
      key: "linux",
      label: "Servers / Linux",
      count: counts.linux,
      pct: Math.round((counts.linux / total) * 100),
      color: "#3B82F6",
    },
    {
      key: "windows",
      label: "Windows PCs",
      count: counts.windows,
      pct: Math.round((counts.windows / total) * 100),
      color: "#22C55E",
    },
    {
      key: "netos",
      label: "Network OS",
      count: counts.netos,
      pct: Math.round((counts.netos / total) * 100),
      color: "#F59E0B",
    },
    {
      key: "other",
      label: "IoT / Unknown",
      count: counts.other,
      pct: Math.round((counts.other / total) * 100),
      color: "#A855F7",
    },
  ];
}
