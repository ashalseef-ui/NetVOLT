import { lookupMacVendor } from "../../core/net/oui.js";
import { CredentialProfileSecret, ScanLogEntry, ScanTask } from "../../core/types/domain.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { DiffEngine } from "../assets/diff.engine.js";
import { normalizeMacAddress } from "../auth/input.sanitizer.js";
import { CredentialsRepo } from "../credentials/credentials.repo.js";
import { readKernelArpTable } from "./collectors/arp/arp.collector.js";
import { reverseLookupIp } from "./collectors/icmp/icmp.collector.js";
import { fetchUpnpDeviceDescription } from "./collectors/udp/udp.collector.js";
import { UdpDiscoveryInfo } from "./collectors/udp/udp.types.js";
import { inferRoleFromPorts, ResolvedVaultCredential } from "./host.scanner.js";

export interface LoadedScanCredentials {
  credKind: string | null;
  credSecret: CredentialProfileSecret | null;
  candidateCredentials: ResolvedVaultCredential[];
}

export function loadCandidateCredentialsForScan(
  credentialsRepo: CredentialsRepo,
  scan: ScanTask,
  onLog: (level: ScanLogEntry["level"], message: string) => void
): LoadedScanCredentials {
  let credKind: string | null = null;
  let credSecret: CredentialProfileSecret | null = null;
  const candidateCredentials: ResolvedVaultCredential[] = [];
  const rawCredSelection = scan.credential_profile_id?.trim() || "";

  if (rawCredSelection === "__none__") {
    return { credKind, credSecret, candidateCredentials };
  }

  const summaries = credentialsRepo.listCredentialSummaries();
  const tryDecryptSummary = (id: string, nameHint?: string) => {
    const decrypted = credentialsRepo.getDecryptedCredential(id);
    if (
      decrypted &&
      (decrypted.kind === "ssh" ||
        decrypted.kind === "winrm" ||
        decrypted.kind === "snmp_v1v2" ||
        decrypted.kind === "snmp_v3")
    ) {
      candidateCredentials.push({
        id,
        name: nameHint || id,
        kind: decrypted.kind,
        secret: decrypted.secret,
      });
      return decrypted;
    }
    return null;
  };

  try {
    if (rawCredSelection && rawCredSelection !== "__auto__") {
      const summaryMeta = summaries.find((s) => s.id === rawCredSelection);
      const primary = tryDecryptSummary(rawCredSelection, summaryMeta?.name);
      if (primary) {
        credKind = primary.kind;
        credSecret = primary.secret;
      }
      if (scan.methods.includes("snmp")) {
        for (const s of summaries) {
          if (s.id === rawCredSelection) continue;
          if (s.kind === "snmp_v1v2" || s.kind === "snmp_v3") {
            tryDecryptSummary(s.id, s.name);
          }
        }
      }
    } else {
      for (const s of summaries) {
        tryDecryptSummary(s.id, s.name);
      }
      if (candidateCredentials.length > 0) {
        credKind = candidateCredentials[0].kind;
        credSecret = candidateCredentials[0].secret;
      }
    }
  } catch (err: any) {
    onLog("warn", `Credential decrypt warning: ${err?.message || "Vault locked"}`);
  }

  if (candidateCredentials.length > 0) {
    onLog(
      "info",
      `Loaded ${candidateCredentials.length} encrypted Vault profile(s) for multi-protocol endpoint collection.`
    );
  }

  return { credKind, credSecret, candidateCredentials };
}

export async function reconcilePostProbeLanAssets(params: {
  ips: string[];
  scan: ScanTask;
  discoveredIps: Set<string>;
  lanUdpHints: Map<string, UdpDiscoveryInfo>;
  snapshotRetention: number;
  assetsRepo: AssetsRepo;
  diffEngine: DiffEngine;
  signal?: AbortSignal;
}): Promise<void> {
  const { ips, scan, discoveredIps, lanUdpHints, snapshotRetention, assetsRepo, diffEngine, signal } = params;
  if (signal?.aborted) return;

  const postProbeArp = await readKernelArpTable();
  const targetSet = new Set(ips);

  for (const ip of targetSet) {
    if (signal?.aborted) return;
    const arpEntry = postProbeArp.get(ip);
    const lanHint = lanUdpHints.get(ip);

    if (discoveredIps.has(ip)) {
      const existing = assetsRepo.getByIp(ip);
      if (existing && (!existing.mac || existing.mac === "Unknown" || existing.mac === "N/A") && arpEntry) {
        const normMac = normalizeMacAddress(arpEntry.mac);
        const vendor = lookupMacVendor(normMac);
        const nextRole =
          existing.role === "unknown"
            ? inferRoleFromPorts(existing.open_ports, existing.hostname, vendor, existing.os_family)
            : existing.role;
        assetsRepo.mergeDiscoveredAsset(ip, {
          mac: normMac,
          vendor,
          role: nextRole,
          sourceMethod: "arp-post",
        });
      }
    } else if (
      (scan.methods.includes("arp") || scan.methods.includes("udp_discovery")) &&
      (arpEntry || lanHint)
    ) {
      const normMac = arpEntry ? normalizeMacAddress(arpEntry.mac) : undefined;
      const vendor = normMac ? lookupMacVendor(normMac) : undefined;
      let upnpMeta: Partial<UdpDiscoveryInfo> | null = null;
      if (lanHint?.ssdpLocation && (!lanHint.manufacturer || !lanHint.model)) {
        upnpMeta = await fetchUpnpDeviceDescription(lanHint.ssdpLocation, ip);
      }
      if (signal?.aborted) return;
      const resolvedHost =
        lanHint?.mdnsHostname ||
        upnpMeta?.mdnsHostname ||
        lanHint?.netbiosName ||
        (await reverseLookupIp(ip)) ||
        "";
      const osFamily = lanHint?.osFamily;
      const inferredRole =
        lanHint?.roleHint ||
        upnpMeta?.roleHint ||
        inferRoleFromPorts([], resolvedHost, vendor || lanHint?.manufacturer || upnpMeta?.manufacturer, osFamily);

      const merged = assetsRepo.mergeDiscoveredAsset(ip, {
        hostname: resolvedHost,
        mac: normMac,
        vendor,
        role: inferredRole,
        os_family: osFamily,
        os_version: lanHint?.osVersion,
        manufacturer: lanHint?.manufacturer || upnpMeta?.manufacturer,
        model: lanHint?.model || upnpMeta?.model,
        serial_number: lanHint?.serialNumber || upnpMeta?.serialNumber,
        state: "up",
        sourceMethod: arpEntry && lanHint ? "arp+mdns-ssdp" : arpEntry ? "arp-post" : "mdns-ssdp",
      });
      diffEngine.captureAndDiff(merged, [], [], merged.open_ports, scan.id, snapshotRetention);
      discoveredIps.add(ip);
    }
  }
}
