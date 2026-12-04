import { execFile } from "child_process";
import os from "os";
import { promisify } from "util";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { PortMapper } from "./portMapper.js";
import { cidrContainsIp, isValidIPv4 } from "../ipRange.js";
import { Asset, IpRouteEntry, L3PathHop, L3PathTraceResult } from "../types/domain.js";

const execFileAsync = promisify(execFile);

function findLongestPrefixRoute(routes: IpRouteEntry[], destIp: string): IpRouteEntry | null {
  const candidates = routes
    .filter((r) => !r.stale && r.cidr && cidrContainsIp(r.cidr, destIp))
    .sort((a, b) => b.prefix_len - a.prefix_len || a.metric - b.metric);
  return candidates[0] || null;
}

async function runLiveTraceroute(
  destIp: string
): Promise<Array<{ hop: number; ip: string; rttMs: number | null; rawLine: string }>> {
  if (!isValidIPv4(destIp)) {
    throw new Error("Live traceroute requires a valid IPv4 address");
  }

  const isWin = os.platform() === "win32";
  const commands: Array<{ bin: string; args: string[] }> = isWin
    ? [{ bin: "tracert", args: ["-d", "-h", "16", "-w", "1000", destIp] }]
    : [
        { bin: "traceroute", args: ["-n", "-w", "1", "-q", "1", "-m", "16", destIp] },
        { bin: "tracepath", args: ["-n", "-m", "16", destIp] },
      ];

  let stdout = "";
  for (const cmd of commands) {
    try {
      const res = await execFileAsync(cmd.bin, cmd.args, {
        timeout: 9000,
        maxBuffer: 512 * 1024,
      });
      if (res.stdout && res.stdout.trim()) {
        stdout = res.stdout;
        break;
      }
    } catch (err: any) {
      // Some traceroute binaries exit non-zero on partial hops; still capture stdout
      if (err?.stdout && String(err.stdout).trim()) {
        stdout = String(err.stdout);
        break;
      }
    }
  }

  if (!stdout.trim()) return [];

  const hops: Array<{ hop: number; ip: string; rttMs: number | null; rawLine: string }> = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    const hopMatch = line.match(/^(\d+)[:\s]+(.+)$/);
    if (!hopMatch) continue;
    const hopNum = Number(hopMatch[1]);
    const rest = hopMatch[2];
    const ipMatch = rest.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    const rttMatch = rest.match(/(\d+(?:\.\d+)?)\s*ms/i);
    if (ipMatch && isValidIPv4(ipMatch[1])) {
      hops.push({
        hop: hopNum,
        ip: ipMatch[1],
        rttMs: rttMatch ? Number(rttMatch[1]) : null,
        rawLine: line,
      });
    } else if (rest.includes("*")) {
      hops.push({
        hop: hopNum,
        ip: "*",
        rttMs: null,
        rawLine: line,
      });
    }
  }
  return hops;
}

export class L3PathTracer {
  private portMapper: PortMapper;

  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo
  ) {
    this.portMapper = new PortMapper(assetsRepo, networkRepo);
  }

  async tracePath(input: {
    source_ip?: string;
    destination_ip: string;
    run_live_traceroute?: boolean;
  }): Promise<L3PathTraceResult> {
    const rawDest = (input.destination_ip || "").trim();
    const assets = this.assetsRepo.listAll();
    const interfaces = this.networkRepo.listInterfaces();
    const routes = this.networkRepo.listIpRoutes();
    const arpEntries = this.networkRepo.listArpEntries().filter((a) => !a.stale);

    const assetById = new Map<string, Asset>(assets.map((a) => [a.id, a]));
    const assetByIp = new Map<string, Asset>();
    for (const a of assets) assetByIp.set(a.ip, a);
    for (const iface of interfaces) {
      if (iface.ip_address && isValidIPv4(iface.ip_address) && !assetByIp.has(iface.ip_address)) {
        const owner = assetById.get(iface.asset_id);
        if (owner) assetByIp.set(iface.ip_address, owner);
      }
    }

    let destIp = rawDest;
    if (!isValidIPv4(destIp)) {
      const matched = assets.find(
        (a) =>
          a.hostname.toLowerCase() === rawDest.toLowerCase() ||
          a.id === rawDest
      );
      if (matched && isValidIPv4(matched.ip)) {
        destIp = matched.ip;
      } else {
        throw new Error("Destination must be a valid IPv4 address or known asset hostname");
      }
    }

    let sourceAsset: Asset | null = null;
    if (input.source_ip && input.source_ip.trim()) {
      const srcRaw = input.source_ip.trim();
      sourceAsset =
        assetByIp.get(srcRaw) ||
        assets.find(
          (a) =>
            a.id === srcRaw ||
            a.hostname.toLowerCase() === srcRaw.toLowerCase()
        ) ||
        null;
    }
    if (!sourceAsset) {
      // Pick best router/gateway/L3 anchor asset if caller omitted source
      sourceAsset =
        assets.find((a) => routes.some((r) => r.asset_id === a.id && !r.stale)) ||
        assets.find((a) => a.role === "router" || a.role === "firewall") ||
        assets[0] ||
        null;
    }

    const sourceIp = sourceAsset?.ip || (isValidIPv4(input.source_ip || "") ? input.source_ip!.trim() : "local");
    const ribHops: L3PathHop[] = [];
    const visitedAssets = new Set<string>();
    let currentAsset = sourceAsset;
    let reachedViaRib = false;

    for (let step = 1; step <= 16 && currentAsset; step++) {
      if (visitedAssets.has(currentAsset.id)) {
        ribHops.push({
          hop_number: step,
          asset_id: currentAsset.id,
          hostname: currentAsset.hostname || currentAsset.ip,
          ip: currentAsset.ip,
          egress_interface: "",
          ingress_subnet: "",
          matched_route_cidr: "",
          route_protocol: "loop-guard",
          next_hop_ip: "",
          metric: null,
          notes: "Routing loop detected across discovered RIBs; halted trace.",
        });
        break;
      }
      visitedAssets.add(currentAsset.id);

      const nodeIfaces = interfaces.filter((i) => i.asset_id === currentAsset!.id);
      const nodeRoutes = routes.filter((r) => r.asset_id === currentAsset!.id);

      // Check direct ownership of destination IP
      if (currentAsset.ip === destIp || nodeIfaces.some((i) => i.ip_address === destIp)) {
        ribHops.push({
          hop_number: step,
          asset_id: currentAsset.id,
          hostname: currentAsset.hostname || currentAsset.ip,
          ip: currentAsset.ip,
          egress_interface: nodeIfaces.find((i) => i.ip_address === destIp)?.name || "local",
          ingress_subnet: "",
          matched_route_cidr: `${destIp}/32`,
          route_protocol: "local",
          next_hop_ip: destIp,
          metric: 0,
          notes: "Destination host reached",
        });
        reachedViaRib = true;
        break;
      }

      // Check connected interface CIDR first
      const connectedIf = nodeIfaces.find(
        (i) => i.cidr && i.cidr.includes("/") && !i.cidr.endsWith("/32") && cidrContainsIp(i.cidr, destIp)
      );
      if (connectedIf) {
        const arp = arpEntries.find(
          (a) => a.ip_address === destIp && (!a.router_asset_id || a.router_asset_id === currentAsset!.id)
        ) || arpEntries.find((a) => a.ip_address === destIp);

        ribHops.push({
          hop_number: step,
          asset_id: currentAsset.id,
          hostname: currentAsset.hostname || currentAsset.ip,
          ip: currentAsset.ip,
          egress_interface: connectedIf.name,
          ingress_subnet: connectedIf.cidr || "",
          matched_route_cidr: connectedIf.cidr || "",
          route_protocol: "connected",
          next_hop_ip: destIp,
          metric: 0,
          arp_mac: arp?.mac_address || null,
          notes: arp ? `Directly connected · ARP ${arp.mac_address}` : "Directly connected subnet",
        });

        const finalAsset = assetByIp.get(destIp);
        if (finalAsset && finalAsset.id !== currentAsset.id) {
          ribHops.push({
            hop_number: step + 1,
            asset_id: finalAsset.id,
            hostname: finalAsset.hostname || finalAsset.ip,
            ip: finalAsset.ip,
            egress_interface: "host",
            ingress_subnet: connectedIf.cidr || "",
            matched_route_cidr: `${destIp}/32`,
            route_protocol: "destination",
            next_hop_ip: destIp,
            metric: 0,
            arp_mac:
              finalAsset.mac && finalAsset.mac !== "Unknown" && finalAsset.mac !== "N/A"
                ? finalAsset.mac
                : arp?.mac_address || null,
            notes: "Destination asset reached",
          });
        }
        reachedViaRib = true;
        break;
      }

      // Longest prefix match in RIB
      const matchedRoute = findLongestPrefixRoute(nodeRoutes, destIp);
      if (!matchedRoute) {
        // Fallback: try gateway link on current subnet if no explicit RIB was collected for this host
        const gwIface = nodeIfaces.find((i) => i.cidr && i.cidr.includes("/"));
        const subnetRoutes = assets.filter(
          (a) =>
            a.id !== currentAsset!.id &&
            (a.role === "router" || a.role === "firewall") &&
            gwIface?.cidr &&
            cidrContainsIp(gwIface.cidr, a.ip)
        );
        if (subnetRoutes[0] && !visitedAssets.has(subnetRoutes[0].id)) {
          const gw = subnetRoutes[0];
          ribHops.push({
            hop_number: step,
            asset_id: currentAsset.id,
            hostname: currentAsset.hostname || currentAsset.ip,
            ip: currentAsset.ip,
            egress_interface: gwIface?.name || "eth0",
            ingress_subnet: gwIface?.cidr || "",
            matched_route_cidr: "0.0.0.0/0 (inferred GW)",
            route_protocol: "gateway",
            next_hop_ip: gw.ip,
            metric: null,
            notes: `Forwarding to subnet gateway ${gw.hostname || gw.ip}`,
          });
          currentAsset = gw;
          continue;
        }
        break;
      }

      const nhIp = matchedRoute.next_hop;
      const arpForNh = nhIp
        ? arpEntries.find((a) => a.router_asset_id === currentAsset!.id && a.ip_address === nhIp) ||
          arpEntries.find((a) => a.ip_address === nhIp)
        : undefined;

      ribHops.push({
        hop_number: step,
        asset_id: currentAsset.id,
        hostname: currentAsset.hostname || currentAsset.ip,
        ip: currentAsset.ip,
        egress_interface: matchedRoute.interface_name || "unknown",
        ingress_subnet: "",
        matched_route_cidr: matchedRoute.cidr,
        route_protocol: matchedRoute.protocol,
        next_hop_ip: nhIp || destIp,
        metric: matchedRoute.metric,
        arp_mac: arpForNh?.mac_address || null,
        notes: nhIp ? `Next-hop ${nhIp}` : "On-link connected route",
      });

      if (!nhIp || nhIp === "0.0.0.0") {
        const finalAsset = assetByIp.get(destIp);
        if (finalAsset && !visitedAssets.has(finalAsset.id)) {
          ribHops.push({
            hop_number: step + 1,
            asset_id: finalAsset.id,
            hostname: finalAsset.hostname || finalAsset.ip,
            ip: finalAsset.ip,
            egress_interface: "host",
            ingress_subnet: matchedRoute.cidr,
            matched_route_cidr: `${destIp}/32`,
            route_protocol: "destination",
            next_hop_ip: destIp,
            metric: 0,
            notes: "Destination asset reached",
          });
        }
        reachedViaRib = true;
        break;
      }

      const nextAsset = assetByIp.get(nhIp) || null;
      if (!nextAsset) {
        ribHops.push({
          hop_number: step + 1,
          asset_id: null,
          hostname: nhIp,
          ip: nhIp,
          egress_interface: "",
          ingress_subnet: "",
          matched_route_cidr: matchedRoute.cidr,
          route_protocol: "external-hop",
          next_hop_ip: destIp,
          metric: null,
          arp_mac: arpForNh?.mac_address || null,
          notes: "Next-hop IP is outside discovered asset inventory",
        });
        break;
      }
      currentAsset = nextAsset;
    }

    // Optional live OS traceroute merge
    let liveHops: Array<{ hop: number; ip: string; rttMs: number | null; rawLine: string }> = [];
    if (input.run_live_traceroute) {
      liveHops = await runLiveTraceroute(destIp);
    }

    const combinedHops: L3PathHop[] =
      ribHops.length > 0
        ? ribHops.map((h) => {
            const liveMatch = liveHops.find((lh) => lh.ip === h.ip || lh.ip === h.next_hop_ip);
            return liveMatch && liveMatch.rttMs !== null ? { ...h, rtt_ms: liveMatch.rttMs } : h;
          })
        : liveHops.map((lh) => {
            const known = assetByIp.get(lh.ip);
            return {
              hop_number: lh.hop,
              asset_id: known?.id ?? null,
              hostname: known?.hostname || lh.ip,
              ip: lh.ip,
              egress_interface: "",
              ingress_subnet: "",
              matched_route_cidr: "",
              route_protocol: "live_traceroute",
              next_hop_ip: "",
              metric: null,
              rtt_ms: lh.rttMs,
              notes: lh.ip === "*" ? "No ICMP time-exceeded reply" : undefined,
            };
          });

    const liveReached = liveHops.some((lh) => lh.ip === destIp);
    const l2Match = this.portMapper.traceQuery(destIp)[0] || null;
    const mode: L3PathTraceResult["mode"] =
      ribHops.length > 0 && liveHops.length > 0
        ? "hybrid"
        : liveHops.length > 0
        ? "live_traceroute"
        : "rib";

    const reachable = reachedViaRib || liveReached;
    const summary =
      combinedHops.length === 0
        ? `No discovered L3 routes from ${sourceIp} to ${destIp}. Scan routers/firewalls with SNMP or endpoints with SSH/WinRM.`
        : reachable
        ? `Path resolved (${combinedHops.length} hop${combinedHops.length === 1 ? "" : "s"}) from ${sourceIp} to ${destIp}${l2Match ? ` terminating on ${l2Match.switch_name} port ${l2Match.port_name}` : ""}.`
        : `Partial L3 trace (${combinedHops.length} hop${combinedHops.length === 1 ? "" : "s"}) from ${sourceIp} toward ${destIp}; downstream gateway outside scanned scope.`;

    return {
      source_ip: sourceIp,
      destination_ip: destIp,
      mode,
      reachable,
      summary,
      hops: combinedHops,
      l2_destination_port: l2Match,
    };
  }
}
