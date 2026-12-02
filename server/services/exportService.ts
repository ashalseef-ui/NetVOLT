import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { escapeCsvCell, escapeHtml, escapeXml } from "../security/inputSanitizer.js";

export class ExportService {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo,
    private auditRepo: AuditRepo
  ) {}

  buildInventoryJson() {
    const assets = this.assetsRepo.listAll();
    const links = this.networkRepo.listTopologyLinks();
    const changes = this.auditRepo.listChangeEvents(undefined, 200);
    return JSON.stringify(
      {
        exported_at: new Date().toISOString(),
        total_assets: assets.length,
        total_links: links.length,
        assets,
        topology_links: links,
        recent_changes: changes,
      },
      null,
      2
    );
  }

  buildInventoryCsv(): string {
    const assets = this.assetsRepo.listAll();
    const header = [
      "IP",
      "Hostname",
      "MAC",
      "Vendor",
      "Role",
      "OS",
      "Architecture",
      "Kernel",
      "Firmware",
      "DomainWorkgroup",
      "Uptime",
      "Model",
      "Serial",
      "AssetTag",
      "State",
      "Lifecycle",
      "LatencyMs",
      "OpenPorts",
      "IndustrialProtocols",
      "Source",
      "LastSeen",
    ].join(",");

    const lines = assets.map((a) =>
      [
        escapeCsvCell(a.ip),
        escapeCsvCell(a.hostname),
        escapeCsvCell(a.mac),
        escapeCsvCell(a.vendor),
        escapeCsvCell(a.role),
        escapeCsvCell(a.os_version || a.os_family),
        escapeCsvCell(a.architecture || ""),
        escapeCsvCell(a.kernel_version || ""),
        escapeCsvCell(a.firmware_version || ""),
        escapeCsvCell(a.domain_workgroup || ""),
        escapeCsvCell(a.uptime || ""),
        escapeCsvCell(`${a.manufacturer} ${a.model}`.trim()),
        escapeCsvCell(a.serial_number),
        escapeCsvCell(a.asset_tag),
        escapeCsvCell(a.state),
        escapeCsvCell(a.lifecycle_state),
        escapeCsvCell(a.latency_ms ?? ""),
        escapeCsvCell(a.open_ports.map((p) => `${p.port}/${p.name}`).join(";")),
        escapeCsvCell(
          (a.industrial_info || [])
            .map((r) => `${r.protocol}:${r.productName || r.deviceType || r.port}`)
            .join(";")
        ),
        escapeCsvCell(a.source),
        escapeCsvCell(a.last_seen),
      ].join(",")
    );

    return `${header}\n${lines.join("\n")}\n`;
  }

  buildGraphMl(): string {
    const assets = this.assetsRepo.listAll();
    const links = this.networkRepo.listTopologyLinks();

    const nodes = assets
      .map(
        (a) => `    <node id="${escapeXml(a.id)}">
      <data key="ip">${escapeXml(a.ip)}</data>
      <data key="label">${escapeXml(a.hostname || a.ip)}</data>
      <data key="role">${escapeXml(a.role)}</data>
      <data key="vendor">${escapeXml(a.vendor)}</data>
    </node>`
      )
      .join("\n");

    const edges = links
      .map(
        (l) => `    <edge id="${escapeXml(l.id)}" source="${escapeXml(l.source_asset_id)}" target="${escapeXml(l.target_asset_id)}">
      <data key="protocol">${escapeXml(l.protocol)}</data>
      <data key="link_type">${escapeXml(l.link_type)}</data>
      <data key="ports">${escapeXml(`${l.source_port_name} -> ${l.target_port_name}`)}</data>
    </edge>`
      )
      .join("\n");

    return `<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns">
  <key id="ip" for="node" attr.name="ip" attr.type="string"/>
  <key id="label" for="node" attr.name="label" attr.type="string"/>
  <key id="role" for="node" attr.name="role" attr.type="string"/>
  <key id="vendor" for="node" attr.name="vendor" attr.type="string"/>
  <key id="protocol" for="edge" attr.name="protocol" attr.type="string"/>
  <key id="link_type" for="edge" attr.name="link_type" attr.type="string"/>
  <key id="ports" for="edge" attr.name="ports" attr.type="string"/>
  <graph id="NetVOLT" edgedefault="undirected">
${nodes}
${edges}
  </graph>
</graphml>`;
  }

  buildPrintableHtmlReport(reportType: "inventory" | "licenses" | "changes"): string {
    const assets = this.assetsRepo.listAll();
    const software = this.auditRepo.listSoftware();
    const pools = this.auditRepo.listLicensePools();
    const changes = this.auditRepo.listChangeEvents(undefined, 250);
    const now = new Date().toISOString();

    let bodyHtml = "";
    let title = "NetVOLT Network Audit Report";

    if (reportType === "inventory") {
      title = "NetVOLT Asset & Hardware Inventory Report";
      bodyHtml = `
        <table>
          <thead><tr><th>IP Address</th><th>Hostname</th><th>Role</th><th>MAC &amp; Vendor</th><th>OS / Kernel / Firmware</th><th>Hardware &amp; Serial</th><th>Ports &amp; OT</th><th>Status</th></tr></thead>
          <tbody>
            ${assets
              .map(
                (a) => `<tr>
                  <td class="mono">${escapeHtml(a.ip)}</td>
                  <td>${escapeHtml(a.hostname)}${a.domain_workgroup ? `<br/><span class="muted">${escapeHtml(a.domain_workgroup)}</span>` : ""}</td>
                  <td>${escapeHtml(a.role)}</td>
                  <td class="mono">${escapeHtml(a.mac)}<br/><span class="muted">${escapeHtml(a.vendor)}</span></td>
                  <td>${escapeHtml(a.os_version || a.os_family)}${a.architecture ? ` (${escapeHtml(a.architecture)})` : ""}<br/><span class="muted">${escapeHtml([a.kernel_version, a.firmware_version ? `FW ${a.firmware_version}` : ""].filter(Boolean).join(" · "))}</span></td>
                  <td>${escapeHtml(`${a.manufacturer} ${a.model}`.trim())}<br/><span class="mono muted">${escapeHtml(a.serial_number)}</span></td>
                  <td class="mono">${escapeHtml(a.open_ports.map((p) => `${p.port}/${p.name}`).join(", "))}${(a.industrial_info || []).length ? `<br/><span class="muted">${escapeHtml(a.industrial_info.map((r) => r.protocol.toUpperCase()).join(", "))}</span>` : ""}</td>
                  <td>${escapeHtml(a.state.toUpperCase())} (${escapeHtml(a.lifecycle_state)})</td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>`;
    } else if (reportType === "licenses") {
      title = "NetVOLT Software & License Compliance Report";
      const rows = pools.map((pool) => {
        const rx = pool.software_pattern.toLowerCase();
        const used = new Set(
          software
            .filter((s) => s.name.toLowerCase().includes(rx))
            .map((s) => s.asset_id)
        ).size;
        const status =
          used > pool.purchased_seats
            ? "Shortage"
            : used >= pool.purchased_seats * 0.9
            ? "Warning"
            : "Compliant";
        return `<tr>
          <td>${escapeHtml(pool.software_pattern)}</td>
          <td>${escapeHtml(pool.vendor)}</td>
          <td class="mono">${pool.purchased_seats}</td>
          <td class="mono">${used}</td>
          <td>${escapeHtml(status)}</td>
          <td class="mono">${escapeHtml(pool.license_key_masked)}</td>
        </tr>`;
      });
      bodyHtml = `
        <table>
          <thead><tr><th>Software Pattern</th><th>Vendor</th><th>Purchased Seats</th><th>Detected Installs</th><th>Compliance</th><th>Key Mask</th></tr></thead>
          <tbody>${rows.join("")}</tbody>
        </table>`;
    } else {
      title = "NetVOLT Hardware & Software Change Timeline Report";
      bodyHtml = `
        <table>
          <thead><tr><th>Timestamp</th><th>Host</th><th>Event Type</th><th>Severity</th><th>Summary</th></tr></thead>
          <tbody>
            ${changes
              .map(
                (c) => `<tr>
                  <td class="mono">${escapeHtml(c.created_at)}</td>
                  <td class="mono">${escapeHtml(c.asset_hostname)} (${escapeHtml(c.asset_ip)})</td>
                  <td>${escapeHtml(c.event_type)}</td>
                  <td>${escapeHtml(c.severity.toUpperCase())}</td>
                  <td>${escapeHtml(c.summary)}</td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>`;
    }

    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px; }
  h1 { margin: 0 0 4px; font-size: 20px; }
  .meta { color: #475569; font-size: 12px; margin-bottom: 20px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  .mono { font-family: ui-monospace, monospace; font-variant-numeric: tabular-nums; }
  .muted { color: #64748b; font-size: 11px; }
</style>
</head>
<body>
  <h1>${escapeHtml(title)}</h1>
  <div class="meta">Generated by NetVOLT at ${escapeHtml(now)} &middot; Assets: ${assets.length}</div>
  ${bodyHtml}
</body>
</html>`;
  }
}
