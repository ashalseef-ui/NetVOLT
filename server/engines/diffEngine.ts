import crypto from "crypto";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import {
  Asset,
  ChangeEvent,
  HardwareComponent,
  OpenPort,
  SoftwareItem,
} from "../types/domain.js";

interface NormalizedSnapshot {
  state: "up" | "down";
  ports: Array<{ port: number; protocol: string; name: string }>;
  hardware: Array<{ component_type: string; name: string; capacity_bytes: number | null; serial_number: string }>;
  software: Array<{ name: string; version: string; source_type: string }>;
}

function sha256(obj: unknown): string {
  return crypto.createHash("sha256").update(JSON.stringify(obj)).digest("hex").slice(0, 16);
}

/**
 * Compares current asset hardware, software, and open ports against the previous stored snapshot,
 * records granular ChangeEvent entries, and rotates bounded AssetSnapshots.
 */
export class DiffEngine {
  constructor(private auditRepo: AuditRepo) {}

  captureAndDiff(
    asset: Asset,
    hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>,
    software: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">>,
    ports: OpenPort[],
    scanId: string | null,
    retentionLimit = 10
  ): { events: ChangeEvent[] } {
    const current: NormalizedSnapshot = {
      state: asset.state,
      ports: ports
        .map((p) => ({ port: p.port, protocol: p.protocol, name: p.name }))
        .sort((a, b) => a.port - b.port),
      hardware: hardware
        .map((h) => ({
          component_type: h.component_type,
          name: h.name,
          capacity_bytes: h.capacity_bytes ?? null,
          serial_number: h.serial_number || "",
        }))
        .sort((a, b) => `${a.component_type}:${a.name}`.localeCompare(`${b.component_type}:${b.name}`)),
      software: software
        .map((s) => ({
          name: s.name,
          version: s.version || "",
          source_type: s.source_type || "package",
        }))
        .sort((a, b) => `${a.source_type}:${a.name}:${a.version}`.localeCompare(`${b.source_type}:${b.name}:${b.version}`)),
    };

    const hwHash = sha256(current.hardware);
    const swHash = sha256(current.software);
    const portsHash = sha256(current.ports);

    const previousSnap = this.auditRepo.getLatestSnapshot(asset.id);
    const pendingEvents: Array<Omit<ChangeEvent, "id" | "created_at">> = [];

    if (previousSnap) {
      let prev: NormalizedSnapshot | null = null;
      try {
        prev = JSON.parse(previousSnap.snapshot_json) as NormalizedSnapshot;
      } catch {
        prev = null;
      }

      if (prev) {
        // State transition
        if (prev.state !== current.state) {
          pendingEvents.push({
            asset_id: asset.id,
            asset_ip: asset.ip,
            asset_hostname: asset.hostname,
            event_type: "state_changed",
            severity: current.state === "down" ? "critical" : "info",
            summary: `Host transitioned ${prev.state.toUpperCase()} -> ${current.state.toUpperCase()}`,
            details_json: JSON.stringify({ from: prev.state, to: current.state }),
          });
        }

        // Open ports diff
        if (previousSnap.ports_hash !== portsHash) {
          const prevPortKeys = new Set(prev.ports.map((p) => `${p.protocol}/${p.port}`));
          const curPortKeys = new Set(current.ports.map((p) => `${p.protocol}/${p.port}`));

          for (const p of current.ports) {
            if (!prevPortKeys.has(`${p.protocol}/${p.port}`)) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "port_opened",
                severity: "warning",
                summary: `New port opened: ${p.port}/${p.protocol} (${p.name})`,
                details_json: JSON.stringify(p),
              });
            }
          }
          for (const p of prev.ports) {
            if (!curPortKeys.has(`${p.protocol}/${p.port}`)) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "port_closed",
                severity: "info",
                summary: `Port closed: ${p.port}/${p.protocol} (${p.name})`,
                details_json: JSON.stringify(p),
              });
            }
          }
        }

        // Hardware diff (only if hardware was previously collected)
        if (previousSnap.hardware_hash !== hwHash && (prev.hardware.length > 0 || current.hardware.length > 0)) {
          const prevHw = new Set(prev.hardware.map((h) => `${h.component_type}:${h.name}:${h.capacity_bytes}`));
          const curHw = new Set(current.hardware.map((h) => `${h.component_type}:${h.name}:${h.capacity_bytes}`));

          for (const h of current.hardware) {
            if (!prevHw.has(`${h.component_type}:${h.name}:${h.capacity_bytes}`)) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "hardware_changed",
                severity: "warning",
                summary: `Hardware added or modified: ${h.component_type.toUpperCase()} — ${h.name}`,
                details_json: JSON.stringify({ action: "added", item: h }),
              });
            }
          }
          for (const h of prev.hardware) {
            if (!curHw.has(`${h.component_type}:${h.name}:${h.capacity_bytes}`)) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "hardware_changed",
                severity: "warning",
                summary: `Hardware removed: ${h.component_type.toUpperCase()} — ${h.name}`,
                details_json: JSON.stringify({ action: "removed", item: h }),
              });
            }
          }
        }

        // Software diff (compare only non-empty package collections or deltas)
        if (previousSnap.software_hash !== swHash && (prev.software.length > 0 || current.software.length > 0)) {
          const prevByName = new Map<string, string>();
          for (const s of prev.software) {
            prevByName.set(`${s.source_type}:${s.name}`, s.version);
          }
          const curByName = new Map<string, string>();
          for (const s of current.software) {
            curByName.set(`${s.source_type}:${s.name}`, s.version);
          }

          for (const s of current.software) {
            const key = `${s.source_type}:${s.name}`;
            if (!prevByName.has(key)) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "software_installed",
                severity: s.source_type === "service" ? "warning" : "info",
                summary: `Installed ${s.source_type}: ${s.name}${s.version ? ` (${s.version})` : ""}`,
                details_json: JSON.stringify(s),
              });
            } else if (prevByName.get(key) !== s.version) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "software_updated",
                severity: "info",
                summary: `Updated ${s.name}: ${prevByName.get(key) || "unknown"} -> ${s.version || "unknown"}`,
                details_json: JSON.stringify({ name: s.name, from: prevByName.get(key), to: s.version }),
              });
            }
          }

          for (const s of prev.software) {
            const key = `${s.source_type}:${s.name}`;
            if (!curByName.has(key)) {
              pendingEvents.push({
                asset_id: asset.id,
                asset_ip: asset.ip,
                asset_hostname: asset.hostname,
                event_type: "software_removed",
                severity: "info",
                summary: `Removed ${s.source_type}: ${s.name}${s.version ? ` (${s.version})` : ""}`,
                details_json: JSON.stringify(s),
              });
            }
          }
        }
      }
    }

    // Only save a new snapshot if it is the first snapshot or hashes changed
    if (
      !previousSnap ||
      previousSnap.hardware_hash !== hwHash ||
      previousSnap.software_hash !== swHash ||
      previousSnap.ports_hash !== portsHash
    ) {
      this.auditRepo.saveSnapshot(
        {
          asset_id: asset.id,
          scan_id: scanId,
          hardware_hash: hwHash,
          software_hash: swHash,
          ports_hash: portsHash,
          snapshot_json: JSON.stringify(current),
        },
        retentionLimit
      );
    }

    const events = this.auditRepo.recordChangeEvents(pendingEvents);
    return { events };
  }
}
