import crypto from "crypto";
import { SqliteDriver } from "../sqliteDriver.js";
import {
  CmdbConnection,
  CmdbConnectionType,
  CmdbLocation,
  CmdbLocationType,
  CmdbRack,
} from "../../types/domain.js";
import { sanitizeNetworkText } from "../../security/inputSanitizer.js";

export class CmdbRepo {
  constructor(private db: SqliteDriver) {}

  listLocations(): CmdbLocation[] {
    return this.db
      .prepare("SELECT * FROM cmdb_locations ORDER BY location_type, name ASC")
      .all<CmdbLocation>();
  }

  createLocation(input: {
    parent_id?: string | null;
    name: string;
    location_type: CmdbLocationType;
    address?: string;
    notes?: string;
  }): CmdbLocation {
    const id = `loc-${crypto.randomBytes(6).toString("hex")}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO cmdb_locations (id, parent_id, name, location_type, address, notes, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.parent_id ?? null,
        sanitizeNetworkText(input.name, 128),
        input.location_type,
        sanitizeNetworkText(input.address || "", 256),
        sanitizeNetworkText(input.notes || "", 1024),
        created_at
      );
    return this.db.prepare("SELECT * FROM cmdb_locations WHERE id = ?").get<CmdbLocation>(id)!;
  }

  deleteLocation(id: string): boolean {
    return this.db.prepare("DELETE FROM cmdb_locations WHERE id = ?").run(id).changes > 0;
  }

  listRacks(): CmdbRack[] {
    return this.db
      .prepare("SELECT * FROM cmdb_racks ORDER BY name ASC")
      .all<CmdbRack>();
  }

  createRack(input: {
    location_id: string;
    name: string;
    total_u?: number;
    power_capacity_w?: number;
    notes?: string;
  }): CmdbRack {
    const id = `rck-${crypto.randomBytes(6).toString("hex")}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO cmdb_racks (id, location_id, name, total_u, power_capacity_w, notes, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.location_id,
        sanitizeNetworkText(input.name, 128),
        Math.max(1, Math.min(60, Number(input.total_u || 42))),
        Math.max(0, Number(input.power_capacity_w || 5000)),
        sanitizeNetworkText(input.notes || "", 1024),
        created_at
      );
    return this.db.prepare("SELECT * FROM cmdb_racks WHERE id = ?").get<CmdbRack>(id)!;
  }

  deleteRack(id: string): boolean {
    // Clear rack assignments on assets placed inside this rack cleanly
    this.db
      .prepare("UPDATE assets SET rack_id = NULL, rack_u_start = NULL, rack_u_height = NULL WHERE rack_id = ?")
      .run(id);
    return this.db.prepare("DELETE FROM cmdb_racks WHERE id = ?").run(id).changes > 0;
  }

  listConnections(): CmdbConnection[] {
    return this.db
      .prepare("SELECT * FROM cmdb_connections ORDER BY created_at DESC")
      .all<CmdbConnection>();
  }

  createConnection(input: {
    name: string;
    connection_type: CmdbConnectionType;
    source_asset_id: string;
    source_port: string;
    target_asset_id: string;
    target_port: string;
    vlan_id?: number | null;
    bandwidth_mbps?: number | null;
    notes?: string;
  }): CmdbConnection {
    const id = `con-${crypto.randomBytes(6).toString("hex")}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO cmdb_connections (
          id, name, connection_type, source_asset_id, source_port,
          target_asset_id, target_port, vlan_id, bandwidth_mbps, notes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        input.connection_type,
        input.source_asset_id,
        sanitizeNetworkText(input.source_port, 128),
        input.target_asset_id,
        sanitizeNetworkText(input.target_port, 128),
        input.vlan_id ?? null,
        input.bandwidth_mbps ?? null,
        sanitizeNetworkText(input.notes || "", 1024),
        created_at
      );
    return this.db.prepare("SELECT * FROM cmdb_connections WHERE id = ?").get<CmdbConnection>(id)!;
  }

  deleteConnection(id: string): boolean {
    return this.db.prepare("DELETE FROM cmdb_connections WHERE id = ?").run(id).changes > 0;
  }
}
