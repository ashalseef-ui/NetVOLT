export * from "../../shared/types.js";

export interface FdbEntry {
  id: string;
  switch_asset_id: string;
  interface_id: string | null;
  if_index: number | null;
  port_name: string;
  mac_address: string;
  vlan_id: number | null;
  missed_scans: number;
  stale: boolean;
  first_seen: string;
  last_seen: string;
}

export interface ArpEntry {
  id: string;
  router_asset_id: string;
  ip_address: string;
  mac_address: string;
  interface_name: string;
  missed_scans: number;
  stale: boolean;
  last_seen: string;
}

export interface LicensePool {
  id: string;
  software_pattern: string;
  vendor: string;
  purchased_seats: number;
  license_key_masked: string;
  notes: string;
  updated_at: string;
}

export interface AssetSnapshot {
  id: string;
  asset_id: string;
  scan_id: string | null;
  hardware_hash: string;
  software_hash: string;
  ports_hash: string;
  snapshot_json: string;
  created_at: string;
}

export interface GoldenBaselinePin {
  cohort_key: string;
  golden_asset_id: string;
  notes: string;
  updated_at: string;
}

export interface CredentialProfileSecret {
  community?: string;
  username?: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  authProtocol?: "none" | "md5" | "sha" | "sha256";
  authKey?: string;
  privProtocol?: "none" | "des" | "aes";
  privKey?: string;
  domain?: string;
  useHttps?: boolean;
  allowSelfSigned?: boolean;
}

export interface AppSettings {
  stale_after_scans: number;
  purge_after_days: number;
  snapshot_retention: number;
  max_cidr_hosts: number;
  scan_concurrency: number;
  ai_model: string;
  bind_host: string;
}
