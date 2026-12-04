import { Asset } from "../types/netvolt";

const RECENT_ASSETS_KEY = "netvolt_recent_assets_v1";
const SAVED_FILTERS_KEY = "netvolt_saved_filters_v1";

export interface RecentAssetEntry {
  ip: string;
  hostname: string;
  role: string;
  viewedAt: string;
}

export interface SavedFilterPreset {
  id: string;
  scope: "topology" | "assets";
  name: string;
  payload: Record<string, string | string[]>;
}

export function formatHumanError(err: unknown, fallback = "Operation failed"): string {
  const raw =
    typeof err === "string"
      ? err
      : err && typeof err === "object" && "message" in err
      ? String((err as { message?: unknown }).message || "")
      : "";

  const msg = raw.trim();
  if (!msg) return fallback;

  if (/Failed to fetch|NetworkError|ECONNREFUSED/i.test(msg)) {
    return "Unable to reach the local NetVOLT collector service. Verify the server is running on port 3000.";
  }
  if (/401|Unauthorized|Authentication required/i.test(msg)) {
    return "Your session has expired or requires sign-in. Authenticate again to continue.";
  }
  if (/403|Admin access required|viewer/i.test(msg)) {
    return "This action requires an Administrator session. Read-only viewer accounts cannot modify inventory or launch scans.";
  }
  if (/429|Too many|rate limit/i.test(msg)) {
    return "Too many rapid attempts. Wait a brief moment before retrying.";
  }
  if (/409|requires_confirmation/i.test(msg)) {
    return "Target range exceeds safety thresholds and requires explicit confirmation.";
  }
  if (/vault.*lock|master.*key/i.test(msg)) {
    return "The encrypted credentials vault is currently locked. Unlock it under Vault before running credentialed audits.";
  }
  if (/winrm|powershell/i.test(msg)) {
    return `WinRM probe could not authenticate cleanly (${msg}). Verify WinRM HTTPS/port 5985-5986 reachability and vault credentials.`;
  }
  if (/SQLITE_BUSY/i.test(msg)) {
    return "Local SQLite database is briefly busy writing scan telemetry. Please retry in a second.";
  }
  return msg;
}

export function getRecentAssets(): RecentAssetEntry[] {
  try {
    const raw = localStorage.getItem(RECENT_ASSETS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 8) : [];
  } catch {
    return [];
  }
}

export function recordRecentAsset(asset: Pick<Asset, "ip" | "hostname" | "role">): void {
  try {
    const current = getRecentAssets();
    const entry: RecentAssetEntry = {
      ip: asset.ip,
      hostname: asset.hostname || asset.ip,
      role: asset.role || "unknown",
      viewedAt: new Date().toISOString(),
    };
    const next = [entry, ...current.filter((item) => item.ip !== asset.ip)].slice(0, 8);
    localStorage.setItem(RECENT_ASSETS_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
}

export function getSavedFilters(scope: "topology" | "assets"): SavedFilterPreset[] {
  try {
    const raw = localStorage.getItem(SAVED_FILTERS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((p) => p && p.scope === scope);
  } catch {
    return [];
  }
}

export function saveFilterPreset(preset: SavedFilterPreset): SavedFilterPreset[] {
  try {
    const raw = localStorage.getItem(SAVED_FILTERS_KEY);
    const parsed: SavedFilterPreset[] = raw ? JSON.parse(raw) : [];
    const next = [
      preset,
      ...parsed.filter((p) => !(p.scope === preset.scope && p.name === preset.name)),
    ].slice(0, 20);
    localStorage.setItem(SAVED_FILTERS_KEY, JSON.stringify(next));
    return next.filter((p) => p.scope === preset.scope);
  } catch {
    return [];
  }
}

export function deleteSavedFilterPreset(
  id: string,
  scope: "topology" | "assets"
): SavedFilterPreset[] {
  try {
    const raw = localStorage.getItem(SAVED_FILTERS_KEY);
    const parsed: SavedFilterPreset[] = raw ? JSON.parse(raw) : [];
    const next = parsed.filter((p) => p.id !== id);
    localStorage.setItem(SAVED_FILTERS_KEY, JSON.stringify(next));
    return next.filter((p) => p.scope === scope);
  } catch {
    return [];
  }
}

export function clearCockpitLocalCache(): void {
  try {
    localStorage.removeItem(RECENT_ASSETS_KEY);
    localStorage.removeItem(SAVED_FILTERS_KEY);
    localStorage.removeItem("netvolt_recent_traces");
  } catch {
    // ignore storage errors
  }
}

