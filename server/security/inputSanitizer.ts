/**
 * Sanitizes untrusted network strings (banners, SNMP sysDescr, hostnames, software names)
 * before storing, rendering in HTML reports, or exporting to CSV/XML.
 */

export function sanitizeNetworkText(input: unknown, maxLen = 512): string {
  if (input === null || input === undefined) return "";
  const str = String(input)
    // Strip ASCII control chars except tab/space
    .replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, " ")
    .trim();
  return str.length > maxLen ? str.slice(0, maxLen) : str;
}

export function escapeHtml(input: unknown): string {
  const str = sanitizeNetworkText(input, 4096);
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function escapeCsvCell(input: unknown): string {
  let str = sanitizeNetworkText(input, 4096);
  // Neutralize spreadsheet formula injection when exported to Excel/LibreOffice
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

export function escapeXml(input: unknown): string {
  const str = sanitizeNetworkText(input, 4096);
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function normalizeMacAddress(raw: string): string {
  const clean = raw.trim().toUpperCase().replace(/[^0-9A-F]/g, "");
  if (clean.length !== 12) return raw.trim().toUpperCase();
  return clean.match(/.{2}/g)!.join(":");
}

/**
 * Masks SNMP v1/v2c community strings prior to persistence, API responses, and SSE streams.
 * Preserves "public" so default uncredentialed scans remain distinguishable from private strings.
 */
export function maskSnmpCommunity(community?: string | null): string {
  if (!community || !community.trim()) return "public";
  const trimmed = community.trim();
  if (trimmed === "public" || trimmed === "••••") return trimmed;
  return "••••";
}
