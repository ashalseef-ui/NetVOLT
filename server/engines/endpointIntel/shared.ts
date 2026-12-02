export const PORT_SERVICE_HINTS: Record<number, string> = {
  22: "SSH",
  53: "DNS",
  80: "HTTP",
  102: "S7comm PLC",
  161: "SNMP",
  389: "LDAP",
  443: "HTTPS",
  445: "SMB",
  502: "Modbus/TCP",
  623: "IPMI",
  1433: "MSSQL",
  1883: "MQTT",
  3306: "MySQL",
  3389: "RDP",
  4840: "OPC-UA",
  5432: "PostgreSQL",
  5985: "WinRM HTTP",
  5986: "WinRM HTTPS",
  6379: "Redis",
  8080: "HTTP-Alt",
  8883: "MQTT/TLS",
  9200: "Elasticsearch",
  20000: "DNP3",
  27017: "MongoDB",
  44818: "EtherNet/IP CIP",
  47808: "BACnet/IP",
};

export function normText(s: string): string {
  return s.trim().toLowerCase().replace(/\s+/g, " ");
}

export function modalValue(values: string[]): string {
  const counts = new Map<string, { raw: string; count: number }>();
  for (const v of values) {
    const t = v.trim();
    if (!t) continue;
    const key = t.toLowerCase();
    const prev = counts.get(key);
    if (prev) prev.count++;
    else counts.set(key, { raw: t, count: 1 });
  }
  let best = "";
  let bestCount = 0;
  for (const entry of counts.values()) {
    if (entry.count > bestCount) {
      best = entry.raw;
      bestCount = entry.count;
    }
  }
  return best;
}

export function compareVersionStrings(a: string, b: string): number {
  const pa = a
    .replace(/^[^0-9]*/, "")
    .split(/[.\-_+:~]/)
    .map((x) => parseInt(x, 10))
    .filter((n) => Number.isFinite(n));
  const pb = b
    .replace(/^[^0-9]*/, "")
    .split(/[.\-_+:~]/)
    .map((x) => parseInt(x, 10))
    .filter((n) => Number.isFinite(n));
  const len = Math.max(pa.length, pb.length);
  if (len === 0) return a.localeCompare(b);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va > vb) return 1;
    if (va < vb) return -1;
  }
  return 0;
}
