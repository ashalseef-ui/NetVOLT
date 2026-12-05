import { CredentialProfileSecret } from "../../../../core/types/domain.js";
import { parseSnmpWalkFixture } from "./mib.parser.js";
import { createSnmpSession, getOidList, subtreeWalk } from "./snmp.session.js";
import {
  DEEP_WALK_SUBTREE_OIDS,
  SYSTEM_OIDS,
  SnmpCdpNeighbor,
  SnmpLldpNeighbor,
  SnmpWalkResult,
  SnmpWalkVarbind,
} from "./snmp.types.js";

export type {
  SnmpCdpNeighbor,
  SnmpLldpNeighbor,
  SnmpWalkResult,
  SnmpWalkVarbind,
};
export { parseSnmpWalkFixture };

export async function walkSnmpDevice(
  ip: string,
  opts: {
    version?: "1" | "2c" | "3";
    community?: string;
    v3?: CredentialProfileSecret;
    deepWalk?: boolean;
    signal?: AbortSignal;
  }
): Promise<SnmpWalkResult> {
  const runForVersion = async (
    ver: "1" | "2c" | "3",
    timing?: { timeoutMs?: number; retries?: number }
  ): Promise<SnmpWalkResult> => {
    const timeoutMs = timing?.timeoutMs ?? 1100;
    const retries = timing?.retries ?? 1;
    const session = createSnmpSession(ip, { ...opts, version: ver, timeoutMs, retries });
    const warnings: string[] = [];
    try {
      const sysRes = await getOidList(session, SYSTEM_OIDS, {
        isV3: ver === "3",
        timeoutMs,
        retries,
        signal: opts.signal,
      });
      if (sysRes.varbinds.length === 0) {
        const empty = parseSnmpWalkFixture([]);
        if (sysRes.error) empty.warnings = [sysRes.error];
        return empty;
      }
      if (!opts.deepWalk || opts.signal?.aborted) {
        return parseSnmpWalkFixture(sysRes.varbinds);
      }

      const walked: SnmpWalkVarbind[] = [...sysRes.varbinds];
      const queue = [...DEEP_WALK_SUBTREE_OIDS];
      // Walk subtrees sequentially on a single UDP session to avoid packet loss on flaky/OT switches
      while (queue.length > 0 && !opts.signal?.aborted) {
        const base = queue.shift();
        if (!base) break;
        const { varbinds, warning } = await subtreeWalk(session, base, { signal: opts.signal });
        walked.push(...varbinds);
        if (warning && warnings.length < 10) {
          warnings.push(warning);
        }
      }
      const parsed = parseSnmpWalkFixture(walked);
      if (warnings.length > 0) parsed.warnings = warnings;
      return parsed;
    } finally {
      try {
        session.close();
      } catch {
        // ignore close errors
      }
    }
  };

  const primaryVer = opts.version || "2c";
  const primaryRes = await runForVersion(primaryVer);
  if (primaryRes.reachable || opts.version || opts.signal?.aborted) {
    return primaryRes;
  }
  // Legacy switches/UPS/PLCs may respond to SNMPv1 when SNMPv2c fails or returns noSuchName
  return runForVersion("1", { timeoutMs: 800, retries: 0 });
}
