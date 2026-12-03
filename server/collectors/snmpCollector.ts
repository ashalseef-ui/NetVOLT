import { CredentialProfileSecret } from "../types/domain.js";
import { parseSnmpWalkFixture } from "./snmp/mibParser.js";
import { createSnmpSession, getOidList, subtreeWalk } from "./snmp/session.js";
import {
  DEEP_WALK_SUBTREE_OIDS,
  SYSTEM_OIDS,
  SnmpCdpNeighbor,
  SnmpLldpNeighbor,
  SnmpWalkResult,
  SnmpWalkVarbind,
} from "./snmp/types.js";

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
  }
): Promise<SnmpWalkResult> {
  const session = createSnmpSession(ip, opts);
  try {
    const sysVarbinds = await getOidList(session, SYSTEM_OIDS);
    if (sysVarbinds.length === 0) {
      return parseSnmpWalkFixture([]);
    }
    if (!opts.deepWalk) {
      return parseSnmpWalkFixture(sysVarbinds);
    }

    const walked: SnmpWalkVarbind[] = [...sysVarbinds];
    for (const base of DEEP_WALK_SUBTREE_OIDS) {
      const chunk = await subtreeWalk(session, base);
      walked.push(...chunk);
    }
    return parseSnmpWalkFixture(walked);
  } finally {
    try {
      session.close();
    } catch {
      // ignore close errors
    }
  }
}
