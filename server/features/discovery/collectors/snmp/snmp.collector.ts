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
    const queue = [...DEEP_WALK_SUBTREE_OIDS];
    const workers = Array.from({ length: 2 }, async () => {
      while (queue.length > 0) {
        const base = queue.shift();
        if (!base) break;
        const chunk = await subtreeWalk(session, base);
        walked.push(...chunk);
      }
    });
    await Promise.all(workers);
    return parseSnmpWalkFixture(walked);
  } finally {
    try {
      session.close();
    } catch {
      // ignore close errors
    }
  }
}
