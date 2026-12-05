import snmp from "net-snmp";
import { CredentialProfileSecret } from "../../../../core/types/domain.js";
import { SnmpWalkVarbind } from "./snmp.types.js";

export function createSnmpSession(
  ip: string,
  opts: {
    version?: "1" | "2c" | "3";
    community?: string;
    v3?: CredentialProfileSecret;
    timeoutMs?: number;
    retries?: number;
  }
): snmp.SnmpSession {
  const timeout = opts.timeoutMs || 1100;
  const retries = opts.retries ?? 1;
  if (opts.version === "3" && opts.v3?.username) {
    const authProto =
      opts.v3.authProtocol === "md5"
        ? snmp.AuthProtocols.md5
        : opts.v3.authProtocol === "sha256"
        ? snmp.AuthProtocols.sha256
        : opts.v3.authProtocol === "sha"
        ? snmp.AuthProtocols.sha
        : snmp.AuthProtocols.none;

    const privProto =
      opts.v3.privProtocol === "des"
        ? snmp.PrivProtocols.des
        : opts.v3.privProtocol === "aes"
        ? snmp.PrivProtocols.aes
        : snmp.PrivProtocols.none;

    const level =
      privProto !== snmp.PrivProtocols.none && opts.v3.privKey
        ? snmp.SecurityLevel.authPriv
        : authProto !== snmp.AuthProtocols.none && opts.v3.authKey
        ? snmp.SecurityLevel.authNoPriv
        : snmp.SecurityLevel.noAuthNoPriv;

    return snmp.createV3Session(
      ip,
      {
        name: opts.v3.username,
        level,
        authProtocol: authProto,
        authKey: opts.v3.authKey,
        privProtocol: privProto,
        privKey: opts.v3.privKey,
      },
      { port: 161, retries, timeout, version: snmp.Version3 }
    );
  }

  return snmp.createSession(ip, opts.community || "public", {
    port: 161,
    retries,
    timeout,
    version: opts.version === "1" ? snmp.Version1 : snmp.Version2c,
  });
}

export function getOidList(
  session: snmp.SnmpSession,
  oids: string[],
  opts?: { isV3?: boolean; timeoutMs?: number; retries?: number; signal?: AbortSignal }
): Promise<{ varbinds: SnmpWalkVarbind[]; error?: string }> {
  if (opts?.signal?.aborted) return Promise.resolve({ varbinds: [], error: "aborted" });
  const baseMs = opts?.timeoutMs || 1100;
  const retries = opts?.retries ?? 1;
  // Allow net-snmp retries plus SNMPv3 USM engine discovery round-trip
  const deadlineMs = baseMs * (retries + 1) + (opts?.isV3 ? 1500 : 400);

  return new Promise((resolve) => {
    let settled = false;
    const finish = (res: { varbinds: SnmpWalkVarbind[]; error?: string }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      opts?.signal?.removeEventListener("abort", onAbort);
      resolve(res);
    };
    const onAbort = () => finish({ varbinds: [], error: "aborted" });
    opts?.signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(
      () => finish({ varbinds: [], error: `SNMP get timed out after ${deadlineMs}ms` }),
      deadlineMs
    );

    try {
      session.get(oids, (err, vbs) => {
        if (err || !vbs) {
          return finish({
            varbinds: [],
            error: err ? String(err.message || err) : undefined,
          });
        }
        finish({
          varbinds: vbs
            .filter((v) => !snmp.isVarbindError(v))
            .map((v) => ({ oid: v.oid, value: v.value })),
        });
      });
    } catch (err: any) {
      finish({ varbinds: [], error: err?.message || "SNMP get error" });
    }
  });
}

const MAX_SUBTREE_VARBINDS = 4000;

export function subtreeWalk(
  session: snmp.SnmpSession,
  baseOid: string,
  opts?: { timeoutMs?: number; signal?: AbortSignal }
): Promise<{ varbinds: SnmpWalkVarbind[]; warning?: string }> {
  if (opts?.signal?.aborted) return Promise.resolve({ varbinds: [] });
  const deadlineMs = opts?.timeoutMs || 10000;

  return new Promise((resolve) => {
    const rows: SnmpWalkVarbind[] = [];
    let lastOid = "";
    let loopDetected = false;
    let settled = false;

    const finish = (warning?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      opts?.signal?.removeEventListener("abort", onAbort);
      resolve({ varbinds: rows, warning });
    };
    const onAbort = () => finish();
    opts?.signal?.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(
      () => finish(`OID ${baseOid} partial walk (${rows.length} varbinds before ${deadlineMs}ms cap)`),
      deadlineMs
    );

    try {
      session.subtree(
        baseOid,
        20,
        (varbinds) => {
          if (settled || opts?.signal?.aborted) return;
          for (const vb of varbinds) {
            if (snmp.isVarbindError(vb)) continue;
            if (rows.length >= MAX_SUBTREE_VARBINDS) {
              finish(`OID ${baseOid} truncated at ${MAX_SUBTREE_VARBINDS} varbinds`);
              return;
            }
            if (lastOid && vb.oid === lastOid) {
              loopDetected = true;
              finish(`OID ${baseOid} aborted due to repeated OID (${vb.oid})`);
              return;
            }
            lastOid = vb.oid;
            rows.push({ oid: vb.oid, value: vb.value });
          }
        },
        (err) => {
          if (loopDetected) return;
          const warn = err
            ? `OID ${baseOid}: ${String((err as any).message || err)}`
            : undefined;
          finish(warn);
        }
      );
    } catch (err: any) {
      finish(`OID ${baseOid}: ${err?.message || "subtree failure"}`);
    }
  });
}
