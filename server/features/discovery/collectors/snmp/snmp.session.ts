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
  }
): snmp.SnmpSession {
  const timeout = opts.timeoutMs || 1500;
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
      { port: 161, retries: 1, timeout, version: snmp.Version3 }
    );
  }

  return snmp.createSession(ip, opts.community || "public", {
    port: 161,
    retries: 1,
    timeout,
    version: opts.version === "1" ? snmp.Version1 : snmp.Version2c,
  });
}

export function getOidList(session: snmp.SnmpSession, oids: string[]): Promise<SnmpWalkVarbind[]> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve([]), 1800);
    session.get(oids, (err, vbs) => {
      clearTimeout(timer);
      if (err || !vbs) return resolve([]);
      resolve(
        vbs
          .filter((v) => !snmp.isVarbindError(v))
          .map((v) => ({ oid: v.oid, value: v.value }))
      );
    });
  });
}

export function subtreeWalk(session: snmp.SnmpSession, baseOid: string): Promise<SnmpWalkVarbind[]> {
  return new Promise((resolve) => {
    const rows: SnmpWalkVarbind[] = [];
    const timer = setTimeout(() => resolve(rows), 4500);
    session.subtree(
      baseOid,
      20,
      (varbinds) => {
        for (const vb of varbinds) {
          if (!snmp.isVarbindError(vb)) {
            rows.push({ oid: vb.oid, value: vb.value });
          }
        }
      },
      () => {
        clearTimeout(timer);
        resolve(rows);
      }
    );
  });
}
