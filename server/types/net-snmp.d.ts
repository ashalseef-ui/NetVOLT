declare module "net-snmp" {
  export const Version1: number;
  export const Version2c: number;
  export const Version3: number;

  export const SecurityLevel: {
    noAuthNoPriv: number;
    authNoPriv: number;
    authPriv: number;
  };

  export const AuthProtocols: {
    none: number;
    md5: number;
    sha: number;
    sha256: number;
  };

  export const PrivProtocols: {
    none: number;
    des: number;
    aes: number;
  };

  export const ObjectType: Record<number, string> & {
    Boolean: number;
    Integer: number;
    OctetString: number;
    Null: number;
    OID: number;
    IpAddress: number;
    Counter: number;
    Gauge: number;
    TimeTicks: number;
    Opaque: number;
    Counter64: number;
    NoSuchObject: number;
    NoSuchInstance: number;
    EndOfMibView: number;
  };

  export interface Varbind {
    oid: string;
    type: number;
    value: any;
  }

  export interface SnmpV3User {
    name: string;
    level: number;
    authProtocol?: number;
    authKey?: string;
    privProtocol?: number;
    privKey?: string;
  }

  export interface SessionOptions {
    port?: number;
    retries?: number;
    timeout?: number;
    transport?: "udp4" | "udp6";
    version?: number;
    maxRepetitions?: number;
  }

  export interface SnmpSession {
    get(oids: string[], callback: (error: Error | null, varbinds?: Varbind[]) => void): void;
    subtree(
      oid: string,
      maxRepetitions: number,
      feedCallback: (varbinds: Varbind[]) => void,
      doneCallback: (error: Error | null) => void
    ): void;
    table(oid: string, callback: (error: Error | null, table?: Record<string, any>) => void): void;
    close(): void;
  }

  export function createSession(
    target: string,
    community?: string,
    options?: SessionOptions
  ): SnmpSession;

  export function createV3Session(
    target: string,
    user: SnmpV3User,
    options?: SessionOptions
  ): SnmpSession;

  export function isVarbindError(varbind: Varbind): boolean;
  export function varbindError(varbind: Varbind): string;
}
