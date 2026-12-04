import { Client } from "ssh2";
import { CredentialProfileSecret } from "../../../../core/types/domain.js";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { parseSshAuditOutput } from "./ssh.parsers.js";
import { EndpointAuditResult, LINUX_AUDIT_CMD } from "./ssh.scripts.js";

export type { EndpointAuditResult };
export { parseSshAuditOutput };

export async function collectSshAudit(
  ip: string,
  secret: CredentialProfileSecret,
  expectedHostKey?: string | null,
  port = 22
): Promise<EndpointAuditResult> {
  if (!secret.username) {
    return {
      success: false,
      error: "SSH credential profile requires a username",
      hardware: [],
      software: [],
    };
  }

  return new Promise((resolve) => {
    const conn = new Client();
    let recordedHostKey: string | undefined;
    let hostKeyStatus: "first_seen" | "verified" | "mismatch" | undefined;
    let settled = false;

    const finish = (res: EndpointAuditResult) => {
      if (settled) return;
      settled = true;
      try {
        conn.end();
      } catch {
        // ignore
      }
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        success: false,
        error: `SSH audit timeout connecting to ${ip}:${port}`,
        sshHostKey: recordedHostKey,
        sshHostKeyStatus: hostKeyStatus,
        hardware: [],
        software: [],
      });
    }, 30000);

    conn.on("ready", () => {
      conn.exec(LINUX_AUDIT_CMD, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return finish({
            success: false,
            error: err.message,
            sshHostKey: recordedHostKey,
            sshHostKeyStatus: hostKeyStatus,
            hardware: [],
            software: [],
          });
        }
        let stdout = "";
        let stderr = "";
        stream.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
        });
        stream.stderr.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        stream.on("close", () => {
          clearTimeout(timer);
          if (!stdout.trim() && stderr.trim()) {
            return finish({
              success: false,
              error: sanitizeNetworkText(stderr, 256),
              sshHostKey: recordedHostKey,
              sshHostKeyStatus: hostKeyStatus,
              hardware: [],
              software: [],
            });
          }
          const parsed = parseSshAuditOutput(stdout, recordedHostKey);
          parsed.sshHostKeyStatus = hostKeyStatus;
          finish(parsed);
        });
      });
    });

    conn.on("error", (err) => {
      clearTimeout(timer);
      const errMsg =
        hostKeyStatus === "mismatch"
          ? `SSH host key mismatch for ${ip}: expected ${expectedHostKey}, received ${recordedHostKey}. Connection aborted.`
          : err.message;
      finish({
        success: false,
        error: errMsg,
        sshHostKey: recordedHostKey,
        sshHostKeyStatus: hostKeyStatus,
        hardware: [],
        software: [],
      });
    });

    conn.connect({
      host: ip,
      port,
      username: secret.username,
      password: secret.password,
      privateKey: secret.privateKey,
      passphrase: secret.passphrase,
      readyTimeout: 10000,
      hostHash: "sha256",
      hostVerifier: (hash: string) => {
        recordedHostKey = `sha256:${hash}`;
        if (!expectedHostKey) {
          hostKeyStatus = "first_seen";
          return true;
        }
        if (expectedHostKey !== recordedHostKey) {
          hostKeyStatus = "mismatch";
          return false;
        }
        hostKeyStatus = "verified";
        return true;
      },
    });
  });
}
