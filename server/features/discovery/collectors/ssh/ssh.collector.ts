import { Client } from "ssh2";
import { CredentialProfileSecret } from "../../../../core/types/domain.js";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { parseSshAuditOutput } from "./ssh.parsers.js";
import { EndpointAuditResult, LINUX_AUDIT_CMD } from "./ssh.scripts.js";

export type { EndpointAuditResult };
export { parseSshAuditOutput };

const MAX_SSH_STDOUT_BYTES = 12 * 1024 * 1024;
const MAX_SSH_STDERR_BYTES = 64 * 1024;

export async function collectSshAudit(
  ip: string,
  secret: CredentialProfileSecret,
  expectedHostKey?: string | null,
  port = 22,
  signal?: AbortSignal
): Promise<EndpointAuditResult> {
  if (signal?.aborted) {
    return {
      success: false,
      error: "SSH audit cancelled",
      hardware: [],
      software: [],
    };
  }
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

    const onAbort = () => {
      try {
        conn.destroy();
      } catch {
        // ignore
      }
      finish({
        success: false,
        error: "SSH audit cancelled",
        sshHostKey: recordedHostKey,
        sshHostKeyStatus: hostKeyStatus,
        hardware: [],
        software: [],
      });
    };

    const finish = (res: EndpointAuditResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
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

    signal?.addEventListener("abort", onAbort, { once: true });

    conn.on("ready", () => {
      conn.exec(LINUX_AUDIT_CMD, (err, stream) => {
        if (err) {
          return finish({
            success: false,
            error: err.message,
            sshHostKey: recordedHostKey,
            sshHostKeyStatus: hostKeyStatus,
            hardware: [],
            software: [],
          });
        }
        const stdoutChunks: Buffer[] = [];
        const stderrChunks: Buffer[] = [];
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let truncated = false;

        stream.on("data", (chunk: Buffer) => {
          if (truncated) return;
          if (stdoutBytes + chunk.length > MAX_SSH_STDOUT_BYTES) {
            const remaining = MAX_SSH_STDOUT_BYTES - stdoutBytes;
            if (remaining > 0) stdoutChunks.push(chunk.subarray(0, remaining));
            stdoutBytes = MAX_SSH_STDOUT_BYTES;
            truncated = true;
            try {
              stream.close();
            } catch {
              // ignore
            }
            return;
          }
          stdoutBytes += chunk.length;
          stdoutChunks.push(chunk);
        });
        stream.stderr.on("data", (chunk: Buffer) => {
          if (stderrBytes >= MAX_SSH_STDERR_BYTES) return;
          const remaining = MAX_SSH_STDERR_BYTES - stderrBytes;
          const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          stderrBytes += slice.length;
          stderrChunks.push(slice);
        });
        stream.on("close", () => {
          const stdout = Buffer.concat(stdoutChunks).toString("utf8");
          const stderr = Buffer.concat(stderrChunks).toString("utf8");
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
          if (truncated && !parsed.success) {
            parsed.error = "SSH audit output exceeded 12 MB limit";
          }
          finish(parsed);
        });
      });
    });

    conn.on("error", (err) => {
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
