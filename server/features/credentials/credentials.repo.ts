import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import {
  CredentialKind,
  CredentialProfileSecret,
  CredentialProfileSummary,
} from "../../core/types/domain.js";
import {
  buildCredentialPreview,
  decryptCredentialPayload,
  encryptCredentialPayload,
} from "../auth/vault.crypto.js";
import { sanitizeNetworkText } from "../auth/input.sanitizer.js";

export class CredentialsRepo {
  constructor(private db: SqliteDriver) {}

  listCredentialSummaries(): CredentialProfileSummary[] {
    return this.db
      .prepare(
        "SELECT id, name, kind, preview, protection_mode, created_at, updated_at FROM credential_profiles ORDER BY name ASC"
      )
      .all<CredentialProfileSummary>();
  }

  hasProfile(id: string): boolean {
    const row = this.db
      .prepare("SELECT id FROM credential_profiles WHERE id = ?")
      .get<{ id: string }>(id);
    return Boolean(row);
  }

  saveCredentialProfile(input: {
    id?: string;
    name: string;
    kind: CredentialKind;
    secret: CredentialProfileSecret;
  }): CredentialProfileSummary {
    const id = input.id || `crd-${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date().toISOString();
    const { encrypted_payload, protection_mode } = encryptCredentialPayload(input.secret);
    const preview = buildCredentialPreview(input.kind, input.secret);

    this.db
      .prepare(
        `INSERT INTO credential_profiles (
          id, name, kind, encrypted_payload, preview, protection_mode, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET
          name = excluded.name,
          kind = excluded.kind,
          encrypted_payload = excluded.encrypted_payload,
          preview = excluded.preview,
          protection_mode = excluded.protection_mode,
          updated_at = excluded.updated_at`
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        input.kind,
        encrypted_payload,
        preview,
        protection_mode,
        now,
        now
      );

    return this.db
      .prepare(
        "SELECT id, name, kind, preview, protection_mode, created_at, updated_at FROM credential_profiles WHERE id = ?"
      )
      .get<CredentialProfileSummary>(id)!;
  }

  getDecryptedCredential(
    id: string
  ): { kind: CredentialKind; secret: CredentialProfileSecret } | null {
    const row = this.db
      .prepare("SELECT kind, encrypted_payload FROM credential_profiles WHERE id = ?")
      .get<{ kind: CredentialKind; encrypted_payload: string }>(id);
    if (!row) return null;
    return {
      kind: row.kind,
      secret: decryptCredentialPayload(row.encrypted_payload),
    };
  }

  reencryptAllCredentials(previousPassphrase?: string): number {
    const rows = this.db
      .prepare("SELECT id, encrypted_payload FROM credential_profiles")
      .all<{ id: string; encrypted_payload: string }>();
    let count = 0;
    this.db.transaction(() => {
      const stmt = this.db.prepare(
        "UPDATE credential_profiles SET encrypted_payload = ?, protection_mode = ?, updated_at = ? WHERE id = ?"
      );
      const now = new Date().toISOString();
      for (const row of rows) {
        const secret = decryptCredentialPayload(row.encrypted_payload, previousPassphrase);
        const enc = encryptCredentialPayload(secret);
        stmt.run(enc.encrypted_payload, enc.protection_mode, now, row.id);
        count++;
      }
    });
    return count;
  }

  upgradeLegacyObfuscatedCredentials(): number {
    const rows = this.db
      .prepare("SELECT id, encrypted_payload FROM credential_profiles WHERE protection_mode = 'obfuscated'")
      .all<{ id: string; encrypted_payload: string }>();
    if (rows.length === 0) return 0;
    let upgraded = 0;
    this.db.transaction(() => {
      const stmt = this.db.prepare(
        "UPDATE credential_profiles SET encrypted_payload = ?, protection_mode = ?, updated_at = ? WHERE id = ?"
      );
      const now = new Date().toISOString();
      for (const row of rows) {
        try {
          const secret = decryptCredentialPayload(row.encrypted_payload);
          const enc = encryptCredentialPayload(secret);
          stmt.run(enc.encrypted_payload, enc.protection_mode, now, row.id);
          upgraded++;
        } catch {
          // leave untouched if unable to decrypt
        }
      }
    });
    return upgraded;
  }

  deleteCredentialProfile(id: string): boolean {
    return this.db.prepare("DELETE FROM credential_profiles WHERE id = ?").run(id).changes > 0;
  }
}
