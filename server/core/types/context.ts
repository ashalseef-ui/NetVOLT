import { RuntimeConfig } from "../config/runtime.js";
import { SqliteDriver } from "../db/sqliteDriver.js";
import { AssetsRepo } from "../../features/assets/assets.repo.js";
import { AuditRepo } from "../../features/assets/audit.repo.js";
import { AuthRepo } from "../../features/auth/auth.repo.js";
import { CredentialsRepo } from "../../features/credentials/credentials.repo.js";
import { DiscoveryRepo } from "../../features/discovery/discovery.repo.js";
import { SettingsRepo } from "../../features/ops/settings.repo.js";
import { SecurityAuditRepo } from "../../features/ops/securityAudit.repo.js";
import { NetworkRepo } from "../../features/topology/network.repo.js";

export interface ServerContext {
  db: SqliteDriver;
  config: RuntimeConfig;
  assetsRepo: AssetsRepo;
  networkRepo: NetworkRepo;
  auditRepo: AuditRepo;
  discoveryRepo: DiscoveryRepo;
  credentialsRepo: CredentialsRepo;
  settingsRepo: SettingsRepo;
  authRepo: AuthRepo;
  securityAuditRepo?: SecurityAuditRepo;
}
