import fs from "fs";
import path from "path";
import { createRequire } from "module";

export interface SqliteStatement {
  run(...params: any[]): { changes: number; lastInsertRowid?: number | bigint };
  get<T = Record<string, any>>(...params: any[]): T | undefined;
  all<T = Record<string, any>>(...params: any[]): T[];
}

export interface SqliteDriver {
  engine: "node:sqlite" | "sql.js-wasm";
  dbPath: string;
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  transaction<T>(fn: () => T): T;
  exportSnapshot(): Buffer;
  replaceDatabase(buffer: Buffer): Promise<void>;
  close(): void;
}

const require = createRequire(import.meta.url);
const REQUIRED_BACKUP_TABLES = [
  "assets",
  "subnets",
  "scans",
  "credential_profiles",
  "users",
  "app_settings",
];

class NodeSqliteAdapter implements SqliteDriver {
  engine: "node:sqlite" = "node:sqlite";
  dbPath: string;
  private db: any;
  private DatabaseSyncClass: any;

  constructor(dbPath: string, DatabaseSyncClass: any) {
    this.dbPath = dbPath;
    this.DatabaseSyncClass = DatabaseSyncClass;
    this.db = new DatabaseSyncClass(dbPath);
    this.configurePragmas();
  }

  private configurePragmas() {
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  prepare(sql: string): SqliteStatement {
    const stmt = this.db.prepare(sql);
    return {
      run: (...params: any[]) => stmt.run(...params),
      get: <T = Record<string, any>>(...params: any[]) => stmt.get(...params) as T | undefined,
      all: <T = Record<string, any>>(...params: any[]) => stmt.all(...params) as T[],
    };
  }

  private txDepth = 0;

  transaction<T>(fn: () => T): T {
    this.txDepth++;
    const savepointName = `sp_${this.txDepth}`;
    if (this.txDepth === 1) {
      this.db.exec("BEGIN IMMEDIATE;");
    } else {
      this.db.exec(`SAVEPOINT ${savepointName};`);
    }
    try {
      const result = fn();
      if (this.txDepth === 1) {
        this.db.exec("COMMIT;");
      } else {
        this.db.exec(`RELEASE ${savepointName};`);
      }
      this.txDepth--;
      return result;
    } catch (err) {
      if (this.txDepth === 1) {
        try {
          this.db.exec("ROLLBACK;");
        } catch {
          // ignore rollback failure
        }
      } else {
        try {
          this.db.exec(`ROLLBACK TO ${savepointName};`);
        } catch {
          // ignore rollback failure
        }
      }
      this.txDepth--;
      throw err;
    }
  }

  exportSnapshot(): Buffer {
    this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    return fs.readFileSync(this.dbPath);
  }

  async replaceDatabase(buffer: Buffer): Promise<void> {
    const tmpPath = `${this.dbPath}.restore.tmp`;
    fs.writeFileSync(tmpPath, buffer);
    let validated = false;
    try {
      const checkDb = new this.DatabaseSyncClass(tmpPath);
      try {
        const row = checkDb.prepare("PRAGMA integrity_check;").get();
        if (!row || Object.values(row)[0] !== "ok") {
          throw new Error("Uploaded SQLite file failed integrity check");
        }
        const tables = (
          checkDb.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>
        ).map((r) => r.name);
        for (const reqTable of REQUIRED_BACKUP_TABLES) {
          if (!tables.includes(reqTable)) {
            throw new Error(`Invalid NetVOLT backup: missing required table '${reqTable}'`);
          }
        }
        const adminRow = checkDb
          .prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'")
          .get() as { cnt?: number } | undefined;
        if (!adminRow || Number(adminRow.cnt || 0) < 1) {
          throw new Error("Invalid NetVOLT backup: backup must include at least one admin user.");
        }
        validated = true;
      } finally {
        checkDb.close();
      }
    } finally {
      if (!validated && fs.existsSync(tmpPath)) {
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // ignore cleanup failure
        }
      }
    }

    this.db.close();
    for (const suffix of ["-wal", "-shm"]) {
      const sidecar = `${this.dbPath}${suffix}`;
      if (fs.existsSync(sidecar)) fs.unlinkSync(sidecar);
    }
    fs.renameSync(tmpPath, this.dbPath);
    this.db = new this.DatabaseSyncClass(this.dbPath);
    this.configurePragmas();
  }

  close(): void {
    this.db.close();
  }
}

class SqlJsWasmAdapter implements SqliteDriver {
  engine: "sql.js-wasm" = "sql.js-wasm";
  dbPath: string;
  private SQL: any;
  private db: any;
  private inTx = false;

  constructor(dbPath: string, SQL: any, db: any) {
    this.dbPath = dbPath;
    this.SQL = SQL;
    this.db = db;
    this.db.run("PRAGMA foreign_keys = ON;");
  }

  private flushToDisk() {
    if (this.inTx) return;
    const data = Buffer.from(this.db.export());
    const tmpPath = `${this.dbPath}.tmp`;
    fs.writeFileSync(tmpPath, data);
    fs.renameSync(tmpPath, this.dbPath);
  }

  exec(sql: string): void {
    this.db.run(sql);
    this.flushToDisk();
  }

  prepare(sql: string): SqliteStatement {
    return {
      run: (...params: any[]) => {
        const stmt = this.db.prepare(sql);
        try {
          stmt.bind(params);
          stmt.step();
          const changes = this.db.getRowsModified();
          this.flushToDisk();
          return { changes };
        } finally {
          stmt.free();
        }
      },
      get: <T = Record<string, any>>(...params: any[]) => {
        const stmt = this.db.prepare(sql);
        try {
          stmt.bind(params);
          if (stmt.step()) {
            return stmt.getAsObject() as T;
          }
          return undefined;
        } finally {
          stmt.free();
        }
      },
      all: <T = Record<string, any>>(...params: any[]) => {
        const stmt = this.db.prepare(sql);
        const rows: T[] = [];
        try {
          stmt.bind(params);
          while (stmt.step()) {
            rows.push(stmt.getAsObject() as T);
          }
          return rows;
        } finally {
          stmt.free();
        }
      },
    };
  }

  private txDepth = 0;

  transaction<T>(fn: () => T): T {
    this.txDepth++;
    const savepointName = `sp_${this.txDepth}`;
    if (this.txDepth === 1) {
      this.inTx = true;
      this.db.run("BEGIN;");
    } else {
      this.db.run(`SAVEPOINT ${savepointName};`);
    }
    try {
      const result = fn();
      if (this.txDepth === 1) {
        this.db.run("COMMIT;");
        this.inTx = false;
        this.flushToDisk();
      } else {
        this.db.run(`RELEASE ${savepointName};`);
      }
      this.txDepth--;
      return result;
    } catch (err) {
      if (this.txDepth === 1) {
        this.inTx = false;
        try {
          this.db.run("ROLLBACK;");
        } catch {
          // ignore
        }
      } else {
        try {
          this.db.run(`ROLLBACK TO ${savepointName};`);
        } catch {
          // ignore
        }
      }
      this.txDepth--;
      throw err;
    }
  }

  exportSnapshot(): Buffer {
    return Buffer.from(this.db.export());
  }

  async replaceDatabase(buffer: Buffer): Promise<void> {
    const testDb = new this.SQL.Database(new Uint8Array(buffer));
    try {
      const res = testDb.exec("PRAGMA integrity_check;");
      const val = res?.[0]?.values?.[0]?.[0];
      if (val !== "ok") {
        throw new Error("Uploaded SQLite file failed integrity check");
      }
      const tableRes = testDb.exec("SELECT name FROM sqlite_master WHERE type = 'table';");
      const tables = (tableRes?.[0]?.values || []).map((row: any[]) => String(row[0]));
      for (const reqTable of REQUIRED_BACKUP_TABLES) {
        if (!tables.includes(reqTable)) {
          throw new Error(`Invalid NetVOLT backup: missing required table '${reqTable}'`);
        }
      }
      const adminRes = testDb.exec("SELECT COUNT(*) FROM users WHERE role = 'admin';");
      const adminCount = Number(adminRes?.[0]?.values?.[0]?.[0] || 0);
      if (adminCount < 1) {
        throw new Error("Invalid NetVOLT backup: backup must include at least one admin user.");
      }
    } catch (e) {
      testDb.close();
      throw e;
    }
    this.db.close();
    this.db = testDb;
    this.db.run("PRAGMA foreign_keys = ON;");
    this.flushToDisk();
  }

  close(): void {
    this.flushToDisk();
    this.db.close();
  }
}

export async function openSqliteDatabase(
  dbPath: string,
  preferNodeSqlite = true
): Promise<SqliteDriver> {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  if (preferNodeSqlite) {
    try {
      const mod = await import("node:sqlite");
      if (mod && typeof mod.DatabaseSync === "function") {
        return new NodeSqliteAdapter(dbPath, mod.DatabaseSync);
      }
    } catch {
      // Fall back cleanly to pure-WASM SQLite when node:sqlite is unavailable
    }
  }

  const initSqlJsModule = require("sql.js");
  const initSqlJs = initSqlJsModule.default || initSqlJsModule;
  const wasmDir = path.dirname(require.resolve("sql.js/dist/sql-wasm.wasm"));
  const SQL = await initSqlJs({
    locateFile: (file: string) => path.join(wasmDir, file),
  });

  const existing = fs.existsSync(dbPath) ? fs.readFileSync(dbPath) : null;
  const db = existing ? new SQL.Database(new Uint8Array(existing)) : new SQL.Database();
  return new SqlJsWasmAdapter(dbPath, SQL, db);
}
