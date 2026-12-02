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

  transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
  }

  exportSnapshot(): Buffer {
    // Checkpoint WAL before reading file snapshot
    this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    return fs.readFileSync(this.dbPath);
  }

  async replaceDatabase(buffer: Buffer): Promise<void> {
    this.db.close();
    const tmpPath = `${this.dbPath}.restore.tmp`;
    fs.writeFileSync(tmpPath, buffer);
    // Verify integrity using a temporary DB handle before swapping
    const checkDb = new this.DatabaseSyncClass(tmpPath);
    try {
      const row = checkDb.prepare("PRAGMA integrity_check;").get();
      if (!row || Object.values(row)[0] !== "ok") {
        throw new Error("Uploaded SQLite file failed integrity check");
      }
    } finally {
      checkDb.close();
    }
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

  transaction<T>(fn: () => T): T {
    this.inTx = true;
    this.db.run("BEGIN;");
    try {
      const result = fn();
      this.db.run("COMMIT;");
      this.inTx = false;
      this.flushToDisk();
      return result;
    } catch (err) {
      this.inTx = false;
      try {
        this.db.run("ROLLBACK;");
      } catch {
        // ignore
      }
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
