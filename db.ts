/**
 * CampusConnect chat service — dual-driver database layer.
 *
 * ONE code path, TWO backends:
 *   - CHAT_DATABASE_URL / DATABASE_URL starting with postgres:// or postgresql:// → PostgreSQL (pg driver, production / Supabase)
 *   - otherwise → SQLite file (bun:sqlite, development)
 *
 * Dialect handling done FOR the caller:
 *   - `?` placeholders are translated to `$1..$n` for PostgreSQL.
 *   - Timestamps: the service speaks epoch-milliseconds internally (matches the
 *     legacy SQLite rows). Bind with `ts(ms)`; reads are normalized back to
 *     epoch-ms numbers regardless of backend (pg returns Date objects).
 *   - Identifiers: statement SQL must quote table names and camelCase columns
 *     ("User", "avatarEmoji") so the same string works on both backends
 *     (PostgreSQL folds unquoted identifiers to lowercase).
 *   - COUNT(*) and other bigint results are returned as numbers.
 */
import { createRequire } from 'node:module';
import type { Database as BunDatabase, Statement as BunStatement } from 'bun:sqlite';
import pg from 'pg';

const require = createRequire(import.meta.url);

// bigint (int8) → number (COUNT(*) etc. — counts are always small)
pg.types.setTypeParser(20, (v: string) => Number(v));
pg.types.setTypeParser(21, (v: string) => Number(v));
pg.types.setTypeParser(23, (v: string) => Number(v));

/** Marker for an epoch-millisecond timestamp parameter. */
export class Ts {
  readonly ms: number;
  constructor(ms: number) {
    this.ms = ms;
  }
}
/** Wrap an epoch-ms number when binding it to a timestamp column. */
export function ts(ms: number): Ts {
  return new Ts(ms);
}

/**
 * Convert epoch-ms to an ISO string safely. Sentinels like
 * Number.MAX_SAFE_INTEGER ("history before = everything") must be clamped
 * into a range BOTH JavaScript Dates (±8.64e15 ms) and PostgreSQL timestamps
 * (max year 294276, safe: year 9999) accept.
 */
const MAX_SAFE_ISO_MS = 253402300799999; // 9999-12-31T23:59:59.999Z
function toIsoSafe(ms: number): string {
  const clamped = Math.max(0, Math.min(MAX_SAFE_ISO_MS, ms));
  return new Date(clamped).toISOString();
}

export type SqlParam = string | number | null | Ts;

export interface DbDriver {
  readonly kind: 'postgres' | 'sqlite';
  getOne<T>(sql: string, params: SqlParam[]): Promise<T | null>;
  getAll<T>(sql: string, params: SqlParam[]): Promise<T[]>;
  run(sql: string, params: SqlParam[]): Promise<void>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

// ---------------- SQLite driver (development) ----------------

class SqliteDriver implements DbDriver {
  readonly kind = 'sqlite' as const;
  private db: BunDatabase;
  private stmts = new Map<string, BunStatement>();

  constructor(path: string, create: boolean) {
    const { Database } = require('bun:sqlite') as typeof import('bun:sqlite');
    this.db = new Database(path, { readonly: false, create });
    this.db.exec('PRAGMA journal_mode = WAL;');
  }

  private stmt(sql: string): BunStatement {
    let s = this.stmts.get(sql);
    if (!s) {
      s = this.db.prepare(sql);
      this.stmts.set(sql, s);
    }
    return s;
  }

  private unwrap(p: SqlParam[]): unknown[] {
    return p.map((v) => (v instanceof Ts ? v.ms : v));
  }

  async getOne<T>(sql: string, params: SqlParam[]): Promise<T | null> {
    return (this.stmt(sql).get(...(this.unwrap(params) as [])) as T) ?? null;
  }

  async getAll<T>(sql: string, params: SqlParam[]): Promise<T[]> {
    return this.stmt(sql).all(...(this.unwrap(params) as [])) as T[];
  }

  async run(sql: string, params: SqlParam[]): Promise<void> {
    this.stmt(sql).run(...(this.unwrap(params) as []));
  }

  async ping(): Promise<boolean> {
    return this.db.query('SELECT 1 AS ok').get() != null;
  }

  async close(): Promise<void> {
    this.db.close();
  }
}

// ---------------- PostgreSQL driver (production / Supabase) ----------------

function buildPgPoolConfig(connectionString: string): pg.PoolConfig {
  let finalUrl = connectionString;
  let ssl: pg.PoolConfig['ssl'] = undefined;

  try {
    const parsed = new URL(connectionString);
    const host = parsed.hostname.toLowerCase();
    const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
    const sslMode = parsed.searchParams.get('sslmode')?.toLowerCase();

    if (sslMode === 'disable') {
      ssl = false;
    } else if (sslMode === 'verify-full' || sslMode === 'verify-ca') {
      ssl = { rejectUnauthorized: true };
    } else if (!isLocal || sslMode === 'require' || sslMode === 'prefer' || sslMode === 'no-verify') {
      // Strip sslmode=require/prefer so pg-connection-string does not force
      // rejectUnauthorized:true over Supabase's pooler certificate chain unless verify-* is set.
      if (sslMode) {
        parsed.searchParams.delete('sslmode');
        finalUrl = parsed.toString();
      }
      ssl = { rejectUnauthorized: process.env.CHAT_DB_SSL_REJECT_UNAUTHORIZED === 'true' };
    }
  } catch {
    if (process.env.NODE_ENV === 'production') {
      ssl = { rejectUnauthorized: process.env.CHAT_DB_SSL_REJECT_UNAUTHORIZED === 'true' };
    }
  }

  const maxPool = Math.max(1, Number(process.env.CHAT_DB_POOL_MAX || 4));
  return {
    connectionString: finalUrl,
    ...(ssl !== undefined ? { ssl } : {}),
    max: Number.isFinite(maxPool) ? maxPool : 4,
    idleTimeoutMillis: 15_000,
    connectionTimeoutMillis: 10_000,
  };
}

class PostgresDriver implements DbDriver {
  readonly kind = 'postgres' as const;
  private pool: pg.Pool;

  constructor(connectionString: string) {
    this.pool = new pg.Pool(buildPgPoolConfig(connectionString));
    // Prevent idle pooler disconnects (e.g. Supabase Supavisor) from crashing the process
    this.pool.on('error', (err) => {
      console.error('[chat-service] PostgreSQL idle client error:', err.message);
    });
  }

  /** translate `?` placeholders to $1..$n and Ts() to ISO timestamps */
  private prepare(sql: string, params: SqlParam[]): { text: string; values: unknown[] } {
    let i = 0;
    const text = sql.replace(/\?/g, () => `$${++i}`);
    const values = params.map((v) => (v instanceof Ts ? toIsoSafe(v.ms) : v));
    return { text, values };
  }

  /** epoch-ms numbers internally, whatever the column type returns */
  private normalizeRow<T>(row: Record<string, unknown> | null): T | null {
    if (!row) return null;
    for (const k of Object.keys(row)) {
      const v = row[k];
      if (v instanceof Date) row[k] = v.getTime();
    }
    return row as T;
  }

  async getOne<T>(sql: string, params: SqlParam[]): Promise<T | null> {
    const { text, values } = this.prepare(sql, params);
    const res = await this.pool.query(text, values);
    return this.normalizeRow<T>(res.rows[0] ?? null);
  }

  async getAll<T>(sql: string, params: SqlParam[]): Promise<T[]> {
    const { text, values } = this.prepare(sql, params);
    const res = await this.pool.query(text, values);
    return res.rows.map((r: Record<string, unknown>) => this.normalizeRow<T>(r)) as T[];
  }

  async run(sql: string, params: SqlParam[]): Promise<void> {
    const { text, values } = this.prepare(sql, params);
    await this.pool.query(text, values);
  }

  async ping(): Promise<boolean> {
    const res = await this.pool.query('SELECT 1 AS ok');
    return res.rows.length > 0;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

// ---------------- factory ----------------

export function createDriver(connectionString: string, sqliteCreate: boolean): DbDriver {
  const url = connectionString.trim();
  if (/^postgres(ql)?:\/\//i.test(url) || url.startsWith('PG:')) {
    console.log('[chat-service] Database driver: PostgreSQL');
    return new PostgresDriver(url);
  }
  console.log('[chat-service] Database driver: SQLite');
  return new SqliteDriver(url.replace(/^file:/, ''), sqliteCreate);
}
