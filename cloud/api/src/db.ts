import postgres from "postgres";
import { migrations } from "./migrations.js";

/**
 * The little the API asks of a database: parameterized queries, and transactions. Production uses
 * Postgres through `postgres`; tests use PGlite (Postgres in WebAssembly) through the same shape.
 * Bytes come back as Buffer and bigints are selected as text, so both behave alike.
 */
export interface Db {
  query<T = Record<string, unknown>>(text: string, params?: unknown[]): Promise<T[]>;
  transaction<T>(body: (db: Db) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export function postgresDb(url: string): Db {
  const sql = postgres(url, { max: 10, idle_timeout: 30, onnotice: () => {} });
  const wrap = (runner: { unsafe: typeof sql.unsafe }): Db => ({
    async query<T>(text: string, params: unknown[] = []) {
      return (await runner.unsafe(text, params as never[])) as unknown as T[];
    },
    transaction: (body) => sql.begin((tx) => body(wrap(tx as unknown as { unsafe: typeof sql.unsafe }))) as never,
    close: () => sql.end({ timeout: 5 }),
  });
  return wrap(sql);
}

/** Applies the migrations not yet applied, in order, each in its own transaction. */
export async function migrate(db: Db): Promise<void> {
  await db.query("CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
  const done = new Set((await db.query<{ version: number }>("SELECT version FROM schema_migrations")).map((row) => Number(row.version)));
  for (const [index, statements] of migrations.entries()) {
    const version = index + 1;
    if (done.has(version)) continue;
    await db.transaction(async (tx) => {
      for (const statement of statements) await tx.query(statement);
      await tx.query("INSERT INTO schema_migrations (version) VALUES ($1)", [version]);
    });
  }
}

/** Bytes as a Buffer, whichever driver returned them. */
export function bytes(value: unknown): Buffer {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  throw new Error("expected bytes");
}
