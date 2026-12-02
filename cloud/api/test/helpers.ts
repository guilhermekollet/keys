import { PGlite } from "@electric-sql/pglite";
import type { FastifyInstance } from "fastify";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db.js";
import { migrate, postgresDb } from "../src/db.js";
import { blobHash, deviceListHash } from "../src/formats.js";
import { totpCode } from "../src/totp.js";

/** PGlite (Postgres in WebAssembly) behind the API's `Db`, fresh for each test. */
export function pgliteDb(pg: PGlite): Db {
  const wrap = (runner: { query: PGlite["query"] }): Db => ({
    async query<T>(text: string, params: unknown[] = []) {
      const result = await runner.query<T>(text, params as never[]);
      return result.rows.map((row) => fromPGlite(row)) as T[];
    },
    transaction: (body) => pg.transaction((tx) => body(wrap(tx))),
    close: () => pg.close(),
  });
  return wrap(pg);
}

function fromPGlite<T>(row: T): T {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row as Record<string, unknown>)) out[key] = value instanceof Uint8Array ? Buffer.from(value) : value;
  return out as T;
}

/** A new database on a real Postgres (TEST_DATABASE_URL), dropped when the test closes it. */
async function freshPostgres(url: string): Promise<Db> {
  const admin = postgresDb(url);
  const name = `keys_test_${crypto.randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE DATABASE ${name}`);
  const target = new URL(url);
  target.pathname = `/${name}`;
  const db = postgresDb(target.toString());
  return {
    ...db,
    close: async () => { await db.close(); await admin.query(`DROP DATABASE ${name}`); await admin.close(); },
  };
}

export interface Harness {
  app: FastifyInstance;
  db: Db;
  clock: { now: Date };
  close(): Promise<void>;
}

export async function harness(options: { webOrigin?: string; authPerMinute?: number } = {}): Promise<Harness> {
  const db = process.env.TEST_DATABASE_URL ? await freshPostgres(process.env.TEST_DATABASE_URL) : pgliteDb(new PGlite());
  await migrate(db);
  const clock = { now: new Date("2026-12-02T12:00:00Z") };
  const app = await buildApp({
    db,
    config: { port: 0, databaseURL: "pglite", secretsKey: "test-secrets-key-test-secrets-key-0123", webOrigin: options.webOrigin ?? null, sessionDays: 30, authPerMinute: options.authPerMinute ?? 1000 },
    now: () => clock.now,
  });
  return { app, db, clock, close: async () => { await app.close(); await db.close(); } };
}

export const b64 = (length: number, fill = 7): string => Buffer.alloc(length, fill).toString("base64");
export const zeros = b64(32, 0);
export const upper = (id: string): string => id.toUpperCase();

/** The seed in an otpauth URI, and the code for the clock's current step. */
export function codeFor(uri: string, now: Date, stepOffset = 0): string {
  const secret = new URL(uri).searchParams.get("secret") ?? "";
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return totpCode(Buffer.from(out), Math.floor(now.getTime() / 30_000) + stepOffset);
}

export function envelope(accountID: string, method: Record<string, unknown>, keyEpoch = 1) {
  return { format: "keys-cloud-envelope/1", accountID: upper(accountID), keyEpoch, method, sealed: b64(60) };
}

export function envelopes(accountID: string, serverSalt: string, keyEpoch = 1) {
  return [
    envelope(accountID, { password: { serverSalt, iterations: 650_000 } }, keyEpoch),
    envelope(accountID, { recoveryKey: { salt: b64(32, 3) } }, keyEpoch),
  ];
}

export function deviceList(accountID: string, signerID: string, version = 1, previousHash = zeros, keyEpoch = 1) {
  const list = { format: "keys-cloud-devices/1", accountID: upper(accountID), version, previousHash, keyEpoch, signerID: upper(signerID), sealed: b64(200, version), signature: b64(64, 9) };
  return { list, hash: deviceListHash(list as never).toString("base64") };
}

export function blob(accountID: string, deviceID: string, version: number, previousHash: string, keyEpoch = 1) {
  const item = { format: "keys-cloud-blob/1", accountID: upper(accountID), version, previousHash, keyEpoch, deviceID: upper(deviceID), createdAtMillis: 1_764_676_800_000 + version, sealed: b64(4096 + 28, version), signature: b64(64, 9) };
  return { blob: item, hash: blobHash(item as never).toString("base64") };
}

export interface Account {
  accountID: string;
  email: string;
  serverSalt: string;
  totpURI: string;
  loginSecret: string;
  deviceID: string;
  token: string;
  auth: { authorization: string };
}

/** Signs up an account through the API, as a Mac would. */
export async function signUp(h: Harness, email = "pessoa@example.com", deviceID = crypto.randomUUID()): Promise<Account> {
  const start = await h.app.inject({ method: "POST", url: "/v1/signup/start", payload: { email } });
  const { accountID, serverSalt, totp } = start.json();
  const loginSecret = b64(32, 5);
  const finish = await h.app.inject({
    method: "POST", url: "/v1/signup/finish",
    payload: { accountID: upper(accountID), email, loginSecret, totpCode: codeFor(totp.uri, h.clock.now), deviceID: upper(deviceID), envelopes: envelopes(accountID, serverSalt), deviceList: deviceList(accountID, deviceID).list },
  });
  if (finish.statusCode !== 200) throw new Error(`sign-up failed: ${finish.body}`);
  const { token } = finish.json();
  return { accountID, email, serverSalt, totpURI: totp.uri, loginSecret, deviceID: deviceID.toLowerCase(), token, auth: { authorization: `Bearer ${token}` } };
}

/** Moves the clock on by `seconds` (so a new authenticator code is due). */
export function advance(h: Harness, seconds: number): void {
  h.clock.now = new Date(h.clock.now.getTime() + seconds * 1000);
}
