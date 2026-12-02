import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { type Context, type Session, parse, Refusal, requireSession } from "../app.js";
import { bytes, type Db } from "../db.js";
import { canonicalBase64, hashLoginSecret, hmac, newID, newToken, normalizedIdentity, random, sameBytes, sha256, uuidFrom } from "../crypto.js";
import { deviceListHash, deviceListSchema, type Envelope, envelopeMethod, envelopeSchema, uuidString } from "../formats.js";
import { totpURI, verifyTOTP } from "../totp.js";

/** Rounds of PBKDF2 a new account is given (KeysCore's `MasterPassword.iterations`). */
export const iterations = 650_000;
/** Failed sign-ins in a row before the account waits, and for how long. */
const maximumFailures = 10;
const lockMinutes = 15;

const email = z.string().max(254).transform(normalizedIdentity).refine((text) => /^[^\s@]+@[^\s@]+$/.test(text), "email");
const uuid = uuidString.transform((text) => text.toLowerCase());
const loginSecret = z.string().refine((text) => canonicalBase64(text)?.length === 32, "login secret");
const envelopes = z.array(envelopeSchema).min(2).max(20);

export async function accountRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const authLimit = { config: { rateLimit: { max: ctx.config.authPerMinute, timeWindow: "1 minute" } } };
  const fakeKey = sha256(`keys-cloud/unknown-email/1|${ctx.config.secretsKey}`);

  /** Starts an account: its id and salt (the derivation is bound to both) and an authenticator seed. */
  app.post("/signup/start", authLimit, async (request) => {
    const body = parse(z.object({ email }), request.body);
    const accountID = newID();
    const serverSalt = random(32);
    const seed = random(20);
    await ctx.db.query("INSERT INTO signups (account_id, email, server_salt, totp_secret, expires_at) VALUES ($1, $2, $3, $4, $5)", [
      accountID, body.email, serverSalt, ctx.totpBox.seal(seed), new Date(ctx.now().getTime() + 30 * 60_000),
    ]);
    return { accountID, serverSalt: serverSalt.toString("base64"), iterations, totp: { uri: totpURI(seed, body.email) } };
  });

  /**
   * Finishes it once the device has derived the login secret, sealed the vault key in a password
   * and a recovery envelope, written the first device list, and the authenticator gave a code.
   */
  app.post("/signup/finish", authLimit, async (request) => {
    const body = parse(z.object({ accountID: uuid, email, loginSecret, totpCode: z.string(), deviceID: uuid, envelopes, deviceList: deviceListSchema }), request.body);
    const [signup] = await ctx.db.query<{ server_salt: unknown; totp_secret: unknown }>(
      "SELECT server_salt, totp_secret FROM signups WHERE account_id = $1 AND email = $2 AND expires_at > $3",
      [body.accountID, body.email, ctx.now()],
    );
    if (!signup) throw new Refusal(404, "signupExpired");
    const serverSalt = bytes(signup.server_salt);
    const seed = ctx.totpBox.open(bytes(signup.totp_secret));
    const step = verifyTOTP(seed, body.totpCode, ctx.now(), 0);
    if (step === null) throw new Refusal(400, "wrongCode");
    checkEnvelopes(body.envelopes, body.accountID, serverSalt, 1);
    const list = body.deviceList;
    if (list.accountID.toLowerCase() !== body.accountID || list.version !== 1 || list.keyEpoch !== 1 || canonicalBase64(list.previousHash)?.some((byte) => byte !== 0) || list.signerID.toLowerCase() !== body.deviceID) {
      throw new Refusal(400, "badRequest");
    }

    const loginSalt = random(16);
    const loginHash = await hashLoginSecret(canonicalBase64(body.loginSecret)!, loginSalt);
    return ctx.db.transaction(async (db) => {
      const taken = await db.query("SELECT 1 FROM accounts WHERE email = $1", [body.email]);
      if (taken.length > 0) throw new Refusal(409, "emailTaken");
      await db.query(
        "INSERT INTO accounts (id, email, server_salt, iterations, login_salt, login_hash, totp_secret, totp_last_step) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        [body.accountID, body.email, serverSalt, iterations, loginSalt, loginHash, ctx.totpBox.seal(seed), step],
      );
      await storeEnvelopes(db, body.accountID, body.envelopes);
      await db.query("INSERT INTO device_lists (account_id, version, hash, key_epoch, body) VALUES ($1, 1, $2, 1, $3)", [body.accountID, deviceListHash(list), JSON.stringify(list)]);
      await db.query("DELETE FROM signups WHERE account_id = $1", [body.accountID]);
      return startSession(db, ctx, body.accountID, body.deviceID);
    });
  });

  /**
   * What a device needs to derive the login secret: the account's id, salt and rounds. For an email
   * without an account, made-up values that stay the same for that email, so the answer doesn't
   * say whether an account exists.
   */
  app.post("/login/start", authLimit, async (request) => {
    const body = parse(z.object({ email }), request.body);
    const [account] = await ctx.db.query<{ id: string; server_salt: unknown; iterations: number }>("SELECT id, server_salt, iterations FROM accounts WHERE email = $1", [body.email]);
    if (account) return { accountID: account.id, serverSalt: bytes(account.server_salt).toString("base64"), iterations: Number(account.iterations) };
    return { accountID: uuidFrom(hmac(fakeKey, `account|${body.email}`)), serverSalt: hmac(fakeKey, `salt|${body.email}`).toString("base64"), iterations };
  });

  /** Signs a device in with the login secret and an authenticator code: both, or neither counts. */
  app.post("/login/finish", authLimit, async (request) => {
    const body = parse(z.object({ email, loginSecret, totpCode: z.string(), deviceID: uuid }), request.body);
    const now = ctx.now();
    const [account] = await ctx.db.query<{ id: string; login_salt: unknown; login_hash: unknown; totp_secret: unknown; totp_last_step: string; locked_until: Date | null }>(
      "SELECT id, login_salt, login_hash, totp_secret, totp_last_step::text, locked_until FROM accounts WHERE email = $1",
      [body.email],
    );
    // The same slow hash whether or not the account exists, so timing says nothing either.
    const hash = await hashLoginSecret(canonicalBase64(body.loginSecret)!, account ? bytes(account.login_salt) : sha256(body.email).subarray(0, 16));
    if (!account) throw new Refusal(401, "loginFailed");
    if (account.locked_until && account.locked_until > now) throw new Refusal(429, "tryLater");

    const step = verifyTOTP(ctx.totpBox.open(bytes(account.totp_secret)), body.totpCode, now, Number(account.totp_last_step));
    if (!sameBytes(hash, bytes(account.login_hash)) || step === null) {
      await ctx.db.query(
        `UPDATE accounts SET
           failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END,
           locked_until = CASE WHEN failed_logins + 1 >= $2 THEN $3::timestamptz ELSE locked_until END
         WHERE id = $1`,
        [account.id, maximumFailures, new Date(now.getTime() + lockMinutes * 60_000)],
      );
      throw new Refusal(401, "loginFailed");
    }
    return ctx.db.transaction(async (db) => {
      // A code is good once: a second sign-in with it (replayed, or raced) is refused.
      const used = await db.query("UPDATE accounts SET totp_last_step = $2, failed_logins = 0, locked_until = NULL WHERE id = $1 AND totp_last_step < $2 RETURNING id", [account.id, step]);
      if (used.length === 0) throw new Refusal(401, "loginFailed");
      return startSession(db, ctx, account.id, body.deviceID);
    });
  });

  app.post("/logout", async (request) => {
    const session = requireSession(request);
    await ctx.db.query("DELETE FROM sessions WHERE id = $1", [session.id]);
    return { ok: true };
  });

  app.get("/account", async (request) => {
    const session = requireSession(request);
    const [account] = await ctx.db.query<{ email: string; created_at: Date }>("SELECT email, created_at FROM accounts WHERE id = $1", [session.accountID]);
    return { accountID: session.accountID, email: account?.email, createdAt: account?.created_at };
  });

  app.get("/sessions", async (request) => {
    const session = requireSession(request);
    const rows = await ctx.db.query<{ id: string; device_id: string; created_at: Date; last_seen_at: Date; expires_at: Date }>(
      "SELECT id, device_id, created_at, last_seen_at, expires_at FROM sessions WHERE account_id = $1 AND expires_at > $2 ORDER BY last_seen_at DESC",
      [session.accountID, ctx.now()],
    );
    return { sessions: rows.map((row) => ({ id: row.id, deviceID: row.device_id, createdAt: row.created_at, lastSeenAt: row.last_seen_at, expiresAt: row.expires_at, current: row.id === session.id })) };
  });

  /** Signs out any session of the account (another device's, say). */
  app.delete("/sessions/:id", async (request) => {
    const session = requireSession(request);
    const { id } = parse(z.object({ id: uuid }), request.params);
    const removed = await ctx.db.query("DELETE FROM sessions WHERE id = $1 AND account_id = $2 RETURNING id", [id, session.accountID]);
    if (removed.length === 0) throw new Refusal(404, "notFound");
    return { ok: true };
  });

  app.get("/envelopes", async (request) => {
    const session = requireSession(request);
    const rows = await ctx.db.query<{ body: string }>("SELECT body FROM envelopes WHERE account_id = $1 ORDER BY position", [session.accountID]);
    return { envelopes: rows.map((row) => JSON.parse(row.body)) };
  });

  /**
   * Replaces the envelopes, all at once and all at one epoch, never lower than before: after a
   * rotation, the ones that opened the old key are gone from the server.
   */
  app.put("/envelopes", async (request) => {
    const session = requireSession(request);
    const body = parse(z.object({ envelopes }), request.body);
    await ctx.db.transaction(async (db) => {
      const [account] = await db.query<{ server_salt: unknown; epoch: string | null }>(
        "SELECT a.server_salt, (SELECT max(key_epoch) FROM envelopes e WHERE e.account_id = a.id)::text AS epoch FROM accounts a WHERE a.id = $1 FOR UPDATE",
        [session.accountID],
      );
      if (!account) throw new Refusal(404, "notFound");
      checkEnvelopes(body.envelopes, session.accountID, bytes(account.server_salt), Number(account.epoch ?? 1));
      await db.query("DELETE FROM envelopes WHERE account_id = $1", [session.accountID]);
      await storeEnvelopes(db, session.accountID, body.envelopes);
    });
    return { ok: true };
  });
}

/**
 * Envelopes for this account at one epoch, at least `minimumEpoch`: one for the master password
 * (with the account's salt and rounds) and one for the recovery key, at the least.
 */
function checkEnvelopes(list: Envelope[], accountID: string, serverSalt: Buffer, minimumEpoch: number): void {
  const epoch = list[0]?.keyEpoch ?? 0;
  const methods = list.map(envelopeMethod);
  const ok = epoch >= minimumEpoch
    && list.every((envelope) => envelope.accountID.toLowerCase() === accountID && envelope.keyEpoch === epoch)
    && methods.filter((method) => method === "password").length === 1
    && methods.includes("recoveryKey")
    && list.every((envelope) => !("password" in envelope.method) || (sameBytes(canonicalBase64(envelope.method.password.serverSalt)!, serverSalt) && envelope.method.password.iterations === iterations));
  if (!ok) throw new Refusal(400, "badEnvelopes");
}

async function storeEnvelopes(db: Db, accountID: string, list: Envelope[]): Promise<void> {
  for (const [position, envelope] of list.entries()) {
    await db.query("INSERT INTO envelopes (account_id, position, method, key_epoch, body) VALUES ($1, $2, $3, $4, $5)", [
      accountID, position, envelopeMethod(envelope), envelope.keyEpoch, JSON.stringify(envelope),
    ]);
  }
}

async function startSession(db: Db, ctx: Context, accountID: string, deviceID: string): Promise<Session & { token: string; expiresAt: Date }> {
  const { token, hash } = newToken();
  const id = newID();
  const expiresAt = new Date(ctx.now().getTime() + ctx.config.sessionDays * 86_400_000);
  await db.query("INSERT INTO sessions (id, account_id, token_hash, device_id, created_at, last_seen_at, expires_at) VALUES ($1, $2, $3, $4, $5, $5, $6)", [
    id, accountID, hash, deviceID, ctx.now(), expiresAt,
  ]);
  return { id, accountID, deviceID, token, expiresAt };
}
