import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { type Context, type Session, parse, Refusal, requireSession } from "../app.js";
import { bytes, type Db } from "../db.js";
import { canonicalBase64, hashLoginSecret, hmac, newID, newToken, normalizedIdentity, random, sameBytes, sha256, uuidFrom } from "../crypto.js";
import { deviceListHash, deviceListSchema, deviceListSignedBytes, type Envelope, envelopeMethod, envelopeSchema, type LoginProof, loginProofSchema, uuidString } from "../formats.js";
import { loginStatement, Purpose, verifySigned } from "../signatures.js";
import { totpURI, verifyTOTP } from "../totp.js";

/** Rounds of PBKDF2 a new account is given (KeysCore's `MasterPassword.iterations`). */
export const iterations = 650_000;
/** Authenticator codes tried after a right login secret, per window, before the account waits. */
const maximumCodeAttempts = 10;
const codeWindowMinutes = 15;
/** How far a device's clock may be from the server's when it signs in. */
const proofDriftSeconds = 300;

/** An email as KeysCore reads it: one "@", no control characters, at most 254 characters. */
const email = z.string().max(254).transform(normalizedIdentity).refine((text) => /^[^@\p{Cc}]+@[^@\p{Cc}]+$/u.test(text), "email");
const uuid = uuidString.transform((text) => text.toLowerCase());
const loginSecret = z.string().refine((text) => canonicalBase64(text)?.length === 32, "login secret");
const envelopes = z.array(envelopeSchema).min(2).max(20);
/** The password and the authenticator again, for what can't be undone. */
const confirmation = z.object({ loginSecret, totpCode: z.string() });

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
      accountID, body.email, serverSalt, ctx.totpBox.seal(seed, accountID), new Date(ctx.now().getTime() + 30 * 60_000),
    ]);
    return { accountID, serverSalt: serverSalt.toString("base64"), iterations, totp: { uri: totpURI(seed, body.email) } };
  });

  /**
   * Finishes it once the device has derived the login secret, sealed the vault key in a password
   * and a recovery envelope, written and signed the first device list, proved it holds its signing
   * key, and the authenticator gave a code.
   */
  app.post("/signup/finish", authLimit, async (request) => {
    const body = parse(z.object({ accountID: uuid, email, loginSecret, totpCode: z.string(), device: loginProofSchema, envelopes, deviceList: deviceListSchema }), request.body);
    const [signup] = await ctx.db.query<{ server_salt: unknown; totp_secret: unknown }>(
      "SELECT server_salt, totp_secret FROM signups WHERE account_id = $1 AND email = $2 AND expires_at > $3",
      [body.accountID, body.email, ctx.now()],
    );
    if (!signup) throw new Refusal(404, "signupExpired");
    const serverSalt = bytes(signup.server_salt);
    const seed = ctx.totpBox.open(bytes(signup.totp_secret), body.accountID);
    const step = verifyTOTP(seed, body.totpCode, ctx.now(), 0);
    if (step === null) throw new Refusal(400, "wrongCode");
    const device = checkProof(ctx, body.device, body.accountID);
    checkEnvelopes(body.envelopes, body.accountID, serverSalt, 1);
    const list = body.deviceList;
    const firstList = list.accountID.toLowerCase() === body.accountID && list.version === 1 && list.keyEpoch === 1
      && canonicalBase64(list.previousHash)!.every((byte) => byte === 0) && list.signerID.toLowerCase() === device.deviceID
      && verifySigned(Purpose.deviceList, deviceListSignedBytes(list), canonicalBase64(list.signature)!, device.signingKey);
    if (!firstList) throw new Refusal(400, "badRequest");

    const loginSalt = random(16);
    const loginHash = await hashLoginSecret(canonicalBase64(body.loginSecret)!, loginSalt, ctx.config.loginHashCost);
    try {
      return await ctx.db.transaction(async (db) => {
        const taken = await db.query("SELECT 1 FROM accounts WHERE email = $1", [body.email]);
        if (taken.length > 0) throw new Refusal(409, "emailTaken");
        await db.query(
          "INSERT INTO accounts (id, email, server_salt, iterations, login_salt, login_hash, totp_secret, totp_last_step, totp_window, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
          [body.accountID, body.email, serverSalt, iterations, loginSalt, loginHash, ctx.totpBox.seal(seed, body.accountID), step, ctx.now()],
        );
        await db.query("INSERT INTO devices (account_id, device_id, signing_key) VALUES ($1, $2, $3)", [body.accountID, device.deviceID, device.signingKey]);
        await storeEnvelopes(db, body.accountID, body.envelopes);
        const text = JSON.stringify(list);
        await db.query("INSERT INTO device_lists (account_id, version, hash, key_epoch, size, body) VALUES ($1, 1, $2, 1, $3, $4)", [body.accountID, deviceListHash(list), text.length, text]);
        await db.query("DELETE FROM signups WHERE account_id = $1", [body.accountID]);
        return startSession(db, ctx, body.accountID, device.deviceID);
      });
    } catch (error) {
      // Two sign-ups for one email at once: the second meets the unique index.
      if ((error as { code?: string }).code === "23505") throw new Refusal(409, "emailTaken");
      throw error;
    }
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

  /**
   * Signs a device in: the login secret, an authenticator code, and the device's proof that it
   * holds its signing key, which the account then trusts it with (a device id keeps its key).
   * Every failure reads the same.
   */
  app.post("/login/finish", authLimit, async (request) => {
    const body = parse(z.object({ email, loginSecret, totpCode: z.string(), device: loginProofSchema }), request.body);
    const [account] = await ctx.db.query<{ id: string }>("SELECT id FROM accounts WHERE email = $1", [body.email]);
    const accountID = account?.id ?? null;
    await secondFactor(ctx, accountID, body, body.email);
    const device = checkProof(ctx, body.device, accountID!);
    return ctx.db.transaction(async (db) => {
      const [known] = await db.query<{ device_id: string; signing_key: unknown }>(
        "SELECT device_id, signing_key FROM devices WHERE account_id = $1 AND (device_id = $2 OR signing_key = $3)",
        [accountID, device.deviceID, device.signingKey],
      );
      if (known && !(known.device_id === device.deviceID && sameBytes(bytes(known.signing_key), device.signingKey))) throw new Refusal(409, "deviceKeyChanged");
      if (!known) {
        // A new device reads the head first (trusted on first sight), so it needs nothing older.
        const added = await db.query(
          `INSERT INTO devices (account_id, device_id, signing_key, vault_seen)
           VALUES ($1, $2, $3, GREATEST(COALESCE((SELECT max(version) FROM vault_versions WHERE account_id = $1), 0) - 1, 0))
           ON CONFLICT DO NOTHING RETURNING device_id`,
          [accountID, device.deviceID, device.signingKey],
        );
        // Two sign-ins of the same new device at once, or one key under two ids.
        if (added.length === 0) throw new Refusal(409, "deviceKeyChanged");
      }
      return startSession(db, ctx, accountID!, device.deviceID);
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
    return { accountID: session.accountID, deviceID: session.deviceID, email: account?.email, createdAt: account?.created_at };
  });

  app.get("/sessions", async (request) => {
    const session = requireSession(request);
    const rows = await ctx.db.query<{ id: string; device_id: string; created_at: Date; last_seen_at: Date; expires_at: Date }>(
      "SELECT id, device_id, created_at, last_seen_at, expires_at FROM sessions WHERE account_id = $1 AND expires_at > $2 ORDER BY last_seen_at DESC",
      [session.accountID, ctx.now()],
    );
    return { sessions: rows.map((row) => ({ id: row.id, deviceID: row.device_id, createdAt: row.created_at, lastSeenAt: row.last_seen_at, expiresAt: row.expires_at, current: row.id === session.id })) };
  });

  /** Signs out another session of the account, with the password and the authenticator again. */
  app.post("/sessions/:id/end", authLimit, async (request) => {
    const session = requireSession(request);
    const { id } = parse(z.object({ id: uuid }), request.params);
    await secondFactor(ctx, session.accountID, parse(confirmation, request.body));
    const removed = await ctx.db.query("DELETE FROM sessions WHERE id = $1 AND account_id = $2 RETURNING id", [id, session.accountID]);
    if (removed.length === 0) throw new Refusal(404, "notFound");
    return { ok: true };
  });

  /**
   * Forgets a device's key, with the password and the authenticator again: its sessions end, what
   * waited for it goes, and nothing it signs is taken any more. (Removing it from the device list,
   * and rotating the keys it held, is the devices' part.)
   */
  app.post("/devices/:id/remove", authLimit, async (request) => {
    const session = requireSession(request);
    const { id } = parse(z.object({ id: uuid }), request.params);
    const body = parse(confirmation.extend({ envelopes: envelopes.optional() }), request.body);
    await secondFactor(ctx, session.accountID, body);
    await ctx.db.transaction(async (db) => {
      const removed = await db.query("DELETE FROM devices WHERE account_id = $1 AND device_id = $2 RETURNING device_id", [session.accountID, id]);
      if (removed.length === 0) throw new Refusal(404, "notFound");
      if (body.envelopes) await replaceEnvelopes(db, session.accountID, body.envelopes);
    });
    return { ok: true };
  });

  app.get("/envelopes", async (request) => {
    const session = requireSession(request);
    const rows = await ctx.db.query<{ body: string }>("SELECT body FROM envelopes WHERE account_id = $1 ORDER BY position", [session.accountID]);
    return { envelopes: rows.map((row) => JSON.parse(row.body)) };
  });

  /**
   * Replaces the envelopes, with the password and the authenticator again: all at once, all at the
   * device list's epoch (so after a rotation, the ones that opened the old key are gone, and no one
   * can push the epoch out of reach).
   */
  app.put("/envelopes", authLimit, async (request) => {
    const session = requireSession(request);
    const body = parse(confirmation.extend({ envelopes }), request.body);
    await secondFactor(ctx, session.accountID, body);
    await ctx.db.transaction((db) => replaceEnvelopes(db, session.accountID, body.envelopes));
    return { ok: true };
  });
}

/** All the envelopes at once, at exactly the device list's epoch (inside a transaction). */
async function replaceEnvelopes(db: Db, accountID: string, list: Envelope[]): Promise<void> {
  const [account] = await db.query<{ server_salt: unknown; list_epoch: string | null }>(
    "SELECT a.server_salt, (SELECT key_epoch FROM device_lists d WHERE d.account_id = a.id ORDER BY version DESC LIMIT 1)::text AS list_epoch FROM accounts a WHERE a.id = $1 FOR UPDATE",
    [accountID],
  );
  if (!account) throw new Refusal(404, "notFound");
  checkEnvelopes(list, accountID, bytes(account.server_salt), Number(account.list_epoch ?? 1));
  await db.query("DELETE FROM envelopes WHERE account_id = $1", [accountID]);
  await storeEnvelopes(db, accountID, list);
}

/**
 * The login secret and an authenticator code for `accountID` (null for an email without an
 * account), or a refusal that reads the same whatever was wrong. The slow hash runs either way.
 * Only codes tried after a right login secret count toward the wait (a stranger can't make an
 * account wait), and each attempt is reserved before the code is checked, so a burst of requests
 * at once gets no more tries than one after another.
 */
async function secondFactor(ctx: Context, accountID: string | null, body: { loginSecret: string; totpCode: string }, email = ""): Promise<void> {
  // The same query either way, so a known email takes no longer to refuse than an unknown one.
  const [account] = await ctx.db.query<{ login_salt: unknown; login_hash: unknown; totp_secret: unknown }>(
    "SELECT login_salt, login_hash, totp_secret FROM accounts WHERE id = $1",
    [accountID ?? "00000000-0000-0000-0000-000000000000"],
  );
  const hash = await hashLoginSecret(canonicalBase64(body.loginSecret)!, account ? bytes(account.login_salt) : sha256(`unknown|${email}`).subarray(0, 16), ctx.config.loginHashCost);
  if (!account || !accountID || !sameBytes(hash, bytes(account.login_hash))) throw new Refusal(401, "loginFailed");

  const now = ctx.now();
  const windowStart = new Date(now.getTime() - codeWindowMinutes * 60_000);
  const reserved = await ctx.db.query(
    `UPDATE accounts SET
       totp_attempts = CASE WHEN totp_window <= $2 THEN 1 ELSE totp_attempts + 1 END,
       totp_window = CASE WHEN totp_window <= $2 THEN $3 ELSE totp_window END
     WHERE id = $1 AND (totp_window <= $2 OR totp_attempts < $4) RETURNING id`,
    [accountID, windowStart, now, maximumCodeAttempts],
  );
  if (reserved.length === 0) throw new Refusal(401, "loginFailed");
  const [state] = await ctx.db.query<{ last: string }>("SELECT totp_last_step::text AS last FROM accounts WHERE id = $1", [accountID]);
  const step = verifyTOTP(ctx.totpBox.open(bytes(account.totp_secret), accountID), body.totpCode, now, Number(state?.last ?? 0));
  if (step === null) throw new Refusal(401, "loginFailed");
  // A code is good once: the same code again (replayed, or raced) is refused.
  const used = await ctx.db.query("UPDATE accounts SET totp_last_step = $2, totp_attempts = 0 WHERE id = $1 AND totp_last_step < $2 RETURNING id", [accountID, step]);
  if (used.length === 0) throw new Refusal(401, "loginFailed");
}

/** The device and its key, once its proof is signed by that key, for this account, about now. */
function checkProof(ctx: Context, proof: LoginProof, accountID: string): { deviceID: string; signingKey: Buffer } {
  const signingKey = canonicalBase64(proof.signingKey)!;
  const fresh = Math.abs(ctx.now().getTime() / 1000 - proof.timestamp) <= proofDriftSeconds;
  if (!fresh || !verifySigned(Purpose.login, loginStatement(accountID, proof.deviceID, proof.timestamp), canonicalBase64(proof.signature)!, signingKey)) {
    throw new Refusal(401, "loginFailed");
  }
  return { deviceID: proof.deviceID.toLowerCase(), signingKey };
}

/**
 * Envelopes for this account at exactly `epoch`: one for the master password (with the account's
 * salt and rounds) and one for the recovery key, at the least.
 */
function checkEnvelopes(list: Envelope[], accountID: string, serverSalt: Buffer, epoch: number): void {
  const methods = list.map(envelopeMethod);
  const ok = list.every((envelope) => envelope.accountID.toLowerCase() === accountID && envelope.keyEpoch === epoch)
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

async function startSession(db: Db, ctx: Context, accountID: string, deviceID: string): Promise<Omit<Session, "signingKey"> & { token: string; expiresAt: Date }> {
  const { token, hash } = newToken();
  const id = newID();
  const expiresAt = new Date(ctx.now().getTime() + ctx.config.sessionDays * 86_400_000);
  await db.query("INSERT INTO sessions (id, account_id, token_hash, device_id, created_at, last_seen_at, expires_at) VALUES ($1, $2, $3, $4, $5, $5, $6)", [
    id, accountID, hash, deviceID, ctx.now(), expiresAt,
  ]);
  return { id, accountID, deviceID, token, expiresAt };
}
