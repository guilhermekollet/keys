import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { type Context, parse, Refusal, requireSession } from "../app.js";
import { bytes, type Db } from "../db.js";
import { canonicalBase64, sameBytes, sha256 } from "../crypto.js";
import { blobSchema, blobSignedBytes, deviceListSchema, deviceListSignedBytes, MiB } from "../formats.js";
import { Purpose, verifySigned } from "../signatures.js";

/** What one read returns at most, in bytes (always at least one version). */
const readBytes = 8 * MiB;

interface Link {
  accountID: string;
  version: number;
  previousHash: string;
  keyEpoch: number;
  signature: string;
}

interface Chain {
  table: "vault_versions" | "device_lists";
  path: string;
  field: string;
  schema: z.ZodType<Link>;
  /** The device that signed it. */
  signer: (item: Link) => string;
  signedBytes: (item: Link) => Buffer;
  purpose: string;
  bodyLimit: number;
  /** The highest epoch it may be at, given its head's and the device list's. */
  maximumEpoch: (head: number, listEpoch: number) => number;
}

const chains: Chain[] = [
  {
    table: "vault_versions", path: "/vault", field: "blob", schema: blobSchema as never, signer: (item) => (item as unknown as { deviceID: string }).deviceID,
    signedBytes: (item) => blobSignedBytes(item as never), purpose: Purpose.blob, bodyLimit: 48 * MiB,
    // Never under a key newer than the device list's: that is where an epoch starts.
    maximumEpoch: (_head, listEpoch) => listEpoch,
  },
  {
    table: "device_lists", path: "/devices", field: "list", schema: deviceListSchema as never, signer: (item) => (item as unknown as { signerID: string }).signerID,
    signedBytes: (item) => deviceListSignedBytes(item as never), purpose: Purpose.deviceList, bodyLimit: 2 * MiB,
    // One step at a time, as KeysCore reads it.
    maximumEpoch: (head) => head + 1,
  },
];

/**
 * The vault's versions and the device list, each a chain: a version is taken only if it is the
 * next one (its number one up, naming the hash of the one before, at an epoch no lower and not
 * out of reach), signed by the device whose session sends it with the key it proved at sign-in.
 * Two devices writing at once can't both win: the second is told the head and merges. Devices
 * check all of this again themselves; the server keeps it honest for them and keeps anyone with
 * only a session token from writing.
 */
export async function chainRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  for (const chain of chains) {
    app.get(chain.path, async (request) => {
      const session = requireSession(request);
      const query = parse(z.object({ after: z.coerce.number().int().min(0).default(0), limit: z.coerce.number().int().min(1).max(50).default(20) }), request.query);
      const head = await headOf(ctx.db, chain.table, session.accountID);
      // Asking for what follows N says this device holds N (never past the head): older vault
      // versions every device has gone past can go.
      if (chain.table === "vault_versions") {
        await ctx.db.query("UPDATE devices SET vault_seen = GREATEST(vault_seen, $3) WHERE account_id = $1 AND device_id = $2", [
          session.accountID, session.deviceID, Math.min(query.after, head.version),
        ]);
      }
      // Versions in order, until the next would pass the read's size (the first always fits).
      const rows = await ctx.db.query<{ body: string }>(
        `SELECT body FROM (
           SELECT version, body, size, sum(size) OVER (ORDER BY version) - size AS before
           FROM ${chain.table} WHERE account_id = $1 AND version > $2 ORDER BY version LIMIT $3
         ) page WHERE before = 0 OR before + size <= $4 ORDER BY version`,
        [session.accountID, query.after, query.limit, readBytes],
      );
      return { head, [`${chain.field}s`]: rows.map((row) => JSON.parse(row.body)) };
    });

    app.post(chain.path, { bodyLimit: chain.bodyLimit }, async (request) => {
      const session = requireSession(request);
      const item = parse(z.object({ [chain.field]: chain.schema }), request.body)[chain.field] as Link;
      if (item.accountID.toLowerCase() !== session.accountID) throw new Refusal(400, "otherAccount");
      const signedBytes = chain.signedBytes(item);
      if (chain.signer(item).toLowerCase() !== session.deviceID || !verifySigned(chain.purpose, signedBytes, canonicalBase64(item.signature)!, session.signingKey)) {
        throw new Refusal(403, "notSignedByThisDevice");
      }
      const hash = sha256(signedBytes);
      const text = JSON.stringify(item);
      return ctx.db.transaction(async (db) => {
        await db.query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE", [session.accountID]);
        const head = await headOf(db, chain.table, session.accountID);
        const listEpoch = chain.table === "device_lists" ? head.epoch : (await headOf(db, "device_lists", session.accountID)).epoch;
        const follows = item.version === head.version + 1 && sameBytes(canonicalBase64(item.previousHash)!, Buffer.from(head.hash, "base64"))
          && item.keyEpoch >= head.epoch && item.keyEpoch <= chain.maximumEpoch(head.epoch, listEpoch);
        if (!follows) throw new Refusal(409, "notNext", { head });
        // (The head goes too once this one replaces it; refused, the transaction puts it all back.)
        if (chain.table === "vault_versions") await pruneVault(db, session.accountID, item.version);
        await checkQuota(db, ctx, session.accountID, text.length);
        await db.query(`INSERT INTO ${chain.table} (account_id, version, hash, key_epoch, size, body) VALUES ($1, $2, $3, $4, $5, $6)`, [
          session.accountID, item.version, hash, item.keyEpoch, text.length, text,
        ]);
        // The device that wrote it holds it.
        if (chain.table === "vault_versions") {
          await db.query("UPDATE devices SET vault_seen = $3 WHERE account_id = $1 AND device_id = $2", [session.accountID, session.deviceID, item.version]);
        }
        return { head: { version: item.version, hash: hash.toString("base64"), epoch: item.keyEpoch } };
      });
    });
  }
}

/**
 * Drops the vault versions no device needs any more: those every registered device has gone past
 * (a device walks only what follows the version it holds), never the head. A device that never
 * comes back holds them until it is removed.
 */
export async function pruneVault(db: Db, accountID: string, headVersion: number): Promise<void> {
  await db.query(
    `DELETE FROM vault_versions WHERE account_id = $1 AND version < $2
       AND version <= (SELECT COALESCE(min(vault_seen), 0) FROM devices WHERE account_id = $1)`,
    [accountID, headVersion],
  );
}

export async function headOf(db: Db, table: "vault_versions" | "device_lists", accountID: string): Promise<{ version: number; hash: string; epoch: number }> {
  const [row] = await db.query<{ version: string; hash: unknown; key_epoch: string }>(
    `SELECT version::text, hash, key_epoch::text FROM ${table} WHERE account_id = $1 ORDER BY version DESC LIMIT 1`,
    [accountID],
  );
  return row
    ? { version: Number(row.version), hash: bytes(row.hash).toString("base64"), epoch: Number(row.key_epoch) }
    : { version: 0, hash: Buffer.alloc(32).toString("base64"), epoch: 0 };
}

/** Refuses what would take the account past its quota (call inside a transaction holding the account). */
export async function checkQuota(db: Db, ctx: Context, accountID: string, adding: number): Promise<void> {
  const [row] = await db.query<{ used: string }>(
    `SELECT (COALESCE((SELECT sum(size) FROM vault_versions WHERE account_id = $1), 0)
           + COALESCE((SELECT sum(size) FROM device_lists WHERE account_id = $1), 0)
           + COALESCE((SELECT sum(size) FROM deliveries WHERE account_id = $1), 0))::text AS used`,
    [accountID],
  );
  if (Number(row?.used ?? 0) + adding > ctx.config.quotaBytes) throw new Refusal(413, "quotaReached");
}
