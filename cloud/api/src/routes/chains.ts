import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { type Context, parse, Refusal, requireSession } from "../app.js";
import { bytes } from "../db.js";
import { canonicalBase64, sameBytes } from "../crypto.js";
import { type Blob, blobHash, blobSchema, type DeviceList, deviceListHash, deviceListSchema, MiB } from "../formats.js";

interface Chain<T> {
  table: "vault_versions" | "device_lists";
  path: string;
  field: string;
  schema: z.ZodType<T>;
  hash: (item: T) => Buffer;
  bodyLimit: number;
}

const vault: Chain<Blob> = { table: "vault_versions", path: "/vault", field: "blob", schema: blobSchema, hash: blobHash, bodyLimit: 48 * MiB };
const devices: Chain<DeviceList> = { table: "device_lists", path: "/devices", field: "list", schema: deviceListSchema, hash: deviceListHash, bodyLimit: 2 * MiB };

/**
 * The vault's versions and the device list, each a chain: a version is taken only if it is the
 * next one (its number one up, naming the hash of the one before, at an epoch no lower). Two
 * devices writing at once can't both win: the second is told the head and merges. Devices check
 * all of this again themselves; the server keeps it honest for them, it isn't trusted with it.
 */
export async function chainRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  for (const chain of [vault, devices] as unknown as Chain<{ accountID: string; version: number; previousHash: string; keyEpoch: number }>[]) {
    app.get(chain.path, async (request) => {
      const session = requireSession(request);
      const query = parse(z.object({ after: z.coerce.number().int().min(0).default(0), limit: z.coerce.number().int().min(1).max(50).default(20) }), request.query);
      const head = await headOf(ctx, chain.table, session.accountID);
      const rows = await ctx.db.query<{ body: string }>(
        `SELECT body FROM ${chain.table} WHERE account_id = $1 AND version > $2 ORDER BY version LIMIT $3`,
        [session.accountID, query.after, query.limit],
      );
      return { head, [`${chain.field}s`]: rows.map((row) => JSON.parse(row.body)) };
    });

    app.post(chain.path, { bodyLimit: chain.bodyLimit }, async (request) => {
      const session = requireSession(request);
      const item = parse(z.object({ [chain.field]: chain.schema }), request.body)[chain.field] as { accountID: string; version: number; previousHash: string; keyEpoch: number };
      if (item.accountID.toLowerCase() !== session.accountID) throw new Refusal(400, "otherAccount");
      const hash = chain.hash(item);
      return ctx.db.transaction(async (db) => {
        await db.query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE", [session.accountID]);
        const [head] = await db.query<{ version: string; hash: unknown; key_epoch: string }>(
          `SELECT version::text, hash, key_epoch::text FROM ${chain.table} WHERE account_id = $1 ORDER BY version DESC LIMIT 1`,
          [session.accountID],
        );
        const version = Number(head?.version ?? 0);
        const headHash = head ? bytes(head.hash) : Buffer.alloc(32);
        const follows = item.version === version + 1 && sameBytes(canonicalBase64(item.previousHash)!, headHash) && item.keyEpoch >= Number(head?.key_epoch ?? 0);
        if (!follows) throw new Refusal(409, "notNext", { head: { version, hash: headHash.toString("base64"), epoch: Number(head?.key_epoch ?? 0) } });
        await db.query(`INSERT INTO ${chain.table} (account_id, version, hash, key_epoch, body) VALUES ($1, $2, $3, $4, $5)`, [
          session.accountID, item.version, hash, item.keyEpoch, JSON.stringify(item),
        ]);
        return { head: { version: item.version, hash: hash.toString("base64"), epoch: item.keyEpoch } };
      });
    });
  }
}

async function headOf(ctx: Context, table: string, accountID: string): Promise<{ version: number; hash: string; epoch: number }> {
  const [row] = await ctx.db.query<{ version: string; hash: unknown; key_epoch: string }>(
    `SELECT version::text, hash, key_epoch::text FROM ${table} WHERE account_id = $1 ORDER BY version DESC LIMIT 1`,
    [accountID],
  );
  return row
    ? { version: Number(row.version), hash: bytes(row.hash).toString("base64"), epoch: Number(row.key_epoch) }
    : { version: 0, hash: Buffer.alloc(32).toString("base64"), epoch: 0 };
}
