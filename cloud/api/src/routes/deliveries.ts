import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { type Context, parse, Refusal, requireSession } from "../app.js";
import { canonicalBase64, newID } from "../crypto.js";
import { deliverySchema, deliverySignedBytes, uuidString } from "../formats.js";
import { Purpose, verifySigned } from "../signatures.js";
import { checkQuota } from "./chains.js";

/** At most this many deliveries wait for one account at once. */
const maximumWaiting = 500;

/**
 * Keys sent from one device to another (a rotated vault key, to each device that stays): sealed
 * for the recipient and signed by the sender with the key it proved at sign-in, so the server only
 * holds them until the recipient, a device of the account, takes them, and a device sees only
 * those addressed to it.
 */
export async function deliveryRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  app.post("/deliveries", async (request) => {
    const session = requireSession(request);
    const { delivery } = parse(z.object({ delivery: deliverySchema }), request.body);
    if (delivery.accountID.toLowerCase() !== session.accountID) throw new Refusal(400, "otherAccount");
    if (delivery.senderID.toLowerCase() !== session.deviceID || !verifySigned(Purpose.keyDelivery, deliverySignedBytes(delivery), canonicalBase64(delivery.signature)!, session.signingKey)) {
      throw new Refusal(403, "notSignedByThisDevice");
    }
    const id = newID();
    const text = JSON.stringify(delivery);
    await ctx.db.transaction(async (db) => {
      await db.query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE", [session.accountID]);
      const recipient = await db.query("SELECT 1 FROM devices WHERE account_id = $1 AND device_id = $2", [session.accountID, delivery.recipientID.toLowerCase()]);
      if (recipient.length === 0) throw new Refusal(404, "noSuchDevice");
      const [count] = await db.query<{ n: string }>("SELECT count(*)::text AS n FROM deliveries WHERE account_id = $1", [session.accountID]);
      if (Number(count?.n ?? 0) >= maximumWaiting) throw new Refusal(429, "tooManyWaiting");
      await checkQuota(db, ctx, session.accountID, text.length);
      await db.query("INSERT INTO deliveries (id, account_id, recipient_id, size, body, created_at) VALUES ($1, $2, $3, $4, $5, $6)", [
        id, session.accountID, delivery.recipientID.toLowerCase(), text.length, text, ctx.now(),
      ]);
    });
    return { id };
  });

  app.get("/deliveries", async (request) => {
    const session = requireSession(request);
    const rows = await ctx.db.query<{ id: string; body: string }>(
      "SELECT id, body FROM deliveries WHERE account_id = $1 AND recipient_id = $2 ORDER BY created_at LIMIT 50",
      [session.accountID, session.deviceID],
    );
    return { deliveries: rows.map((row) => ({ id: row.id, delivery: JSON.parse(row.body) })) };
  });

  /** Taken: the recipient removes it. */
  app.delete("/deliveries/:id", async (request) => {
    const session = requireSession(request);
    const { id } = parse(z.object({ id: uuidString }), request.params);
    const removed = await ctx.db.query("DELETE FROM deliveries WHERE id = $1 AND account_id = $2 AND recipient_id = $3 RETURNING id", [
      id.toLowerCase(), session.accountID, session.deviceID,
    ]);
    if (removed.length === 0) throw new Refusal(404, "notFound");
    return { ok: true };
  });
}
