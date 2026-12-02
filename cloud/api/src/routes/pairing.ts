import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { type Context, parse, Refusal, requireSession } from "../app.js";
import { bytes } from "../db.js";
import { newID, newToken, sameBytes, sha256 } from "../crypto.js";
import { MiB, uuidString } from "../formats.js";

/** How long a pairing stays open. */
const openMinutes = 10;

/**
 * The four messages of a pairing, in the order they must come, and who writes each: the new
 * device (holding the channel's token, since it has no account yet) or the trusted device (signed
 * in to the account that opened the channel).
 */
const slots = {
  commitment: { writer: "new", after: null, limit: 4 * 1024 },
  challenge: { writer: "trusted", after: "commitment", limit: 16 * 1024 },
  request: { writer: "new", after: "challenge", limit: 16 * 1024 },
  delivery: { writer: "trusted", after: "request", limit: MiB + 64 * 1024 },
} as const;
type Slot = keyof typeof slots;

/**
 * A relay for pairing a device: a trusted device opens a channel and shows its id and token (as a
 * QR code) to the new device, and the two exchange the pairing's messages through it. Each message
 * is written once; the server reads none of them (KeysCore checks them on each side, and the
 * person compares the codes). One channel per account at a time, closed after ten minutes; only
 * the session that opened it speaks for the trusted side.
 */
export async function pairingRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  app.post("/pairing", async (request) => {
    const session = requireSession(request);
    const { token, hash } = newToken();
    const id = newID();
    const expiresAt = new Date(ctx.now().getTime() + openMinutes * 60_000);
    await ctx.db.transaction(async (db) => {
      await db.query("DELETE FROM pairing_channels WHERE account_id = $1", [session.accountID]);
      await db.query("INSERT INTO pairing_channels (id, account_id, opener_session, token_hash, expires_at) VALUES ($1, $2, $3, $4, $5)", [id, session.accountID, session.id, hash, expiresAt]);
    });
    return { channelID: id, token, expiresAt };
  });

  const params = z.object({ id: uuidString.transform((text) => text.toLowerCase()), slot: z.enum(["commitment", "challenge", "request", "delivery"]) });

  app.put("/pairing/:id/:slot", { bodyLimit: slots.delivery.limit + 1024 }, async (request) => {
    const { id, slot } = parse(params, request.params);
    const spec = slots[slot];
    const text = JSON.stringify((request.body as { value?: unknown } | null)?.value ?? null);
    if (text === "null" || text.length > spec.limit) throw new Refusal(400, "badRequest");
    await ctx.db.transaction(async (db) => {
      const channel = await openChannel(ctx, db.query.bind(db), request, id, "FOR UPDATE");
      const side = sideOf(request, channel);
      if (side !== spec.writer) throw new Refusal(403, "notYours");
      if (channel[slot] !== null) throw new Refusal(409, "alreadySent");
      if (spec.after && channel[spec.after] === null) throw new Refusal(409, "tooEarly");
      await db.query(`UPDATE pairing_channels SET ${slot} = $2 WHERE id = $1`, [id, text]);
    });
    return { ok: true };
  });

  app.get("/pairing/:id/:slot", async (request) => {
    const { id, slot } = parse(params, request.params);
    const channel = await openChannel(ctx, ctx.db.query.bind(ctx.db), request, id, "");
    if (!sideOf(request, channel)) throw new Refusal(403, "notYours");
    const value = channel[slot];
    if (value === null) throw new Refusal(404, "notYet");
    return { value: JSON.parse(value) };
  });

  app.delete("/pairing/:id", async (request) => {
    const { id } = parse(params.pick({ id: true }), request.params);
    const channel = await openChannel(ctx, ctx.db.query.bind(ctx.db), request, id, "");
    if (!sideOf(request, channel)) throw new Refusal(403, "notYours");
    await ctx.db.query("DELETE FROM pairing_channels WHERE id = $1", [id]);
    return { ok: true };
  });
}

type Channel = { account_id: string; opener_session: string; token_hash: unknown; tokenMatches: boolean } & Record<Slot, string | null>;

async function openChannel(ctx: Context, query: Context["db"]["query"], request: FastifyRequest, id: string, lock: string): Promise<Channel> {
  const [row] = await query<Omit<Channel, "tokenMatches">>(
    `SELECT account_id, opener_session, token_hash, commitment, challenge, request, delivery FROM pairing_channels WHERE id = $1 AND expires_at > $2 ${lock}`,
    [id, ctx.now()],
  );
  if (!row) throw new Refusal(404, "notFound");
  const token = request.headers["x-pairing-token"];
  const tokenMatches = typeof token === "string" && sameBytes(sha256(token), bytes(row.token_hash));
  return { ...row, tokenMatches };
}

/**
 * Which side of the channel the caller is: the trusted device (the very session that opened it),
 * or the new one (with the token).
 */
function sideOf(request: FastifyRequest, channel: Channel): "trusted" | "new" | null {
  if (request.session?.id === channel.opener_session) return "trusted";
  if (channel.tokenMatches) return "new";
  return null;
}
