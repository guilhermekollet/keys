import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import rateLimit from "@fastify/rate-limit";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { SecretBox, sha256 } from "./crypto.js";
import { MiB } from "./formats.js";
import { accountRoutes } from "./routes/account.js";
import { chainRoutes } from "./routes/chains.js";
import { deliveryRoutes } from "./routes/deliveries.js";
import { pairingRoutes } from "./routes/pairing.js";

export interface Context {
  db: Db;
  config: Config;
  now: () => Date;
  totpBox: SecretBox;
}

export interface Session {
  id: string;
  accountID: string;
  deviceID: string;
}

declare module "fastify" {
  interface FastifyRequest {
    session: Session | null;
  }
}

/** A refusal: a short code the apps translate, and nothing more about why. */
export class Refusal extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(code);
  }
}

export function requireSession(request: FastifyRequest): Session {
  if (!request.session) throw new Refusal(401, "signedOut");
  return request.session;
}

/**
 * The API. It stores what devices seal and checks only what it can without a key: shapes, sizes,
 * and that each version follows the one before. Every response says not to cache it; nothing is
 * logged beyond method, path and status.
 */
export async function buildApp(context: Omit<Context, "totpBox"> & { logger?: boolean }): Promise<FastifyInstance> {
  const ctx: Context = { ...context, totpBox: new SecretBox(context.config.secretsKey, "totp") };
  const app = Fastify({
    logger: context.logger ?? false,
    trustProxy: true,
    bodyLimit: MiB,
  });

  await app.register(rateLimit, { max: 300, timeWindow: "1 minute" });

  app.decorateRequest("session", null);

  app.addHook("onRequest", async (request, reply) => {
    const origin = request.headers.origin;
    if (origin && origin === ctx.config.webOrigin) {
      reply.header("Access-Control-Allow-Origin", origin);
      reply.header("Vary", "Origin");
      reply.header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Pairing-Token");
      reply.header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE");
      reply.header("Access-Control-Max-Age", "600");
    }
    if (request.method === "OPTIONS") return reply.code(204).send();

    const authorization = request.headers.authorization;
    if (authorization?.startsWith("Bearer ")) {
      const token = authorization.slice(7).trim();
      const [row] = await ctx.db.query<{ id: string; account_id: string; device_id: string }>(
        "UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1 AND expires_at > $2 RETURNING id, account_id, device_id",
        [sha256(token), ctx.now()],
      );
      if (row) request.session = { id: row.id, accountID: row.account_id, deviceID: row.device_id };
    }
  });

  app.addHook("onSend", async (_request, reply) => {
    reply.header("Cache-Control", "no-store");
    reply.header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "no-referrer");
    reply.header("X-Frame-Options", "DENY");
    reply.header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  });

  app.setErrorHandler((error: Error & { statusCode?: number; validation?: unknown }, request: FastifyRequest, reply: FastifyReply) => {
    if (error instanceof Refusal) return reply.code(error.status).send({ error: error.code, ...error.extra });
    if (error.statusCode === 429) return reply.code(429).send({ error: "tooManyRequests" });
    if (error.statusCode === 413) return reply.code(413).send({ error: "tooLarge" });
    if (error.statusCode && error.statusCode < 500) return reply.code(error.statusCode).send({ error: "badRequest" });
    request.log.error({ err: { message: error.message } }, "unexpected");
    return reply.code(500).send({ error: "unexpected" });
  });

  app.get("/health", async () => ({ ok: true }));

  await app.register(async (v1) => {
    await accountRoutes(v1, ctx);
    await chainRoutes(v1, ctx);
    await deliveryRoutes(v1, ctx);
    await pairingRoutes(v1, ctx);
  }, { prefix: "/v1" });

  return app;
}

/** Parses `body` with `schema`, or refuses it as malformed. */
export function parse<T>(schema: { safeParse(value: unknown): { success: true; data: T } | { success: false } }, body: unknown): T {
  const result = schema.safeParse(body);
  if (!result.success) throw new Refusal(400, "badRequest");
  return result.data;
}
