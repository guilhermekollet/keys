/** What the API reads from its environment. Secrets are pasted in Coolify, never committed. */
export interface Config {
  port: number;
  databaseURL: string;
  /**
   * At least 32 random characters. Keys the encryption of second-factor secrets at rest and the
   * made-up answers for emails without an account. Changing it signs everyone's authenticator out.
   */
  secretsKey: string;
  /** The web app's origin (https://app.…), the only one allowed to call from a browser; none yet. */
  webOrigin: string | null;
  sessionDays: number;
  /** Sign-up and sign-in attempts allowed per address per minute. */
  authPerMinute: number;
  /**
   * Proxies in front of the API whose X-Forwarded-For is trusted (Traefik in Coolify: 1). The rate
   * limits key on the address this leaves, so it must not count a hop a client controls.
   */
  trustProxyHops: number;
  /** What one account may store in all (versions, device lists, deliveries), in bytes. */
  quotaBytes: number;
  /** scrypt's cost for login secrets, as log2(N): 16 (64 MiB) in production; tests use less. */
  loginHashCost: number;
}

export function readConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const secretsKey = env.SECRETS_KEY ?? "";
  if (secretsKey.length < 32) throw new Error("SECRETS_KEY must be at least 32 characters");
  const databaseURL = env.DATABASE_URL ?? "";
  if (!databaseURL) throw new Error("DATABASE_URL is required");
  const webOrigin = env.WEB_ORIGIN?.trim() || null;
  if (webOrigin && !/^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(webOrigin)) throw new Error("WEB_ORIGIN must be an https origin");
  return {
    port: Number(env.PORT ?? 3480),
    databaseURL,
    secretsKey,
    webOrigin,
    sessionDays: Math.min(Math.max(Number(env.SESSION_DAYS ?? 30), 1), 90),
    authPerMinute: Math.max(Number(env.AUTH_PER_MINUTE ?? 10), 1),
    trustProxyHops: Math.max(Number(env.TRUST_PROXY_HOPS ?? 1), 0),
    quotaBytes: Math.max(Number(env.QUOTA_MIB ?? 256), 1) * 1024 * 1024,
    loginHashCost: 16,
  };
}
