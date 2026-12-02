import { buildApp } from "./app.js";
import { readConfig } from "./config.js";
import { migrate, postgresDb } from "./db.js";

const config = readConfig();
const db = postgresDb(config.databaseURL);
await migrate(db);
const app = await buildApp({ db, config, now: () => new Date(), logger: true });

// What expired goes, every ten minutes.
const sweep = setInterval(() => {
  void (async () => {
    const now = new Date();
    await db.query("DELETE FROM signups WHERE expires_at < $1", [now]);
    await db.query("DELETE FROM sessions WHERE expires_at < $1", [now]);
    await db.query("DELETE FROM pairing_channels WHERE expires_at < $1", [now]);
  })().catch((error: Error) => app.log.error({ err: { message: error.message } }, "sweep failed"));
}, 10 * 60_000);

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.once(signal, () => {
    clearInterval(sweep);
    void app.close().then(() => db.close()).then(() => process.exit(0));
  });
}

await app.listen({ host: "0.0.0.0", port: config.port });
