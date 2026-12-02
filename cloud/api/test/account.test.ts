import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { advance, b64, codeFor, confirmation, deviceList, envelopes, type Harness, harness, logIn, signUp, TestDevice, upper } from "./helpers.js";

let h: Harness;
beforeEach(async () => { h = await harness(); });
afterEach(async () => { await h.close(); });

const post = (url: string, payload: unknown, headers: Record<string, string> = {}) => h.app.inject({ method: "POST", url, payload: payload as object, headers });

describe("signing up", () => {
  it("creates the account and signs the device in", async () => {
    const account = await signUp(h);
    const me = await h.app.inject({ method: "GET", url: "/v1/account", headers: account.auth });
    expect(me.statusCode).toBe(200);
    expect(me.json()).toMatchObject({ accountID: account.accountID, deviceID: account.deviceID, email: "pessoa@example.com" });
  });

  it("reads the email as the apps do", async () => {
    expect((await post("/v1/signup/start", { email: "  Pessoa@Example.COM\n" })).statusCode).toBe(200);
    expect((await post("/v1/signup/start", { email: "a b@c.d" })).statusCode).toBe(200);
    expect((await post("/v1/signup/start", { email: "no-at-sign" })).statusCode).toBe(400);
    expect((await post("/v1/signup/start", { email: "a@b\u0007.c" })).statusCode).toBe(400);
    const emails = (await h.db.query<{ email: string }>("SELECT email FROM signups ORDER BY email")).map((row) => row.email);
    expect(emails).toEqual(["a b@c.d", "pessoa@example.com"]);
  });

  async function finish(change: (payload: Record<string, unknown>, start: { accountID: string; serverSalt: string; totp: { uri: string } }, device: TestDevice) => void) {
    const start = (await post("/v1/signup/start", { email: "a@b.co" })).json();
    const device = new TestDevice();
    const payload: Record<string, unknown> = {
      accountID: upper(start.accountID), email: "a@b.co", loginSecret: b64(32), totpCode: codeFor(start.totp.uri, h.clock.now),
      device: device.proof(start.accountID, h.clock.now), envelopes: envelopes(start.accountID, start.serverSalt), deviceList: deviceList(start.accountID, device).list,
    };
    change(payload, start, device);
    return post("/v1/signup/finish", payload);
  }

  it("needs the authenticator's code", async () => {
    expect((await finish((payload) => { payload.totpCode = "000000"; })).json().error).toBe("wrongCode");
  });

  it("needs the device to prove it holds its key", async () => {
    expect((await finish((payload, start) => { payload.device = new TestDevice().proof(crypto.randomUUID(), h.clock.now); void start; })).json().error).toBe("loginFailed");
    expect((await finish((payload, start, device) => { payload.device = { ...device.proof(start.accountID, h.clock.now), signingKey: new TestDevice().publicKey }; })).json().error).toBe("loginFailed");
    expect((await finish((payload, start, device) => { payload.device = device.proof(start.accountID, new Date(h.clock.now.getTime() - 10 * 60_000)); })).json().error).toBe("loginFailed");
  });

  it("needs a password and a recovery envelope, with the account's salt", async () => {
    expect((await finish((payload, start) => { payload.envelopes = envelopes(start.accountID, start.serverSalt).slice(0, 1); })).statusCode).toBe(400);
    expect((await finish((payload, start) => { payload.envelopes = envelopes(start.accountID, b64(32, 1)); })).json().error).toBe("badEnvelopes");
    expect((await finish((payload, start) => { payload.envelopes = envelopes(crypto.randomUUID(), start.serverSalt); })).json().error).toBe("badEnvelopes");
    expect((await finish((payload, start) => { payload.envelopes = envelopes(start.accountID, start.serverSalt, 2); })).json().error).toBe("badEnvelopes");
  });

  it("needs the first device list, signed by the device signing up", async () => {
    expect((await finish((payload, start) => { payload.deviceList = deviceList(start.accountID, new TestDevice()).list; })).statusCode).toBe(400);
    expect((await finish((payload, start, device) => { payload.deviceList = deviceList(start.accountID, device, 2).list; })).statusCode).toBe(400);
    expect((await finish((payload, start, device) => { payload.deviceList = deviceList(start.accountID, new TestDevice(), 1, undefined, 1, device.id).list; })).statusCode).toBe(400);
  });

  it("expires after half an hour", async () => {
    expect((await finish(() => { advance(h, 31 * 60); })).json().error).toBe("signupExpired");
  });

  it("refuses an email already taken", async () => {
    await signUp(h, "a@b.co");
    advance(h, 30);
    expect((await finish(() => {})).json().error).toBe("emailTaken");
  });

  it("refuses malformed input without saying more", async () => {
    const response = await post("/v1/signup/finish", { accountID: "nope" });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: "badRequest" });
  });
});

describe("signing in", () => {
  it("gives the salt to derive with, and the same made-up one for an email without an account", async () => {
    const account = await signUp(h);
    const real = (await post("/v1/login/start", { email: "PESSOA@example.com" })).json();
    expect(real).toEqual({ accountID: account.accountID, serverSalt: account.serverSalt, iterations: 650_000 });
    const unknown = (await post("/v1/login/start", { email: "ninguem@example.com" })).json();
    expect(unknown.accountID).toMatch(/^[0-9a-f-]{36}$/);
    expect(Buffer.from(unknown.serverSalt, "base64")).toHaveLength(32);
    expect((await post("/v1/login/start", { email: "ninguem@example.com" })).json()).toEqual(unknown);
    expect((await post("/v1/login/start", { email: "outra@example.com" })).json().serverSalt).not.toBe(unknown.serverSalt);
  });

  it("needs the login secret, a fresh code and the device's proof", async () => {
    const account = await signUp(h);
    const phone = new TestDevice();
    advance(h, 30);
    expect((await logIn(h, account, phone, { loginSecret: b64(32, 1) })).json().error).toBe("loginFailed");
    expect((await logIn(h, account, phone, { totpCode: "123456" })).json().error).toBe("loginFailed");
    advance(h, 30);
    expect((await logIn(h, account, phone, { device: new TestDevice().proof(crypto.randomUUID(), h.clock.now) })).json().error).toBe("loginFailed");
    advance(h, 30);
    const ok = await logIn(h, account, phone);
    expect(ok.statusCode).toBe(200);
    expect(ok.json().deviceID).toBe(phone.id);
    // The same code again: refused.
    expect((await logIn(h, account, phone)).json().error).toBe("loginFailed");
  });

  it("keeps a device id to its key", async () => {
    const account = await signUp(h);
    advance(h, 30);
    const impostor = Object.assign(new TestDevice(), { id: account.deviceID });
    expect((await logIn(h, account, impostor)).json().error).toBe("deviceKeyChanged");
  });

  it("reads the same for an email without an account", async () => {
    const response = await post("/v1/login/finish", { email: "ninguem@example.com", loginSecret: b64(32), totpCode: "123456", device: new TestDevice().proof(crypto.randomUUID(), h.clock.now) });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: "loginFailed" });
  });

  it("lets no stranger make an account wait", async () => {
    const account = await signUp(h);
    for (let attempt = 0; attempt < 30; attempt++) await logIn(h, account, new TestDevice(), { loginSecret: b64(32, 1) });
    advance(h, 30);
    expect((await logIn(h, account, new TestDevice())).statusCode).toBe(200);
  });

  it("allows ten codes per quarter hour after a right login secret, however fast they come", async () => {
    const account = await signUp(h);
    advance(h, 30);
    const tries = await Promise.all(Array.from({ length: 25 }, () => logIn(h, account, new TestDevice(), { totpCode: "000000" })));
    expect(tries.every((response) => response.json().error === "loginFailed")).toBe(true);
    const [row] = await h.db.query<{ n: number }>("SELECT totp_attempts AS n FROM accounts");
    expect(Number(row?.n)).toBe(10);
    // Even the right code waits, and says nothing different.
    expect((await logIn(h, account, new TestDevice())).json()).toEqual({ error: "loginFailed" });
    advance(h, 15 * 60);
    expect((await logIn(h, account, new TestDevice())).statusCode).toBe(200);
  });
});

describe("sessions and devices", () => {
  it("lists sessions, and ends another one with the password and code again", async () => {
    const account = await signUp(h);
    advance(h, 30);
    const other = (await logIn(h, account, new TestDevice())).json();
    const list = (await h.app.inject({ method: "GET", url: "/v1/sessions", headers: account.auth })).json().sessions;
    expect(list).toHaveLength(2);
    expect((await post(`/v1/sessions/${other.id}/end`, { loginSecret: account.loginSecret, totpCode: "000000" }, account.auth)).json().error).toBe("loginFailed");
    expect((await post(`/v1/sessions/${other.id}/end`, confirmation(h, account), account.auth)).statusCode).toBe(200);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: { authorization: `Bearer ${other.token}` } })).json().error).toBe("signedOut");
  });

  it("removes a device: its sessions end and its key is forgotten", async () => {
    const account = await signUp(h);
    const phone = new TestDevice();
    advance(h, 30);
    const session = (await logIn(h, account, phone)).json();
    expect((await post(`/v1/devices/${phone.id}/remove`, confirmation(h, account), account.auth)).statusCode).toBe(200);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: { authorization: `Bearer ${session.token}` } })).statusCode).toBe(401);
    expect((await h.db.query("SELECT 1 FROM devices WHERE device_id = $1", [phone.id]))).toHaveLength(0);
  });

  it("removes a device and replaces the envelopes with one confirmation, or neither", async () => {
    const account = await signUp(h);
    const phone = new TestDevice();
    advance(h, 30);
    await logIn(h, account, phone);
    // The list without the phone, under the rotated key, comes first.
    const head = (await h.app.inject({ method: "GET", url: "/v1/devices", headers: account.auth })).json().head;
    const next = deviceList(account.accountID, account.device, 2, head.hash, 2);
    expect((await h.app.inject({ method: "POST", url: "/v1/devices", headers: account.auth, payload: { list: next.list } })).statusCode).toBe(200);
    // Envelopes at the old epoch: refused, and the phone stays.
    const stale = await post(`/v1/devices/${phone.id}/remove`, { ...confirmation(h, account), envelopes: envelopes(account.accountID, account.serverSalt, 1) }, account.auth);
    expect(stale.json().error).toBe("badEnvelopes");
    expect(await h.db.query("SELECT 1 FROM devices WHERE device_id = $1", [phone.id])).toHaveLength(1);
    const removed = await post(`/v1/devices/${phone.id}/remove`, { ...confirmation(h, account), envelopes: envelopes(account.accountID, account.serverSalt, 2) }, account.auth);
    expect(removed.statusCode).toBe(200);
    expect(await h.db.query("SELECT 1 FROM devices WHERE device_id = $1", [phone.id])).toHaveLength(0);
    const stored = (await h.app.inject({ method: "GET", url: "/v1/envelopes", headers: account.auth })).json().envelopes;
    expect(stored.map((envelope: { keyEpoch: number }) => envelope.keyEpoch)).toEqual([2, 2]);
  });

  it("ends on logout and on expiry", async () => {
    const account = await signUp(h);
    expect((await post("/v1/logout", {}, account.auth)).statusCode).toBe(200);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: account.auth })).statusCode).toBe(401);
    const second = await signUp(h, "b@example.com");
    advance(h, 31 * 86_400);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: second.auth })).statusCode).toBe(401);
  });

  it("can't touch another account's sessions or devices", async () => {
    const one = await signUp(h, "one@example.com");
    const two = await signUp(h, "two@example.com");
    expect((await post(`/v1/sessions/${two.sessionID}/end`, confirmation(h, one), one.auth)).statusCode).toBe(404);
    expect((await post(`/v1/devices/${two.deviceID}/remove`, confirmation(h, one), one.auth)).statusCode).toBe(404);
  });
});

describe("envelopes", () => {
  it("are replaced all at once, at the device list's epoch, with the password and code again", async () => {
    const account = await signUp(h);
    const put = (list: unknown, proof: object) => h.app.inject({ method: "PUT", url: "/v1/envelopes", headers: account.auth, payload: { envelopes: list, ...proof } });
    // A session alone can't touch them.
    expect((await h.app.inject({ method: "PUT", url: "/v1/envelopes", headers: account.auth, payload: { envelopes: envelopes(account.accountID, account.serverSalt) } })).statusCode).toBe(400);
    // Not ahead of the device list (no pushing the epoch out of reach).
    expect((await put(envelopes(account.accountID, account.serverSalt, 4_294_967_295), confirmation(h, account))).json().error).toBe("badEnvelopes");
    expect((await put(envelopes(account.accountID, account.serverSalt, 1), confirmation(h, account))).statusCode).toBe(200);
    const stored = (await h.app.inject({ method: "GET", url: "/v1/envelopes", headers: account.auth })).json().envelopes;
    expect(stored.map((envelope: { keyEpoch: number }) => envelope.keyEpoch)).toEqual([1, 1]);
  });
});

describe("attempts from one address", () => {
  it("are limited per minute", async () => {
    const strict = await harness({ authPerMinute: 10 });
    const codes: number[] = [];
    for (let attempt = 0; attempt < 11; attempt++) codes.push((await strict.app.inject({ method: "POST", url: "/v1/login/start", payload: { email: "a@b.co" } })).statusCode);
    expect(codes.slice(0, 10).every((code) => code === 200)).toBe(true);
    expect(codes[10]).toBe(429);
    await strict.close();
  });

  it("are counted by the address the proxy saw, not one the client wrote", async () => {
    const strict = await harness({ authPerMinute: 2 });
    const from = (forwarded: string) => strict.app.inject({ method: "POST", url: "/v1/login/start", payload: { email: "a@b.co" }, headers: { "x-forwarded-for": forwarded } });
    expect((await from("1.1.1.1, 10.0.0.1")).statusCode).toBe(200);
    expect((await from("2.2.2.2, 10.0.0.1")).statusCode).toBe(200);
    expect((await from("3.3.3.3, 10.0.0.1")).statusCode).toBe(429);
    await strict.close();
  });
});

describe("the API's answers", () => {
  it("are never cached and carry the security headers", async () => {
    const response = await h.app.inject({ method: "GET", url: "/health" });
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(response.headers["strict-transport-security"]).toContain("max-age=");
    expect(response.headers["x-content-type-options"]).toBe("nosniff");
    expect(response.headers["content-security-policy"]).toContain("default-src 'none'");
  });

  it("let only the web app call from a browser", async () => {
    const withWeb = await harness({ webOrigin: "https://app.example.com" });
    const allowed = await withWeb.app.inject({ method: "OPTIONS", url: "/v1/account", headers: { origin: "https://app.example.com" } });
    expect(allowed.headers["access-control-allow-origin"]).toBe("https://app.example.com");
    const other = await withWeb.app.inject({ method: "OPTIONS", url: "/v1/account", headers: { origin: "https://evil.example" } });
    expect(other.headers["access-control-allow-origin"]).toBeUndefined();
    await withWeb.close();
  });
});
