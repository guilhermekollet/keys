import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { advance, b64, codeFor, deviceList, envelopes, type Harness, harness, signUp, upper } from "./helpers.js";

let h: Harness;
beforeEach(async () => { h = await harness(); });
afterEach(async () => { await h.close(); });

const post = (url: string, payload: unknown, headers: Record<string, string> = {}) => h.app.inject({ method: "POST", url, payload: payload as object, headers });

describe("signing up", () => {
  it("creates the account and signs the device in", async () => {
    const account = await signUp(h);
    const me = await h.app.inject({ method: "GET", url: "/v1/account", headers: account.auth });
    expect(me.statusCode).toBe(200);
    expect(me.json()).toMatchObject({ accountID: account.accountID, email: "pessoa@example.com" });
  });

  it("reads the email as the apps do", async () => {
    const start = await post("/v1/signup/start", { email: "  Pessoa@Example.COM\n" });
    expect(start.statusCode).toBe(200);
    const [row] = await h.db.query<{ email: string }>("SELECT email FROM signups");
    expect(row?.email).toBe("pessoa@example.com");
  });

  async function finish(change: (payload: Record<string, unknown>, start: { accountID: string; serverSalt: string; totp: { uri: string } }) => void) {
    const start = (await post("/v1/signup/start", { email: "a@b.co" })).json();
    const deviceID = crypto.randomUUID();
    const payload: Record<string, unknown> = {
      accountID: upper(start.accountID), email: "a@b.co", loginSecret: b64(32), totpCode: codeFor(start.totp.uri, h.clock.now),
      deviceID, envelopes: envelopes(start.accountID, start.serverSalt), deviceList: deviceList(start.accountID, deviceID).list,
    };
    change(payload, start);
    return post("/v1/signup/finish", payload);
  }

  it("needs the authenticator's code", async () => {
    const response = await finish((payload) => { payload.totpCode = "000000"; });
    expect(response.json().error).toBe("wrongCode");
  });

  it("needs a password and a recovery envelope, with the account's salt", async () => {
    expect((await finish((payload, start) => { payload.envelopes = envelopes(start.accountID, start.serverSalt).slice(0, 1); })).statusCode).toBe(400);
    expect((await finish((payload, start) => { payload.envelopes = envelopes(start.accountID, b64(32, 1)); })).json().error).toBe("badEnvelopes");
    expect((await finish((payload, start) => { payload.envelopes = envelopes(crypto.randomUUID(), start.serverSalt); })).json().error).toBe("badEnvelopes");
  });

  it("needs the first device list, signed by the device signing up", async () => {
    expect((await finish((payload, start) => { payload.deviceList = deviceList(start.accountID, crypto.randomUUID()).list; })).statusCode).toBe(400);
    expect((await finish((payload, start) => { payload.deviceList = deviceList(start.accountID, payload.deviceID as string, 2).list; })).statusCode).toBe(400);
  });

  it("expires after half an hour", async () => {
    const response = await finish(() => { advance(h, 31 * 60); });
    expect(response.json().error).toBe("signupExpired");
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

  async function login(account: { email: string; loginSecret: string; totpURI: string }, change: Partial<{ loginSecret: string; totpCode: string; email: string }> = {}) {
    return post("/v1/login/finish", { email: account.email, loginSecret: account.loginSecret, totpCode: codeFor(account.totpURI, h.clock.now), deviceID: crypto.randomUUID(), ...change });
  }

  it("needs the login secret and a fresh code", async () => {
    const account = await signUp(h);
    advance(h, 30);
    expect((await login(account, { loginSecret: b64(32, 1) })).json().error).toBe("loginFailed");
    expect((await login(account, { totpCode: "123456" })).json().error).toBe("loginFailed");
    const ok = await login(account);
    expect(ok.statusCode).toBe(200);
    expect(ok.json().token).toBeTypeOf("string");
    // The same code again: refused.
    expect((await login(account)).json().error).toBe("loginFailed");
  });

  it("reads the same for an email without an account", async () => {
    const response = await login({ email: "ninguem@example.com", loginSecret: b64(32), totpURI: "otpauth://totp/x?secret=AAAA" });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: "loginFailed" });
  });

  it("makes the account wait after ten failures", async () => {
    const account = await signUp(h);
    for (let attempt = 0; attempt < 10; attempt++) await login(account, { loginSecret: b64(32, 1) });
    advance(h, 30);
    expect((await login(account)).json().error).toBe("tryLater");
    advance(h, 15 * 60);
    expect((await login(account)).statusCode).toBe(200);
  });
});

describe("sessions", () => {
  it("lists them, and signs out any of them", async () => {
    const account = await signUp(h);
    advance(h, 30);
    const other = (await post("/v1/login/finish", { email: account.email, loginSecret: account.loginSecret, totpCode: codeFor(account.totpURI, h.clock.now), deviceID: crypto.randomUUID() })).json();
    const list = (await h.app.inject({ method: "GET", url: "/v1/sessions", headers: account.auth })).json().sessions;
    expect(list).toHaveLength(2);
    expect(list.filter((session: { current: boolean }) => session.current)).toHaveLength(1);
    expect((await h.app.inject({ method: "DELETE", url: `/v1/sessions/${other.id}`, headers: account.auth })).statusCode).toBe(200);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: { authorization: `Bearer ${other.token}` } })).json().error).toBe("signedOut");
  });

  it("ends on logout and on expiry", async () => {
    const account = await signUp(h);
    expect((await post("/v1/logout", {}, account.auth)).statusCode).toBe(200);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: account.auth })).statusCode).toBe(401);

    const second = await signUp(h, "b@example.com");
    advance(h, 31 * 86_400);
    expect((await h.app.inject({ method: "GET", url: "/v1/account", headers: second.auth })).statusCode).toBe(401);
  });

  it("can't touch another account's sessions", async () => {
    const one = await signUp(h, "one@example.com");
    const two = await signUp(h, "two@example.com");
    const theirs = (await h.app.inject({ method: "GET", url: "/v1/sessions", headers: two.auth })).json().sessions[0].id;
    expect((await h.app.inject({ method: "DELETE", url: `/v1/sessions/${theirs}`, headers: one.auth })).statusCode).toBe(404);
  });
});

describe("envelopes", () => {
  it("are replaced all at once, never at a lower epoch", async () => {
    const account = await signUp(h);
    const put = (list: unknown) => h.app.inject({ method: "PUT", url: "/v1/envelopes", headers: account.auth, payload: { envelopes: list } });
    expect((await put(envelopes(account.accountID, account.serverSalt, 2))).statusCode).toBe(200);
    const stored = (await h.app.inject({ method: "GET", url: "/v1/envelopes", headers: account.auth })).json().envelopes;
    expect(stored.map((envelope: { keyEpoch: number }) => envelope.keyEpoch)).toEqual([2, 2]);
    expect((await put(envelopes(account.accountID, account.serverSalt, 1))).json().error).toBe("badEnvelopes");
    const mixed = [...envelopes(account.accountID, account.serverSalt, 3)];
    mixed[1] = { ...mixed[1]!, keyEpoch: 2 };
    expect((await put(mixed)).json().error).toBe("badEnvelopes");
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
