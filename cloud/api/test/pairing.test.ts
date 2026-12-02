import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type Account, advance, b64, type Harness, harness, logIn, signUp, TestDevice } from "./helpers.js";

let h: Harness;
let account: Account;
beforeEach(async () => { h = await harness(); account = await signUp(h); });
afterEach(async () => { await h.close(); });

async function open() {
  return (await h.app.inject({ method: "POST", url: "/v1/pairing", headers: account.auth })).json() as { channelID: string; token: string };
}

const put = (channel: string, slot: string, value: unknown, headers: Record<string, string>) =>
  h.app.inject({ method: "PUT", url: `/v1/pairing/${channel}/${slot}`, headers, payload: { value } });
const get = (channel: string, slot: string, headers: Record<string, string>) =>
  h.app.inject({ method: "GET", url: `/v1/pairing/${channel}/${slot}`, headers });

describe("the pairing relay", () => {
  it("passes the four messages, in order, each from its side", async () => {
    const { channelID, token } = await open();
    const newDevice = { "x-pairing-token": token };
    expect((await put(channelID, "commitment", { commitment: b64(32) }, newDevice)).statusCode).toBe(200);
    expect((await get(channelID, "commitment", account.auth)).json().value).toEqual({ commitment: b64(32) });
    expect((await put(channelID, "challenge", { challenge: b64(32) }, account.auth)).statusCode).toBe(200);
    expect((await put(channelID, "request", { nonce: b64(32) }, newDevice)).statusCode).toBe(200);
    expect((await put(channelID, "delivery", { delivery: {}, list: {} }, account.auth)).statusCode).toBe(200);
    expect((await get(channelID, "delivery", newDevice)).json().value).toEqual({ delivery: {}, list: {} });
  });

  it("takes each message once, after the one before, from the right side", async () => {
    const { channelID, token } = await open();
    const newDevice = { "x-pairing-token": token };
    expect((await put(channelID, "challenge", { x: 1 }, account.auth)).json().error).toBe("tooEarly");
    expect((await put(channelID, "commitment", { x: 1 }, account.auth)).json().error).toBe("notYours");
    await put(channelID, "commitment", { x: 1 }, newDevice);
    expect((await put(channelID, "commitment", { x: 2 }, newDevice)).json().error).toBe("alreadySent");
    expect((await put(channelID, "challenge", { x: 1 }, newDevice)).json().error).toBe("notYours");
    expect((await get(channelID, "challenge", newDevice)).json().error).toBe("notYet");
  });

  it("speaks for the trusted side only through the session that opened it", async () => {
    const { channelID, token } = await open();
    await put(channelID, "commitment", { x: 1 }, { "x-pairing-token": token });
    advance(h, 30);
    const other = (await logIn(h, account, new TestDevice())).json();
    expect((await put(channelID, "challenge", { x: 1 }, { authorization: `Bearer ${other.token}` })).json().error).toBe("notYours");
    expect((await put(channelID, "challenge", { x: 1 }, account.auth)).statusCode).toBe(200);
  });

  it("is closed to anyone without the token or the account", async () => {
    const { channelID } = await open();
    const stranger = await signUp(h, "stranger@example.com");
    expect((await get(channelID, "commitment", { "x-pairing-token": "guess" })).statusCode).toBe(403);
    expect((await get(channelID, "commitment", stranger.auth)).statusCode).toBe(403);
    expect((await put(channelID, "commitment", { x: 1 }, {})).statusCode).toBe(403);
  });

  it("stays open ten minutes, one at a time per account", async () => {
    const first = await open();
    const second = await open();
    expect((await get(first.channelID, "commitment", { "x-pairing-token": first.token })).statusCode).toBe(404);
    advance(h, 11 * 60);
    expect((await get(second.channelID, "commitment", { "x-pairing-token": second.token })).statusCode).toBe(404);
  });
});
