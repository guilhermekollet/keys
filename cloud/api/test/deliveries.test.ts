import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type Account, advance, delivery, type Harness, harness, logIn, signUp, TestDevice } from "./helpers.js";

let h: Harness;
let account: Account;
let pad: TestDevice;
let padAuth: { authorization: string };
beforeEach(async () => {
  h = await harness();
  account = await signUp(h);
  pad = new TestDevice();
  advance(h, 30);
  padAuth = { authorization: `Bearer ${(await logIn(h, account, pad)).json().token}` };
});
afterEach(async () => { await h.close(); });

const send = (item: unknown, auth = account.auth) => h.app.inject({ method: "POST", url: "/v1/deliveries", headers: auth, payload: { delivery: item } });
const inbox = (auth: { authorization: string }) => h.app.inject({ method: "GET", url: "/v1/deliveries", headers: auth });

describe("deliveries", () => {
  it("reach only the device they're for, which takes them", async () => {
    const item = delivery(account.accountID, account.device, pad.id);
    expect((await send(item)).statusCode).toBe(200);
    expect((await inbox(account.auth)).json().deliveries).toEqual([]);
    const waiting = (await inbox(padAuth)).json().deliveries;
    expect(waiting.map((entry: { delivery: unknown }) => entry.delivery)).toEqual([item]);
    expect((await h.app.inject({ method: "DELETE", url: `/v1/deliveries/${waiting[0].id}`, headers: account.auth })).statusCode).toBe(404);
    expect((await h.app.inject({ method: "DELETE", url: `/v1/deliveries/${waiting[0].id}`, headers: padAuth })).statusCode).toBe(200);
  });

  it("must be signed by the sending device, for a device of the account", async () => {
    expect((await send(delivery(account.accountID, pad, account.deviceID))).json().error).toBe("notSignedByThisDevice");
    expect((await send(delivery(account.accountID, account.device, crypto.randomUUID()))).json().error).toBe("noSuchDevice");
    const tampered = { ...delivery(account.accountID, account.device, pad.id), recipientID: account.deviceID.toUpperCase() };
    expect((await send(tampered)).json().error).toBe("notSignedByThisDevice");
  });
});
