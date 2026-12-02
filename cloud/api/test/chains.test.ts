import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type Account, b64, blob, deviceList, type Harness, harness, signUp, zeros } from "./helpers.js";

let h: Harness;
let account: Account;
beforeEach(async () => { h = await harness(); account = await signUp(h); });
afterEach(async () => { await h.close(); });

const postBlob = (item: unknown, auth = account.auth) => h.app.inject({ method: "POST", url: "/v1/vault", headers: auth, payload: { blob: item } });

describe("the vault's versions", () => {
  it("are taken one after the other, each naming the one before", async () => {
    const v1 = blob(account.accountID, account.deviceID, 1, zeros);
    const first = await postBlob(v1.blob);
    expect(first.json()).toEqual({ head: { version: 1, hash: v1.hash, epoch: 1 } });
    const v2 = blob(account.accountID, account.deviceID, 2, v1.hash);
    expect((await postBlob(v2.blob)).statusCode).toBe(200);
    const read = (await h.app.inject({ method: "GET", url: "/v1/vault?after=1", headers: account.auth })).json();
    expect(read.head).toEqual({ version: 2, hash: v2.hash, epoch: 1 });
    expect(read.blobs).toEqual([v2.blob]);
  });

  it("refuse a second writer, a fork, a gap or a lower epoch, and say where the head is", async () => {
    const v1 = blob(account.accountID, account.deviceID, 1, zeros, 2);
    await postBlob(v1.blob);
    const head = { version: 1, hash: v1.hash, epoch: 2 };
    for (const item of [
      blob(account.accountID, account.deviceID, 1, zeros, 2).blob, // the same number again
      blob(account.accountID, account.deviceID, 2, b64(32, 1), 2).blob, // not after the head
      blob(account.accountID, account.deviceID, 3, v1.hash, 2).blob, // a gap
      blob(account.accountID, account.deviceID, 2, v1.hash, 1).blob, // under an older key
    ]) {
      const response = await postBlob(item);
      expect(response.statusCode).toBe(409);
      expect(response.json()).toEqual({ error: "notNext", head });
    }
  });

  it("are the account's own", async () => {
    const other = await signUp(h, "other@example.com");
    expect((await postBlob(blob(account.accountID, account.deviceID, 1, zeros).blob, other.auth)).json().error).toBe("otherAccount");
    await postBlob(blob(account.accountID, account.deviceID, 1, zeros).blob);
    expect((await h.app.inject({ method: "GET", url: "/v1/vault", headers: other.auth })).json().blobs).toEqual([]);
    expect((await h.app.inject({ method: "GET", url: "/v1/vault" })).statusCode).toBe(401);
  });

  it("must be well formed", async () => {
    const item = blob(account.accountID, account.deviceID, 1, zeros).blob;
    for (const broken of [
      { ...item, format: "keys-cloud-blob/2" },
      { ...item, previousHash: "not base64!" },
      { ...item, previousHash: b64(31) },
      { ...item, signature: b64(70) },
      { ...item, version: 2 ** 60 },
      { ...item, sealed: "AB==" }, // decodes, but isn't how Swift would write it
    ]) {
      expect((await postBlob(broken)).statusCode).toBe(400);
    }
  });
});

describe("the device list", () => {
  it("starts with the one written at sign-up and follows the same rules", async () => {
    const read = (await h.app.inject({ method: "GET", url: "/v1/devices", headers: account.auth })).json();
    const v1 = deviceList(account.accountID, account.deviceID);
    expect(read.head).toEqual({ version: 1, hash: v1.hash, epoch: 1 });
    expect(read.lists).toEqual([v1.list]);
    const v2 = deviceList(account.accountID, account.deviceID, 2, v1.hash, 2);
    const post = (list: unknown) => h.app.inject({ method: "POST", url: "/v1/devices", headers: account.auth, payload: { list } });
    expect((await post(v2.list)).statusCode).toBe(200);
    expect((await post(deviceList(account.accountID, account.deviceID, 3, v2.hash, 1).list)).statusCode).toBe(409);
  });
});
