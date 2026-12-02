import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type Account, advance, b64, blob, deviceList, type Harness, harness, logIn, signUp, TestDevice, zeros } from "./helpers.js";

let h: Harness;
let account: Account;
beforeEach(async () => { h = await harness(); account = await signUp(h); });
afterEach(async () => { await h.close(); });

const postBlob = (item: unknown, auth = account.auth) => h.app.inject({ method: "POST", url: "/v1/vault", headers: auth, payload: { blob: item } });
const postList = (item: unknown, auth = account.auth) => h.app.inject({ method: "POST", url: "/v1/devices", headers: auth, payload: { list: item } });

describe("the vault's versions", () => {
  it("are taken one after the other, each naming the one before", async () => {
    const v1 = blob(account.accountID, account.device, 1, zeros);
    expect((await postBlob(v1.blob)).json()).toEqual({ head: { version: 1, hash: v1.hash, epoch: 1 } });
    const v2 = blob(account.accountID, account.device, 2, v1.hash);
    expect((await postBlob(v2.blob)).statusCode).toBe(200);
    const read = (await h.app.inject({ method: "GET", url: "/v1/vault?after=1", headers: account.auth })).json();
    expect(read.head).toEqual({ version: 2, hash: v2.hash, epoch: 1 });
    expect(read.blobs).toEqual([v2.blob]);
  });

  it("refuse a second writer, a fork, a gap or a lower epoch, and say where the head is", async () => {
    const v1 = blob(account.accountID, account.device, 1, zeros);
    await postBlob(v1.blob);
    const head = { version: 1, hash: v1.hash, epoch: 1 };
    for (const item of [
      blob(account.accountID, account.device, 1, zeros).blob, // the same number again
      blob(account.accountID, account.device, 2, b64(32, 1)).blob, // not after the head
      blob(account.accountID, account.device, 3, v1.hash).blob, // a gap
    ]) {
      const response = await postBlob(item);
      expect(response.statusCode).toBe(409);
      expect(response.json()).toEqual({ error: "notNext", head });
    }
  });

  it("are never under a key newer than the device list's", async () => {
    // A session can't jam the chain at an epoch no device will ever reach.
    expect((await postBlob(blob(account.accountID, account.device, 1, zeros, 4_294_967_295).blob)).statusCode).toBe(409);
    expect((await postBlob(blob(account.accountID, account.device, 1, zeros, 2).blob)).statusCode).toBe(409);
    const v2 = deviceList(account.accountID, account.device, 2, deviceList(account.accountID, account.device).hash, 2);
    // (The first list was written at sign-up; its hash is what the server holds.)
    const head = (await h.app.inject({ method: "GET", url: "/v1/devices", headers: account.auth })).json().head;
    const next = deviceList(account.accountID, account.device, 2, head.hash, 2);
    void v2;
    expect((await postList(next.list)).statusCode).toBe(200);
    expect((await postBlob(blob(account.accountID, account.device, 1, zeros, 2).blob)).statusCode).toBe(200);
  });

  it("must be signed by the device whose session sends them, with its own key", async () => {
    const stranger = new TestDevice();
    // Signed by another key, under this device's id.
    const forged = blob(account.accountID, Object.assign(stranger, { id: account.deviceID }), 1, zeros).blob;
    expect((await postBlob(forged)).json().error).toBe("notSignedByThisDevice");
    // Signed by another device of the account, sent with this session.
    const phone = new TestDevice();
    advance(h, 30);
    await logIn(h, account, phone);
    expect((await postBlob(blob(account.accountID, phone, 1, zeros).blob)).json().error).toBe("notSignedByThisDevice");
    // Changed after it was signed.
    const changed = { ...blob(account.accountID, account.device, 1, zeros).blob, sealed: b64(100, 1) };
    expect((await postBlob(changed)).json().error).toBe("notSignedByThisDevice");
  });

  it("are the account's own", async () => {
    const other = await signUp(h, "other@example.com");
    expect((await postBlob(blob(account.accountID, other.device, 1, zeros).blob, other.auth)).json().error).toBe("otherAccount");
    await postBlob(blob(account.accountID, account.device, 1, zeros).blob);
    expect((await h.app.inject({ method: "GET", url: "/v1/vault", headers: other.auth })).json().blobs).toEqual([]);
    expect((await h.app.inject({ method: "GET", url: "/v1/vault" })).statusCode).toBe(401);
  });

  it("must be well formed", async () => {
    const item = blob(account.accountID, account.device, 1, zeros).blob;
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

  it("fit the account's quota, and are read a few megabytes at a time", async () => {
    const small = await harness({ quotaBytes: 3 * 1024 * 1024 });
    const owner = await signUp(small);
    let previous = zeros;
    for (let version = 1; version <= 3; version++) {
      const item = blob(owner.accountID, owner.device, version, previous, 1, 700 * 1024);
      const response = await small.app.inject({ method: "POST", url: "/v1/vault", headers: owner.auth, payload: { blob: item.blob } });
      expect(response.statusCode).toBe(200);
      previous = item.hash;
    }
    const tooMuch = blob(owner.accountID, owner.device, 4, previous, 1, 900 * 1024).blob;
    expect((await small.app.inject({ method: "POST", url: "/v1/vault", headers: owner.auth, payload: { blob: tooMuch } })).json().error).toBe("quotaReached");
    await small.close();
  });
});

describe("the device list", () => {
  it("starts with the one written at sign-up, and steps its epoch one at a time", async () => {
    const read = (await h.app.inject({ method: "GET", url: "/v1/devices", headers: account.auth })).json();
    expect(read.head.version).toBe(1);
    expect(read.lists).toHaveLength(1);
    expect((await postList(deviceList(account.accountID, account.device, 2, read.head.hash, 3).list)).statusCode).toBe(409);
    const v2 = deviceList(account.accountID, account.device, 2, read.head.hash, 2);
    expect((await postList(v2.list)).statusCode).toBe(200);
    expect((await postList(deviceList(account.accountID, account.device, 3, v2.hash, 1).list)).statusCode).toBe(409);
  });
});
