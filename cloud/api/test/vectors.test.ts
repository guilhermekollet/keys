import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { normalizedIdentity } from "../src/crypto.js";
import { blobHash, blobSchema, deviceListHash, deviceListSchema } from "../src/formats.js";

const vectors = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));

describe("the vectors shared with KeysCore", () => {
  it("give the same version hashes", () => {
    for (const item of vectors.blobs) expect(blobHash(blobSchema.parse(item.blob)).toString("base64")).toBe(item.hash);
    for (const item of vectors.deviceLists) expect(deviceListHash(deviceListSchema.parse(item.list)).toString("base64")).toBe(item.hash);
  });

  it("read emails the same way", () => {
    for (const item of vectors.identities) expect(normalizedIdentity(item.input)).toBe(item.normalized);
  });
});
