import { z } from "zod";
import { canonicalBase64, sha256 } from "./crypto.js";

/**
 * The shapes KeysCore sends, as Swift's JSONEncoder writes them (UUIDs in capitals, bytes in
 * base64, numbers as numbers), and the hash of a version's signed bytes, computed exactly as
 * `CloudBlob.head` and `DeviceList.head` compute it. The server checks shape and chain only: it
 * holds no key, so what's sealed it can neither read nor judge.
 */

export const uuidString = z.string().regex(/^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/);
const uuid = uuidString;
const uint = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const epoch = z.number().int().min(1).max(0xffff_ffff);
const b64 = (min: number, max: number) =>
  z.string().refine((text) => {
    const data = canonicalBase64(text);
    return data !== null && data.length >= min && data.length <= max;
  }, "base64");

export const MiB = 1024 * 1024;

export const blobSchema = z.object({
  format: z.literal("keys-cloud-blob/1"),
  accountID: uuid,
  version: uint.min(1),
  previousHash: b64(32, 32),
  keyEpoch: epoch,
  deviceID: uuid,
  createdAtMillis: z.number().int().min(Number.MIN_SAFE_INTEGER).max(Number.MAX_SAFE_INTEGER),
  sealed: b64(1, 32 * MiB),
  signature: b64(64, 64),
});
export type Blob = z.infer<typeof blobSchema>;

export const deviceListSchema = z.object({
  format: z.literal("keys-cloud-devices/1"),
  accountID: uuid,
  version: uint.min(1),
  previousHash: b64(32, 32),
  keyEpoch: epoch,
  signerID: uuid,
  sealed: b64(1, MiB),
  signature: b64(64, 64),
});
export type DeviceList = z.infer<typeof deviceListSchema>;

const chainHead = z.object({ version: uint, hash: b64(32, 32), epoch: z.number().int().min(0).max(0xffff_ffff) });

export const deliverySchema = z.object({
  format: z.literal("keys-cloud-delivery/1"),
  accountID: uuid,
  recipientID: uuid,
  senderID: uuid,
  list: chainHead,
  ephemeralKey: b64(65, 65),
  sealed: b64(1, 4096),
  signature: b64(64, 64),
});

const method = z.union([
  z.object({ password: z.object({ serverSalt: b64(16, 64), iterations: z.number().int().min(600_000).max(10_000_000) }) }).strict(),
  z.object({ recoveryKey: z.object({ salt: b64(16, 64) }) }).strict(),
  z.object({ passkey: z.object({ credentialID: b64(1, 1024), prfSalt: b64(16, 64) }) }).strict(),
]);

export const envelopeSchema = z.object({
  format: z.literal("keys-cloud-envelope/1"),
  accountID: uuid,
  keyEpoch: epoch,
  method,
  sealed: b64(1, 1024),
});
export type Envelope = z.infer<typeof envelopeSchema>;

export function envelopeMethod(envelope: Envelope): "password" | "recoveryKey" | "passkey" {
  if ("password" in envelope.method) return "password";
  if ("recoveryKey" in envelope.method) return "recoveryKey";
  return "passkey";
}

/** A device's public signing key: P256, X9.63 uncompressed (65 bytes, starting 0x04). */
export const publicKey = b64(65, 65).refine((text) => canonicalBase64(text)?.[0] === 4, "uncompressed P256 key");

const signed = (header: string, sealed: string): Buffer =>
  sha256(Buffer.concat([Buffer.from(`${header}|`, "utf8"), canonicalBase64(sealed) ?? Buffer.alloc(0)]));

/** `CloudBlob.head.hash`: SHA-256 of the header, "|", and the sealed bytes. */
export function blobHash(blob: Blob): Buffer {
  const header = [blob.format, blob.accountID.toLowerCase(), blob.version, blob.previousHash, blob.keyEpoch, blob.deviceID.toLowerCase(), blob.createdAtMillis].join("|");
  return signed(header, blob.sealed);
}

/** `DeviceList.head.hash`. */
export function deviceListHash(list: DeviceList): Buffer {
  const header = [list.format, list.accountID.toLowerCase(), list.version, list.previousHash, list.keyEpoch, list.signerID.toLowerCase()].join("|");
  return signed(header, list.sealed);
}
