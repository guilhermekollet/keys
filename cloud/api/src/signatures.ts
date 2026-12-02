import { createPublicKey, type KeyObject, verify } from "node:crypto";

/** The purposes KeysCore signs for (`DeviceSigner.Purpose`): a signature for one never passes for another. */
export const Purpose = {
  blob: "keys-cloud/sign/blob/1",
  deviceList: "keys-cloud/sign/device-list/1",
  keyDelivery: "keys-cloud/sign/key-delivery/1",
  login: "keys-cloud/sign/login/1",
} as const;

/** A P256 public key from its X9.63 bytes (65, uncompressed), or null if it isn't a point on the curve. */
export function p256Key(x963: Buffer): KeyObject | null {
  if (x963.length !== 65 || x963[0] !== 4) return null;
  try {
    return createPublicKey({ key: { kty: "EC", crv: "P-256", x: x963.subarray(1, 33).toString("base64url"), y: x963.subarray(33).toString("base64url") }, format: "jwk" });
  } catch {
    return null;
  }
}

/**
 * Whether `signature` (r‖s, 64 bytes, as CryptoKit's `rawRepresentation`) is `key`'s ECDSA
 * P256/SHA-256 signature of the purpose label, a zero byte, then `data`: `DeviceSigner.verify`.
 */
export function verifySigned(purpose: string, data: Buffer, signature: Buffer, key: Buffer): boolean {
  const publicKey = p256Key(key);
  if (!publicKey || signature.length !== 64) return false;
  try {
    return verify("sha256", Buffer.concat([Buffer.from(purpose, "utf8"), Buffer.from([0]), data]), { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
  } catch {
    return false;
  }
}

/** `LoginProof.statement`. */
export function loginStatement(accountID: string, deviceID: string, timestamp: number): Buffer {
  return Buffer.from(`keys-cloud/login/1|${accountID.toLowerCase()}|${deviceID.toLowerCase()}|${timestamp}`, "utf8");
}
