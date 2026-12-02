import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, randomUUID, scrypt, timingSafeEqual } from "node:crypto";

export const sha256 = (data: Buffer | string): Buffer => createHash("sha256").update(data).digest();
export const hmac = (key: Buffer, data: string): Buffer => createHmac("sha256", key).update(data).digest();
export const random = (count: number): Buffer => randomBytes(count);
export const newID = (): string => randomUUID();

/** Standard base64 with padding, exactly as Swift's `base64EncodedString()` writes it, or null. */
export function canonicalBase64(text: unknown): Buffer | null {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) return null;
  const data = Buffer.from(text, "base64");
  return data.toString("base64") === text ? data : null;
}

/** Tokens handed to clients: 32 random bytes, base64url; only their SHA-256 is kept. */
export function newToken(): { token: string; hash: Buffer } {
  const token = randomBytes(32).toString("base64url");
  return { token, hash: sha256(token) };
}

export function sameBytes(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * The login secret, hashed slowly before it is kept (scrypt, 64 MiB). It is already a 256-bit key
 * derived from the master password and the account secret key, so this only keeps a stolen
 * database from serving as a list of logins.
 */
export function hashLoginSecret(secret: Buffer, salt: Buffer, cost = 16): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(secret, salt, 32, { N: 1 << cost, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }, (error, key) => (error ? reject(error) : resolve(key)));
  });
}

/**
 * The sign-in name as KeysCore reads it (`MasterPassword.normalizedIdentity`): ASCII spaces, tabs
 * and line breaks trimmed from both ends, Unicode NFC, then lower case. Kept in step with the Swift
 * side by the shared vectors in cloud/vectors.
 */
export function normalizedIdentity(identity: string): string {
  return identity.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "").normalize("NFC").toLowerCase();
}

/** A UUID made from bytes (for answers about emails without an account, which must look real). */
export function uuidFrom(data: Buffer): string {
  const b = Buffer.from(data.subarray(0, 16));
  b[6] = ((b[6] ?? 0) & 0x0f) | 0x40;
  b[8] = ((b[8] ?? 0) & 0x3f) | 0x80;
  const hex = b.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Seals small secrets kept at rest (second-factor seeds) under a key from SECRETS_KEY: AES-256-GCM. */
export class SecretBox {
  private readonly key: Buffer;

  constructor(secretsKey: string, label: string) {
    this.key = Buffer.from(hkdfSync("sha256", Buffer.from(secretsKey), Buffer.alloc(0), `keys-cloud/${label}/1`, 32));
  }

  /** Sealed for `context` (the account's id, say): opened under another, it fails. */
  seal(plain: Buffer, context: string): Buffer {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, nonce);
    cipher.setAAD(Buffer.from(context, "utf8"));
    const sealed = Buffer.concat([cipher.update(plain), cipher.final()]);
    return Buffer.concat([nonce, sealed, cipher.getAuthTag()]);
  }

  open(box: Buffer, context: string): Buffer {
    const decipher = createDecipheriv("aes-256-gcm", this.key, box.subarray(0, 12));
    decipher.setAAD(Buffer.from(context, "utf8"));
    decipher.setAuthTag(box.subarray(box.length - 16));
    return Buffer.concat([decipher.update(box.subarray(12, box.length - 16)), decipher.final()]);
  }
}

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 base32, no padding: how authenticator apps read a seed. */
export function base32(data: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += base32Alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += base32Alphabet[(value << (5 - bits)) & 31];
  return output;
}
