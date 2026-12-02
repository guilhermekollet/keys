import { createHmac } from "node:crypto";
import { base32 } from "./crypto.js";

/** Codes from an authenticator app (RFC 6238: HMAC-SHA1, 30 seconds, 6 digits). */
export const totpPeriod = 30;

export function totpCode(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const value = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, "0");
}

/**
 * The time step `code` belongs to, allowing one step of clock drift either way, if it is later
 * than `lastStep` (so a code is never accepted twice); otherwise null.
 */
export function verifyTOTP(secret: Buffer, code: unknown, now: Date, lastStep: number): number | null {
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) return null;
  const current = Math.floor(now.getTime() / 1000 / totpPeriod);
  for (const step of [current - 1, current, current + 1]) {
    if (step > lastStep && totpCode(secret, step) === code) return step;
  }
  return null;
}

export function totpURI(secret: Buffer, email: string): string {
  const label = encodeURIComponent(`Keys:${email}`);
  return `otpauth://totp/${label}?secret=${base32(secret)}&issuer=Keys&algorithm=SHA1&digits=6&period=${totpPeriod}`;
}
