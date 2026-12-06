// [xh] Standard Webhooks signing, ported from cao_events/signing.py.
import { createHmac, timingSafeEqual } from "node:crypto";

const PREFIX = "whsec_";

export class SecretError extends Error {}

export function decodeSecret(secret: unknown): Buffer {
  if (typeof secret !== "string" || !secret.startsWith(PREFIX)) {
    throw new SecretError("secret must start with whsec_");
  }

  const encoded = secret.slice(PREFIX.length);

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length % 4 !== 0) {
    throw new SecretError("secret is not valid base64");
  }

  const key = Buffer.from(encoded, "base64");

  if (key.length < 24 || key.length > 64) throw new SecretError("secret must decode to 24-64 bytes");

  return key;
}

export function sign(secrets: string[], msgId: string, timestamp: number, body: string): string {
  const content = `${msgId}.${timestamp}.${body}`;

  return secrets
    .map((s) => `v1,${createHmac("sha256", decodeSecret(s)).update(content).digest("base64")}`)
    .join(" ");
}

export function webhookHeaders(
  secrets: string[],
  msgId: string,
  body: string,
  subscriptionId: string,
  now = Date.now(),
): Record<string, string> {
  const ts = Math.floor(now / 1000);

  return {
    "content-type": "application/json",
    "webhook-id": msgId,
    "webhook-timestamp": String(ts),
    "webhook-signature": sign(secrets, msgId, ts, body),
    "X-MCP-Subscription-Id": subscriptionId,
  };
}

/** Receiver-side verification (tests and local receivers). */
export function verify(secret: string, headers: Record<string, string>, body: string, now = Date.now()): boolean {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const ts = Number(lower["webhook-timestamp"]);
  const msgId = lower["webhook-id"];
  const provided = (lower["webhook-signature"] ?? "").split(" ");

  if (!Number.isInteger(ts) || !msgId || Math.abs(now / 1000 - ts) > 300) return false;
  const expected = Buffer.from(sign([secret], msgId, ts, body));

  return provided.some((p) => {
    const candidate = Buffer.from(p);

    return candidate.length === expected.length && timingSafeEqual(candidate, expected);
  });
}
