// [xh] Outbound callback guard, ported from cao_events/netguard.py.
// https only, allowed ports, every resolved address must be public, connection pinned
// to a validated address (DNS-rebinding defence), TLS still verifies the hostname,
// redirects are never followed.
import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";

const MAX_RESPONSE_BYTES = 64 * 1024;

export class GuardError extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(reason);
    this.reason = reason;
  }
}

export interface Target {
  url: URL;
  host: string;
  port: number;
  ip: string;
}

export interface PostResponse {
  status: number;
  body: string;
}

export type Resolver = (host: string) => Promise<string[]>;

export type Transport = (target: Target, headers: Record<string, string>, body: string, timeoutMs: number)
  => Promise<PostResponse>;

const blocked = new BlockList();

for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) {
  blocked.addSubnet(net, prefix, "ipv4");
}

for (const [net, prefix] of [
  // Special-purpose blocks inside 2000::/3 (IANA IPv6 special registry). Everything outside 2000::/3 is
  // rejected below by the allowlist, which covers ::, ::1, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, fc00::/7,
  // fe80::/10, fec0::/10, ff00::/8 and any future local-use prefix.
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["2620:4f:8000::", 48], ["3fff::", 20], ["5f00::", 16],
] as const) {
  blocked.addSubnet(net, prefix, "ipv6");
}

const globalUnicast6 = new BlockList();
globalUnicast6.addSubnet("2000::", 3, "ipv6");

export function isPublicAddress(ip: string): boolean {
  const family = isIP(ip);

  if (family === 0) return false;
  // IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:xxxx:xxxx) is judged by its IPv4 part.
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);

  if (mapped) return isPublicAddress(mapped[1]!);
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);

  if (mappedHex) {
    const n = (parseInt(mappedHex[1]!, 16) << 16 >>> 0) + parseInt(mappedHex[2]!, 16);

    return isPublicAddress([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
  }

  if (family === 6 && !globalUnicast6.check(ip, "ipv6")) return false;

  return !blocked.check(ip, family === 4 ? "ipv4" : "ipv6");
}

export function parseCallback(value: unknown, allowedPorts: ReadonlySet<number>): Omit<Target, "ip"> {
  if (typeof value !== "string" || value.length > 2048) throw new GuardError("invalid_url");
  let url: URL;

  try {
    url = new URL(value);
  } catch {
    throw new GuardError("invalid_url");
  }

  if (url.protocol !== "https:" || url.username || url.password || !url.hostname || url.hash) {
    throw new GuardError("invalid_url");
  }

  const port = url.port ? Number(url.port) : 443;

  if (!allowedPorts.has(port)) throw new GuardError("blocked_port");
  const host = url.hostname.replace(/^\[|\]$/g, "");

  if (isIP(host)) throw new GuardError("ip_literal");

  return { url, host, port };
}

export const systemResolver: Resolver = async (host) => {
  try {
    return [...new Set((await lookup(host, { all: true })).map((a) => a.address))].sort();
  } catch {
    throw new GuardError("dns_failure");
  }
};

export async function pin(target: Omit<Target, "ip">, resolver: Resolver): Promise<Target> {
  const addresses = await resolver(target.host);

  if (!addresses.length) throw new GuardError("dns_failure");

  if (!addresses.every(isPublicAddress)) throw new GuardError("non_public_address");

  return { ...target, ip: addresses[0]! };
}

export const httpsTransport: Transport = (target, headers, body, timeoutMs) =>
  new Promise((resolve, reject) => {
    const family = isIP(target.ip);
    let settled = false;
    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      fn();
    };
    const req = request({
      host: target.host,
      servername: target.host,
      port: target.port,
      path: `${target.url.pathname}${target.url.search}`,
      method: "POST",
      headers: { ...headers, "content-length": Buffer.byteLength(body) },
      agent: false, // no pooled sockets: every request connects to the address checked for this attempt
      lookup: (_hostname, options, callback) => {
        // Node passes either the single-address or the `all` callback shape.
        if ((options as { all?: boolean }).all) {
          (callback as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: target.ip, family }]);
        } else {
          (callback as (e: null, a: string, f: number) => void)(null, target.ip, family);
        }
      },
    }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const finish = () => done(() => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size <= MAX_RESPONSE_BYTES) {
          chunks.push(chunk);

          return;
        }
        // Enough to judge the response: stop reading instead of waiting for a slow sender.
        finish();
        req.destroy();
      });
      res.on("end", finish);
      res.on("error", () => done(() => reject(new GuardError("connect_error"))));
    });
    // One deadline for DNS-free connect, TLS, request and the whole response.
    const deadline = setTimeout(() => {
      done(() => reject(new GuardError("timeout")));
      req.destroy();
    }, timeoutMs);
    req.on("error", (error) => done(() => reject(error instanceof GuardError ? error : new GuardError("connect_error"))));
    req.end(body);
  });
