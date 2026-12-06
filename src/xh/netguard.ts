// [xh] Outbound callback guard, ported from cao_events/netguard.py.
// https only, allowed ports, every resolved address must be public, connection pinned
// to a validated address (DNS-rebinding defence), TLS still verifies the hostname,
// redirects are never followed.
import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";

const MAX_RESPONSE_BYTES = 64 * 1024;

export class GuardError extends Error {
  constructor(readonly reason: string) {
    super(reason);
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
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["100::", 64], ["2001::", 23],
  ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
] as const) {
  blocked.addSubnet(net, prefix, "ipv6");
}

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

    const req = request({
      host: target.host,
      servername: target.host,
      port: target.port,
      path: `${target.url.pathname}${target.url.search}`,
      method: "POST",
      headers: { ...headers, "content-length": Buffer.byteLength(body) },
      timeout: timeoutMs,
      lookup: (_hostname, options, callback) => {
        // SAFETY: Node passes either the single-address or `all` callback shape.
        if ((options as { all?: boolean }).all) {
          (callback as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: target.ip, family }]);
        } else {
          (callback as (e: null, a: string, f: number) => void)(null, target.ip, family);
        }
      },
    }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;

        if (size <= MAX_RESPONSE_BYTES) chunks.push(chunk);
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", () => reject(new GuardError("connect_error")));
    });

    req.on("timeout", () => req.destroy(new GuardError("timeout")));
    req.on("error", (error) => reject(error instanceof GuardError ? error : new GuardError("connect_error")));
    req.end(body);
  });
