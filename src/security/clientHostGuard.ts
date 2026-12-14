import dns from 'dns';
import net from 'net';
import { IncomingMessage } from 'http';

export interface ClientHostGuardOptions {
  /** Comma-separated hostnames/IPs blocked from ALL Vault routes (except optional health). */
  blockedHosts?: string[];
  /**
   * Comma-separated hostnames/IPs blocked from personal browser/passkey routes
   * (`/api/v1/browser/*`). Defaults to `['solidstate.local', 'ww2.local']`.
   */
  personalBlockedHosts?: string[];
  /**
   * Optional strict allowlist of hostnames/IPs permitted on `/api/v1/browser/*`.
   * When non-empty, ANY client IP not matching this allowlist (or loopback) is rejected with 403.
   */
  personalAllowedHosts?: string[];
  /** Cache TTL for hostname -> IP resolution (ms). */
  cacheTtlMs?: number;
  /** Optional custom resolver for deterministic unit testing. */
  resolver?: (hostname: string) => Promise<string[]>;
}

export interface HostAccessDecision {
  allowed: boolean;
  clientIp: string;
  reason?: string;
  matchedRule?: string;
}

export function normalizeIp(raw: string | undefined | null): string {
  let ip = String(raw || '').trim();
  if (!ip) return '';
  if (ip.includes(',')) {
    ip = ip.split(',')[0].trim();
  }
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  if (ip === '::1') return '127.0.0.1';
  // Strip IPv6 zone IDs if present
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct);
  return ip.toLowerCase();
}

export function isLoopbackIp(ip: string): boolean {
  return ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.');
}

export function extractClientIp(req: IncomingMessage): string {
  const socketIp = normalizeIp(req.socket?.remoteAddress);
  // Only trust X-Real-IP / X-Forwarded-For when traffic arrives via local Nginx reverse proxy
  if (isLoopbackIp(socketIp)) {
    const xRealIp = typeof req.headers['x-real-ip'] === 'string' ? normalizeIp(req.headers['x-real-ip']) : '';
    if (xRealIp) return xRealIp;
    const xff = typeof req.headers['x-forwarded-for'] === 'string' ? normalizeIp(req.headers['x-forwarded-for']) : '';
    if (xff) return xff;
  }
  return socketIp || '127.0.0.1';
}

function parseHostList(raw: string | undefined, fallback: string[]): string[] {
  if (raw === undefined) return [...fallback];
  return raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

async function defaultResolveHost(hostname: string): Promise<string[]> {
  if (net.isIP(hostname)) {
    return [normalizeIp(hostname)];
  }
  try {
    const records = await dns.promises.lookup(hostname, { all: true });
    return Array.from(new Set(records.map((r) => normalizeIp(r.address)).filter(Boolean)));
  } catch {
    return [];
  }
}

export class ClientHostGuard {
  private readonly blockedHosts: string[];
  private readonly personalBlockedHosts: string[];
  private readonly personalAllowedHosts: string[];
  private readonly cacheTtlMs: number;
  private readonly resolver: (hostname: string) => Promise<string[]>;
  private readonly ipCache = new Map<string, { ips: string[]; expiresAt: number }>();

  constructor(options: ClientHostGuardOptions = {}) {
    this.blockedHosts =
      options.blockedHosts !== undefined
        ? options.blockedHosts.map((s) => s.trim().toLowerCase()).filter(Boolean)
        : parseHostList(process.env.VAULT_BLOCKED_HOSTS, []);
    this.personalBlockedHosts =
      options.personalBlockedHosts !== undefined
        ? options.personalBlockedHosts.map((s) => s.trim().toLowerCase()).filter(Boolean)
        : parseHostList(process.env.VAULT_PERSONAL_BLOCKED_HOSTS, ['solidstate.local', 'ww2.local']);
    this.personalAllowedHosts =
      options.personalAllowedHosts !== undefined
        ? options.personalAllowedHosts.map((s) => s.trim().toLowerCase()).filter(Boolean)
        : parseHostList(process.env.VAULT_PERSONAL_ALLOWED_HOSTS, []);
    this.cacheTtlMs = options.cacheTtlMs ?? 60_000;
    this.resolver = options.resolver ?? defaultResolveHost;
  }

  private async resolveMany(hosts: string[]): Promise<Map<string, string>> {
    const now = Date.now();
    const ipToHost = new Map<string, string>();
    for (const host of hosts) {
      const cached = this.ipCache.get(host);
      let ips: string[];
      if (cached && cached.expiresAt > now) {
        ips = cached.ips;
      } else {
        ips = await this.resolver(host);
        this.ipCache.set(host, { ips, expiresAt: now + this.cacheTtlMs });
      }
      for (const ip of ips) {
        if (!ipToHost.has(ip)) ipToHost.set(ip, host);
      }
    }
    return ipToHost;
  }

  public async evaluate(req: IncomingMessage, pathname: string): Promise<HostAccessDecision> {
    const clientIp = extractClientIp(req);
    const isHealthEndpoint = pathname === '/v1/sys/health';
    const isPersonalBrowserEndpoint = pathname.startsWith('/api/v1/browser/');

    // 1. Global host blocklist (e.g. VAULT_BLOCKED_HOSTS=solidstate.local,ww2.local)
    if (!isHealthEndpoint && this.blockedHosts.length > 0) {
      const blockedMap = await this.resolveMany(this.blockedHosts);
      const matched = blockedMap.get(clientIp);
      if (matched) {
        return {
          allowed: false,
          clientIp,
          matchedRule: matched,
          reason: `Access denied: host "${matched}" (${clientIp}) is blocked from accessing Native Secrets Vault`
        };
      }
    }

    // 2. Personal browser / passkey isolation (/api/v1/browser/*)
    if (isPersonalBrowserEndpoint) {
      if (this.personalBlockedHosts.length > 0) {
        const personalBlockedMap = await this.resolveMany(this.personalBlockedHosts);
        const matched = personalBlockedMap.get(clientIp);
        if (matched) {
          return {
            allowed: false,
            clientIp,
            matchedRule: matched,
            reason: `Access denied: host "${matched}" (${clientIp}) is blocked from personal passkey & browser vault routes`
          };
        }
      }

      if (this.personalAllowedHosts.length > 0 && !isLoopbackIp(clientIp)) {
        const allowedMap = await this.resolveMany(this.personalAllowedHosts);
        if (!allowedMap.has(clientIp)) {
          return {
            allowed: false,
            clientIp,
            reason: `Access denied: client IP ${clientIp} is not in VAULT_PERSONAL_ALLOWED_HOSTS`
          };
        }
      }
    }

    return { allowed: true, clientIp };
  }
}
