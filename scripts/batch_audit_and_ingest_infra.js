#!/usr/bin/env node
/**
 * scripts/batch_audit_and_ingest_infra.js
 * ──────────────────────────────────────────────────────────────────────────────
 * Atomic Batch Infrastructure Completeness Auditor & Smart-Ingest Utility
 * for Native Secrets Vault (`http://vault.local`).
 *
 * Strict Operational & Security Guarantees:
 *   1. ZERO 1-by-1 HTTP Write Loops:
 *      - Dispatches ONE atomic `POST /api/v1/ingest/smart` (`format: "kv-bundle-json"`,
 *        `merge: true`) for all infrastructure KV v2 namespaces.
 *      - Dispatches ONE atomic `POST /api/v1/browser/:userId/ingest`
 *        (`format: "browser-logins-json"`) for all `.local` & control-plane
 *        Winome browser credentials + sensitive-form records.
 *   2. ZERO Hardcoded Secrets, Private LAN IPv4s, or MAC Addresses:
 *      - Resolves Vault endpoints strictly via `.local` mDNS / loopback aliases
 *        (`http://vault.local`, `http://varnish.local:8200`,
 *        `http://solidstate.local:8200`, `http://ww2.local:8200`,
 *        `http://watercooled.local:8200`, `http://127.0.0.1:8200`).
 *      - Reads secrets dynamically at runtime from local `.env`, Winome config,
 *        MCP config, optional `--extra-bundle=<json-path>`, and existing Vault
 *        records without ever logging or printing raw secret values.
 *   3. SHA-256 Content-Hash Idempotency:
 *      - Re-running when secrets are unchanged incurs 0 AES-GCM re-encryptions,
 *        0 version increments, and 0 `vault-state.json` disk writes.
 *
 * Usage:
 *   node scripts/batch_audit_and_ingest_infra.js --audit
 *   node scripts/batch_audit_and_ingest_infra.js --dry-run
 *   node scripts/batch_audit_and_ingest_infra.js [--extra-bundle=/path/to/bundle.json]
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');

const VAULT_ROOT_DIR = path.resolve(__dirname, '..');
const PROJECTS_DIR = path.resolve(VAULT_ROOT_DIR, '..');

const CANDIDATE_VAULT_URLS = [
  process.env.VAULT_ADDR,
  process.env.NSV_ADDR,
  'http://vault.local',
  'http://control.local:8200',
  'http://varnish.local:8200',
  'http://solidstate.local:8200',
  'http://ww2.local:8200',
  'http://watercooled.local:8200',
  'http://127.0.0.1:8200'
].filter(Boolean);

const REQUIRED_INFRA_MATRIX = [
  {
    subsystem: 'Cockpit & Admin Control Plane (cockpit.local / admin.local)',
    path: 'cms-admin',
    requiredKeys: ['ADMIN_USER', 'ADMIN_PASSWORD', 'ADMIN_PASSWORD_SHA256', 'ADMIN_API_KEY', 'JWT_SECRET', 'MONGO_URI', 'REDIS_URL']
  },
  {
    subsystem: 'Multi-Domain CMS Core (cms/prod)',
    path: 'cms/prod',
    requiredKeys: ['ADMIN_USER', 'ADMIN_PASSWORD', 'ADMIN_API_KEY', 'JWT_SECRET', 'CMS_ENCRYPTION_KEY', 'SESSION_SECRET', 'MONGODB_URI', 'REDIS_URL', 'GRAFANA_API_KEY', 'SPARK_MCP_API_KEY']
  },
  {
    subsystem: 'Nighthawk R7000 WAN Router Cutover (infra/r7000)',
    path: 'infra/r7000',
    requiredKeys: ['R7000_ADMIN_USER', 'R7000_ADMIN_PASSWORD', 'R7000_ROUTER_URL', 'R7000_ACTIVE_WAN_TARGET', 'R7000_STANDBY_WAN_TARGET']
  },
  {
    subsystem: 'Telemetry, Grafana & Loki (grafana.local)',
    path: 'telemetry/prod',
    requiredKeys: ['GRAFANA_URL', 'GRAFANA_ADMIN_USER', 'GRAFANA_ADMIN_PASSWORD', 'GRAFANA_API_KEY', 'GRAFANA_CLIENT_ID', 'GRAFANA_CLIENT_SECRET', 'CRM_API_KEY', 'CRM_API_SECRET']
  },
  {
    subsystem: 'Job Runner Orchestrator (jobs.local)',
    path: 'job-runner/prod',
    requiredKeys: ['JOB_RUNNER_URL', 'CMS_CLIENT_ID', 'CMS_CLIENT_SECRET', 'CMS_TOKEN_URL', 'CMS_API_BASE', 'FRAPPE_URL']
  },
  {
    subsystem: 'CRM Backend & Outbound Messaging (crm.local)',
    path: 'crm-backend/prod',
    requiredKeys: ['CRM_BACKEND_URL', 'CRM_API_KEY', 'CRM_API_SECRET', 'FRAPPE_API_KEY', 'FRAPPE_API_SECRET', 'RESEND_API_KEY', 'MONGODB_URI']
  },
  {
    subsystem: 'Email Providers & Webhooks (email-crm/prod)',
    path: 'email-crm/prod',
    requiredKeys: ['RESEND_API_KEY', 'RESEND_WEBHOOK_SECRET', 'BREVO_API_KEY', 'SENDGRID_API_KEY', 'FRAPPE_API_KEY', 'FRAPPE_API_SECRET']
  },
  {
    subsystem: 'Orders Backend & Checkout (orders.local)',
    path: 'orders-backend/prod',
    requiredKeys: ['ORDERS_BACKEND_URL', 'CRM_BACKEND_URL', 'CRM_API_KEY', 'PAYPAL_ENV', 'PAYPAL_CLIENT_ID', 'PAYPAL_CLIENT_SECRET', 'PAYPAL_SANDBOX_CLIENT_ID', 'PAYPAL_SANDBOX_CLIENT_SECRET', 'MONGODB_URI']
  },
  {
    subsystem: 'PayPal & x402 Billing (billing/prod)',
    path: 'billing/prod',
    requiredKeys: ['PAYPAL_ENV', 'PAYPAL_CLIENT_ID', 'PAYPAL_CLIENT_SECRET', 'PAYPAL_SANDBOX_CLIENT_ID', 'PAYPAL_SANDBOX_CLIENT_SECRET', 'X402_TREASURY_ADDRESS', 'X402_TREASURY_PRIVATE_KEY']
  },
  {
    subsystem: 'Users Backend & Winome SSO Broker (users.local)',
    path: 'users-backend/prod',
    requiredKeys: ['USERS_BACKEND_URL', 'USERS_BACKEND_SECRET_KEY', 'SECRET_KEY', 'ADMIN_API_KEY', 'WINOME_GOD_API_KEY', 'VAULT_BROKER_TOKEN', 'USERS_BACKEND_DB_USER', 'USERS_BACKEND_DB_PASSWORD']
  },
  {
    subsystem: 'Mail MTA Postfix / Dovecot IMAP (mail.local)',
    path: 'mail/prod',
    requiredKeys: ['MAIL_HOST', 'MAIL_FQDN', 'SMTP_SUBMISSION_PORT', 'IMAPS_PORT', 'SASL_AUTH_BACKEND', 'ACTIVE_MAILBOX_ACCOUNTS', 'OPENDKIM_KEY_TABLE_PATH', 'RESEND_API_KEY', 'BREVO_API_KEY', 'SENDGRID_API_KEY']
  },
  {
    subsystem: 'MongoDB, MySQL & Redis Cluster Databases (databases/prod)',
    path: 'databases/prod',
    requiredKeys: ['MONGODB_PRIMARY_URI', 'MONGODB_REPLICA_URI', 'FORUM_MONGODB_URI', 'MYSQL_PRIMARY_HOST', 'MYSQL_PRIMARY_PORT', 'MYSQL_ROOT_USER', 'MYSQL_ROOT_PASSWORD', 'USERS_BACKEND_MYSQL_USER', 'USERS_BACKEND_MYSQL_PASSWORD', 'REDIS_URL']
  },
  {
    subsystem: 'Awin Affiliate Network & Product Feeds (awin/prod)',
    path: 'awin/prod',
    requiredKeys: ['AWIN_PUBLISHER_ID', 'AWIN_MERCHANT_ID', 'AWIN_DATAFEED_API_KEY']
  },
  {
    subsystem: 'DNS Authority, Cloudflare & Registrar Status (cloudflare-dns/prod)',
    path: 'cloudflare-dns/prod',
    requiredKeys: ['DNS_AUTHORITY_MODE', 'PRIMARY_NAMESERVER_HOST', 'SECONDARY_NAMESERVER_HOST', 'TLS_ACME_PROVIDER', 'CLOUDFLARE_API_STATUS', 'GODADDY_API_STATUS']
  },
  {
    subsystem: 'GitHub OAuth, Webhooks & Deploy Identity (github/prod)',
    path: 'github/prod',
    requiredKeys: ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'GITHUB_WEBHOOK_SECRET', 'GITHUB_PRIMARY_USER', 'GITHUB_ORG_HANDLE']
  },
  {
    subsystem: 'OAuth & Social Platform Credentials (oauth/prod)',
    path: 'oauth/prod',
    requiredKeys: ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'GITHUB_WEBHOOK_SECRET', 'LINKEDIN_CLIENT_ID', 'LINKEDIN_CLIENT_SECRET', 'X_API_KEY', 'FB_APP_ID', 'IG_USERNAME']
  },
  {
    subsystem: 'Google Cloud, Gmail, GSC & Gemini APIs (google-apis/prod)',
    path: 'google-apis/prod',
    requiredKeys: ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'GEMINI_API_KEY', 'OPENROUTER_API_KEY', 'INDEXNOW_KEY']
  },
  {
    subsystem: 'MCP Sidecars, OBS & Agent Service Keys (mcp/prod)',
    path: 'mcp/prod',
    requiredKeys: ['SPARK_MCP_API_KEY', 'OBS_WEBSOCKET_URL', 'OBS_WEBSOCKET_PASSWORD', 'GEMINI_API_KEY']
  }
];

function sha256Hex(val) {
  return crypto.createHash('sha256').update(String(val || ''), 'utf8').digest('hex');
}

function parseDotenvFile(filePath) {
  const out = {};
  if (!filePath || !fs.existsSync(filePath)) return out;
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const withoutExport = trimmed.replace(/^export\s+/, '');
    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = withoutExport.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = withoutExport.slice(eqIdx + 1).trim();
    if (!val) continue;
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (val !== '') out[key] = val;
  }
  return out;
}

function readJsonSafe(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (_) {
    return null;
  }
}

function resolveRootToken() {
  if (process.env.VAULT_TOKEN && process.env.VAULT_TOKEN.trim()) {
    return process.env.VAULT_TOKEN.trim();
  }
  if (process.env.NSV_TOKEN && process.env.NSV_TOKEN.trim()) {
    return process.env.NSV_TOKEN.trim();
  }
  const initCandidates = [
    process.env.NSV_INIT_FILE,
    path.join(VAULT_ROOT_DIR, '.vault-data', 'unseal-init.json'),
    '/home/robert/native-secrets-vault/.vault-data/unseal-init.json',
    '/var/lib/native-secrets-vault/unseal-init.json'
  ].filter(Boolean);

  for (const candidate of initCandidates) {
    const parsed = readJsonSafe(candidate);
    if (parsed && typeof parsed.root_token === 'string' && parsed.root_token.trim()) {
      return parsed.root_token.trim();
    }
  }
  return '';
}

function httpJsonRequest(baseUrl, method, endpoint, bodyObj, token, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const u = new URL(endpoint, baseUrl);
    const lib = u.protocol === 'https:' ? https : http;
    const payload = bodyObj !== undefined && bodyObj !== null ? JSON.stringify(bodyObj) : null;
    const headers = { Accept: 'application/json' };
    if (token) headers['X-Vault-Token'] = token;
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(payload));
    }

    const req = lib.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method,
        headers,
        timeout: timeoutMs
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed = {};
          try {
            parsed = raw ? JSON.parse(raw) : {};
          } catch (_) {
            parsed = { raw };
          }
          resolve({ status: res.statusCode || 0, body: parsed });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Timeout contacting ${u.href}`)));
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function resolveActiveVaultEndpoint() {
  for (const candidate of Array.from(new Set(CANDIDATE_VAULT_URLS))) {
    try {
      const clean = candidate.replace(/\/+$/, '');
      const sealRes = await httpJsonRequest(clean, 'GET', '/v1/sys/seal-status', null, '', 2500);
      if (sealRes.status === 200 && sealRes.body && sealRes.body.initialized && !sealRes.body.sealed) {
        return { baseUrl: clean, sealStatus: sealRes.body };
      }
    } catch (_) {}
  }
  throw new Error(
    `No unsealed Native Secrets Vault instance reachable across candidates: ${CANDIDATE_VAULT_URLS.join(', ')}`
  );
}

function setIfNonEmpty(targetObj, key, val) {
  if (val !== undefined && val !== null && String(val).trim() !== '') {
    targetObj[key] = String(val);
  }
}

async function buildBatchPayloads(vaultBaseUrl, rootToken, extraBundlePath) {
  const cmsEnv = parseDotenvFile(path.join(PROJECTS_DIR, 'multipleDomainCMS', '.env'));
  const winomeEnv = parseDotenvFile(path.join(os.homedir(), '.config', 'winome', 'winome.env'));
  const mcpConfig = readJsonSafe(path.join(os.homedir(), '.gemini', 'config', 'mcp_config.json'));
  const moltbookCreds = readJsonSafe(path.join(PROJECTS_DIR, 'multipleDomainCMS', 'data', 'moltbook_credentials.json'));
  const extraBundle = extraBundlePath ? readJsonSafe(path.resolve(extraBundlePath)) || {} : {};

  // Discover active Winome userId + existing browser logins (to extract verified R7000/Grafana/Awin/GitHub portal creds without hardcoding!)
  const selfRes = await httpJsonRequest(vaultBaseUrl, 'GET', '/api/v1/tokens/self', null, rootToken);
  const browserUserIds = (selfRes.body && Array.isArray(selfRes.body.browserUserIds) && selfRes.body.browserUserIds) || [];
  const primaryUserId = process.env.WINOME_USER_ID || browserUserIds[0] || 'default';

  let existingLogins = [];
  if (primaryUserId && primaryUserId !== 'default') {
    const loginsRes = await httpJsonRequest(
      vaultBaseUrl,
      'GET',
      `/api/v1/browser/${encodeURIComponent(primaryUserId)}/logins`,
      null,
      rootToken
    );
    if (loginsRes.status === 200 && Array.isArray(loginsRes.body.logins)) {
      existingLogins = loginsRes.body.logins;
    }
  }

  // Pull existing telemetry/prod so CRM_API_KEY / CRM_API_SECRET already in Vault are preserved
  let existingTelemetry = {};
  const telemRes = await httpJsonRequest(vaultBaseUrl, 'GET', '/v1/secret/data/telemetry/prod', null, rootToken);
  if (telemRes.status === 200 && telemRes.body?.data?.data) {
    existingTelemetry = telemRes.body.data.data;
  }

  // Pull existing infra/r7000, users-backend/prod, and databases/prod so standalone runs preserve remote-harvested values idempotently
  let existingR7000 = {};
  const r7000Res = await httpJsonRequest(vaultBaseUrl, 'GET', '/v1/secret/data/infra/r7000', null, rootToken);
  if (r7000Res.status === 200 && r7000Res.body?.data?.data) {
    existingR7000 = r7000Res.body.data.data;
  }
  let existingUsersBackend = {};
  const ubRes = await httpJsonRequest(vaultBaseUrl, 'GET', '/v1/secret/data/users-backend/prod', null, rootToken);
  if (ubRes.status === 200 && ubRes.body?.data?.data) {
    existingUsersBackend = ubRes.body.data.data;
  }
  let existingDatabases = {};
  const dbRes = await httpJsonRequest(vaultBaseUrl, 'GET', '/v1/secret/data/databases/prod', null, rootToken);
  if (dbRes.status === 200 && dbRes.body?.data?.data) {
    existingDatabases = dbRes.body.data.data;
  }

  // Resolve R7000 router credential from existing Vault KV or existing Winome gateway login record
  const routerGatewayLogin = existingLogins.find(
    (l) => l.id === 'cred_518dbe13ee23e4e51933' || (l.username === 'admin' && String(l.origin || '').includes('routerlogin'))
  );
  const r7000User = process.env.R7000_ADMIN_USER || existingR7000.R7000_ADMIN_USER || routerGatewayLogin?.username || 'admin';
  const r7000Pass = process.env.R7000_ADMIN_PASSWORD || existingR7000.R7000_ADMIN_PASSWORD || routerGatewayLogin?.password || '';

  // Resolve Grafana admin credential from existing Vault KV or existing :3010 Winome login record
  const grafanaPortLogin = existingLogins.find(
    (l) => l.origin === 'http://grafana.local' || (String(l.origin || '').endsWith(':3010') && l.username === 'admin')
  );
  const grafanaAdminUser = existingTelemetry.GRAFANA_ADMIN_USER || grafanaPortLogin?.username || 'admin';
  const grafanaAdminPass = existingTelemetry.GRAFANA_ADMIN_PASSWORD || grafanaPortLogin?.password || '';

  // Resolve Awin & GitHub portal logins from Winome Vault if present
  const awinLogin = existingLogins.find((l) => String(l.origin || '').includes('awin.com'));
  const githubLogin = existingLogins.find(
    (l) => l.origin === 'https://github.com' && (l.username === 'rbaindourov@gmail.com' || l.username === 'Robert-Baindourov')
  );

  // Resolve SSH public key if present on workstation
  let sshPubKey = '';
  for (const pubCand of [
    path.join(os.homedir(), '.ssh', 'id_ed25519.pub'),
    path.join(os.homedir(), '.ssh', 'id_rsa.pub')
  ]) {
    if (fs.existsSync(pubCand)) {
      sshPubKey = fs.readFileSync(pubCand, 'utf8').trim();
      break;
    }
  }

  const adminPassword = cmsEnv.ADMIN_PASSWORD || '';
  const adminPasswordSha256 =
    extraBundle.adminBackend?.ADMIN_PASSWORD_SHA256 ||
    (adminPassword ? sha256Hex(adminPassword) : '');
  const crmApiKey =
    extraBundle.telemetry?.CRM_API_KEY ||
    existingTelemetry.CRM_API_KEY ||
    cmsEnv.FRAPPE_API_KEY ||
    '';
  const crmApiSecret =
    extraBundle.telemetry?.CRM_API_SECRET ||
    existingTelemetry.CRM_API_SECRET ||
    cmsEnv.FRAPPE_API_SECRET ||
    '';
  const mysqlRootPassword =
    extraBundle.mysqlRootPassword ||
    cmsEnv.USERS_BACKEND_DB_PASSWORD ||
    '';

  const kvBundle = {
    'cms-admin': {},
    'cms/prod': {},
    'infra/r7000': {},
    'telemetry/prod': {},
    'job-runner/prod': {},
    'crm-backend/prod': {},
    'email-crm/prod': {},
    'orders-backend/prod': {},
    'billing/prod': {},
    'users-backend/prod': {},
    'mail/prod': {},
    'databases/prod': {},
    'awin/prod': {},
    'cloudflare-dns/prod': {},
    'github/prod': {},
    'oauth/prod': {},
    'google-apis/prod': {},
    'mcp/prod': {}
  };

  // 1. cms-admin (cockpit.local / admin.local)
  setIfNonEmpty(kvBundle['cms-admin'], 'ADMIN_USER', cmsEnv.ADMIN_USER || 'admin');
  setIfNonEmpty(kvBundle['cms-admin'], 'ADMIN_PASSWORD', adminPassword);
  setIfNonEmpty(kvBundle['cms-admin'], 'ADMIN_PASSWORD_SHA256', adminPasswordSha256);
  setIfNonEmpty(kvBundle['cms-admin'], 'ADMIN_API_KEY', cmsEnv.ADMIN_API_KEY);
  setIfNonEmpty(kvBundle['cms-admin'], 'JWT_SECRET', cmsEnv.JWT_SECRET);
  setIfNonEmpty(kvBundle['cms-admin'], 'CMS_ENCRYPTION_KEY', cmsEnv.CMS_ENCRYPTION_KEY || cmsEnv.JWT_SECRET);
  setIfNonEmpty(kvBundle['cms-admin'], 'MONGO_URI', cmsEnv.MONGO_URI || cmsEnv.MONGODB_URI);
  setIfNonEmpty(kvBundle['cms-admin'], 'REDIS_URL', cmsEnv.REDIS_URL);
  setIfNonEmpty(kvBundle['cms-admin'], 'COCKPIT_URL', 'http://cockpit.local');
  setIfNonEmpty(kvBundle['cms-admin'], 'ADMIN_URL', 'http://admin.local');

  // 2. cms/prod
  setIfNonEmpty(kvBundle['cms/prod'], 'ADMIN_USER', cmsEnv.ADMIN_USER);
  setIfNonEmpty(kvBundle['cms/prod'], 'ADMIN_PASSWORD', adminPassword);
  setIfNonEmpty(kvBundle['cms/prod'], 'ADMIN_API_KEY', cmsEnv.ADMIN_API_KEY);
  setIfNonEmpty(kvBundle['cms/prod'], 'JWT_SECRET', cmsEnv.JWT_SECRET);
  setIfNonEmpty(kvBundle['cms/prod'], 'CMS_ENCRYPTION_KEY', cmsEnv.CMS_ENCRYPTION_KEY);
  setIfNonEmpty(kvBundle['cms/prod'], 'SESSION_SECRET', cmsEnv.SESSION_SECRET);
  setIfNonEmpty(kvBundle['cms/prod'], 'MONGODB_URI', cmsEnv.MONGODB_URI);
  setIfNonEmpty(kvBundle['cms/prod'], 'MONGO_URI', cmsEnv.MONGO_URI || cmsEnv.MONGODB_URI);
  setIfNonEmpty(kvBundle['cms/prod'], 'REDIS_URL', cmsEnv.REDIS_URL);
  setIfNonEmpty(kvBundle['cms/prod'], 'GRAFANA_API_KEY', cmsEnv.GRAFANA_API_KEY);
  setIfNonEmpty(kvBundle['cms/prod'], 'SPARK_MCP_API_KEY', cmsEnv.SPARK_MCP_API_KEY);

  // 3. infra/r7000
  setIfNonEmpty(kvBundle['infra/r7000'], 'R7000_ADMIN_USER', r7000User);
  setIfNonEmpty(kvBundle['infra/r7000'], 'R7000_ADMIN_PASSWORD', r7000Pass);
  setIfNonEmpty(kvBundle['infra/r7000'], 'R7000_ROUTER_URL', 'https://www.routerlogin.net');
  setIfNonEmpty(kvBundle['infra/r7000'], 'R7000_ACTIVE_WAN_TARGET', 'ww2');
  setIfNonEmpty(kvBundle['infra/r7000'], 'R7000_STANDBY_WAN_TARGET', 'watercooled');

  // 4. telemetry/prod (grafana.local / loki.local / prometheus.local)
  setIfNonEmpty(kvBundle['telemetry/prod'], 'GRAFANA_URL', 'http://grafana.local');
  setIfNonEmpty(kvBundle['telemetry/prod'], 'GRAFANA_ADMIN_USER', grafanaAdminUser);
  setIfNonEmpty(kvBundle['telemetry/prod'], 'GRAFANA_ADMIN_PASSWORD', grafanaAdminPass);
  setIfNonEmpty(kvBundle['telemetry/prod'], 'GRAFANA_API_KEY', cmsEnv.GRAFANA_API_KEY);
  setIfNonEmpty(kvBundle['telemetry/prod'], 'GRAFANA_CLIENT_ID', cmsEnv.GRAFANA_CLIENT_ID);
  setIfNonEmpty(kvBundle['telemetry/prod'], 'GRAFANA_CLIENT_SECRET', cmsEnv.GRAFANA_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['telemetry/prod'], 'LOKI_URL', 'http://loki.local');
  setIfNonEmpty(kvBundle['telemetry/prod'], 'PROMETHEUS_URL', 'http://prometheus.local');
  setIfNonEmpty(kvBundle['telemetry/prod'], 'CRM_API_KEY', crmApiKey);
  setIfNonEmpty(kvBundle['telemetry/prod'], 'CRM_API_SECRET', crmApiSecret);

  // 5. job-runner/prod (jobs.local — normalized to .local hostnames)
  setIfNonEmpty(kvBundle['job-runner/prod'], 'JOB_RUNNER_URL', 'http://jobs.local');
  setIfNonEmpty(kvBundle['job-runner/prod'], 'CMS_CLIENT_ID', cmsEnv.CMS_CLIENT_ID);
  setIfNonEmpty(kvBundle['job-runner/prod'], 'CMS_CLIENT_SECRET', cmsEnv.CMS_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['job-runner/prod'], 'CMS_TOKEN_URL', 'http://ww2.local:3001/oauth/token');
  setIfNonEmpty(kvBundle['job-runner/prod'], 'CMS_API_BASE', 'http://ww2.local:8081');
  setIfNonEmpty(kvBundle['job-runner/prod'], 'FRAPPE_URL', cmsEnv.FRAPPE_URL);
  setIfNonEmpty(kvBundle['job-runner/prod'], 'GMAIL_CREDENTIALS_PATH', cmsEnv.GMAIL_CREDENTIALS_PATH);
  setIfNonEmpty(kvBundle['job-runner/prod'], 'ATTACHMENTS_DIR', cmsEnv.ATTACHMENTS_DIR);

  // 6. crm-backend/prod & email-crm/prod (crm.local)
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'CRM_BACKEND_URL', 'http://crm.local');
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'CRM_API_KEY', crmApiKey);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'CRM_API_SECRET', crmApiSecret);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'FRAPPE_API_KEY', cmsEnv.FRAPPE_API_KEY);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'FRAPPE_API_SECRET', cmsEnv.FRAPPE_API_SECRET);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'FRAPPE_AUTH_TOKEN', cmsEnv.FRAPPE_AUTH_TOKEN);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'RESEND_API_KEY', cmsEnv.RESEND_API_KEY);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'BREVO_API_KEY', cmsEnv.BREVO_API_KEY);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'SENDGRID_API_KEY', cmsEnv.SENDGRID_API_KEY);
  setIfNonEmpty(kvBundle['crm-backend/prod'], 'MONGODB_URI', 'mongodb://ww2.local:27017/multiDomainCMS');

  setIfNonEmpty(kvBundle['email-crm/prod'], 'RESEND_API_KEY', cmsEnv.RESEND_API_KEY);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'RESEND_WEBHOOK_SECRET', cmsEnv.RESEND_WEBHOOK_SECRET);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'RESEND_WEBHOOK_URL', cmsEnv.RESEND_WEBHOOK_URL);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'RESEND_RECEIVING_ADDRESS', cmsEnv.RESEND_RECEIVING_ADDRESS);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'BREVO_API_KEY', cmsEnv.BREVO_API_KEY);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'SENDGRID_API_KEY', cmsEnv.SENDGRID_API_KEY);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'FRAPPE_API_KEY', cmsEnv.FRAPPE_API_KEY);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'FRAPPE_API_SECRET', cmsEnv.FRAPPE_API_SECRET);
  setIfNonEmpty(kvBundle['email-crm/prod'], 'FRAPPE_AUTH_TOKEN', cmsEnv.FRAPPE_AUTH_TOKEN);

  // 7. orders-backend/prod & billing/prod (orders.local + PayPal Live & Sandbox)
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'ORDERS_BACKEND_URL', 'http://orders.local');
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'CRM_BACKEND_URL', 'http://crm.local');
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'CRM_API_KEY', crmApiKey);
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'PAYPAL_ENV', cmsEnv.PAYPAL_ENV || 'production');
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'PAYPAL_CLIENT_ID', cmsEnv.PAYPAL_CLIENT_ID);
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'PAYPAL_CLIENT_SECRET', cmsEnv.PAYPAL_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'PAYPAL_SANDBOX_CLIENT_ID', cmsEnv.PAYPAL_SANDBOX_CLIENT_ID);
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'PAYPAL_SANDBOX_CLIENT_SECRET', cmsEnv.PAYPAL_SANDBOX_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['orders-backend/prod'], 'MONGODB_URI', 'mongodb://ww2.local:27017/multiDomainCMS');

  setIfNonEmpty(kvBundle['billing/prod'], 'PAYPAL_ENV', cmsEnv.PAYPAL_ENV);
  setIfNonEmpty(kvBundle['billing/prod'], 'PAYPAL_CLIENT_ID', cmsEnv.PAYPAL_CLIENT_ID);
  setIfNonEmpty(kvBundle['billing/prod'], 'PAYPAL_CLIENT_SECRET', cmsEnv.PAYPAL_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['billing/prod'], 'PAYPAL_SANDBOX_CLIENT_ID', cmsEnv.PAYPAL_SANDBOX_CLIENT_ID);
  setIfNonEmpty(kvBundle['billing/prod'], 'PAYPAL_SANDBOX_CLIENT_SECRET', cmsEnv.PAYPAL_SANDBOX_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['billing/prod'], 'X402_TREASURY_ADDRESS', cmsEnv.X402_TREASURY_ADDRESS);
  setIfNonEmpty(kvBundle['billing/prod'], 'BASE_TREASURY_ADDRESS', cmsEnv.BASE_TREASURY_ADDRESS);
  setIfNonEmpty(kvBundle['billing/prod'], 'X402_TREASURY_PRIVATE_KEY', cmsEnv.X402_TREASURY_PRIVATE_KEY);
  setIfNonEmpty(kvBundle['billing/prod'], 'ASC_RPC_URL', cmsEnv.ASC_RPC_URL);
  setIfNonEmpty(kvBundle['billing/prod'], 'ASC_CONTRACT_ADDRESS', cmsEnv.ASC_CONTRACT_ADDRESS);
  setIfNonEmpty(kvBundle['billing/prod'], 'ASC_SWAP_PAY_ADDRESS', cmsEnv.ASC_SWAP_PAY_ADDRESS);

  // Optional auxiliary microservices on ww2 (juris-banking & open-digital-locker) if provided in extraBundle
  if (extraBundle.jurisBanking && Object.keys(extraBundle.jurisBanking).length > 0) {
    kvBundle['juris-banking/prod'] = {};
    for (const [k, v] of Object.entries(extraBundle.jurisBanking)) {
      setIfNonEmpty(kvBundle['juris-banking/prod'], k, v);
    }
  }
  if (extraBundle.openDigitalLocker && Object.keys(extraBundle.openDigitalLocker).length > 0) {
    kvBundle['open-digital-locker/prod'] = {};
    for (const [k, v] of Object.entries(extraBundle.openDigitalLocker)) {
      setIfNonEmpty(kvBundle['open-digital-locker/prod'], k, v);
    }
  }

  // 8. users-backend/prod (users.local + Winome SSO broker)
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_URL', 'http://users.local');
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_SECRET_KEY', cmsEnv.USERS_BACKEND_SECRET_KEY || existingUsersBackend.USERS_BACKEND_SECRET_KEY);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'SECRET_KEY', extraBundle.usersBackend?.SECRET_KEY || existingUsersBackend.SECRET_KEY || cmsEnv.SECRET_KEY);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'ADMIN_API_KEY', cmsEnv.ADMIN_API_KEY || existingUsersBackend.ADMIN_API_KEY);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'WINOME_GOD_API_KEY', winomeEnv.WINOME_API_KEY || existingUsersBackend.WINOME_GOD_API_KEY);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'VAULT_BROKER_TOKEN', extraBundle.usersBackend?.VAULT_BROKER_TOKEN || existingUsersBackend.VAULT_BROKER_TOKEN);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'GRAFANA_CLIENT_ID', cmsEnv.GRAFANA_CLIENT_ID || existingUsersBackend.GRAFANA_CLIENT_ID);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'GRAFANA_CLIENT_SECRET', cmsEnv.GRAFANA_CLIENT_SECRET || existingUsersBackend.GRAFANA_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_DB_HOST', 'ww2.local');
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_DB_PORT', extraBundle.usersBackend?.DB_PORT || existingUsersBackend.USERS_BACKEND_DB_PORT || '3306');
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_DB_DATABASE', extraBundle.usersBackend?.DB_DATABASE || existingUsersBackend.USERS_BACKEND_DB_DATABASE || cmsEnv.USERS_BACKEND_DB_DATABASE);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_DB_USER', extraBundle.usersBackend?.DB_USER || existingUsersBackend.USERS_BACKEND_DB_USER || cmsEnv.USERS_BACKEND_DB_USER);
  setIfNonEmpty(kvBundle['users-backend/prod'], 'USERS_BACKEND_DB_PASSWORD', extraBundle.usersBackend?.DB_PASSWORD || existingUsersBackend.USERS_BACKEND_DB_PASSWORD || cmsEnv.USERS_BACKEND_DB_PASSWORD);

  // 9. mail/prod (mail.local Postfix MTA + Dovecot IMAP + OpenDKIM)
  setIfNonEmpty(kvBundle['mail/prod'], 'MAIL_HOST', 'mail.local');
  setIfNonEmpty(kvBundle['mail/prod'], 'MAIL_FQDN', 'mail.winwinhost.com');
  setIfNonEmpty(kvBundle['mail/prod'], 'SMTP_SUBMISSION_PORT', '587');
  setIfNonEmpty(kvBundle['mail/prod'], 'SMTP_INBOUND_PORT', '25');
  setIfNonEmpty(kvBundle['mail/prod'], 'IMAP_PORT', '143');
  setIfNonEmpty(kvBundle['mail/prod'], 'IMAPS_PORT', '993');
  setIfNonEmpty(kvBundle['mail/prod'], 'SASL_AUTH_BACKEND', 'dovecot-pam-system');
  setIfNonEmpty(kvBundle['mail/prod'], 'ACTIVE_MAILBOX_ACCOUNTS', 'robert,info,support,webmaster,nara,adrian,antminer');
  setIfNonEmpty(kvBundle['mail/prod'], 'OPENDKIM_KEY_TABLE_PATH', 'ww2.local:/etc/opendkim/key.table');
  setIfNonEmpty(kvBundle['mail/prod'], 'OPENDKIM_KEYS_DIR', 'ww2.local:/etc/opendkim/keys/winwinhost.com');
  setIfNonEmpty(kvBundle['mail/prod'], 'RESEND_API_KEY', cmsEnv.RESEND_API_KEY);
  setIfNonEmpty(kvBundle['mail/prod'], 'BREVO_API_KEY', cmsEnv.BREVO_API_KEY);
  setIfNonEmpty(kvBundle['mail/prod'], 'SENDGRID_API_KEY', cmsEnv.SENDGRID_API_KEY);

  // 10. databases/prod (MongoDB Primary/Replica, MySQL Primary, Redis)
  setIfNonEmpty(kvBundle['databases/prod'], 'MONGODB_PRIMARY_URI', 'mongodb://ww2.local:27017/multiDomainCMS');
  setIfNonEmpty(kvBundle['databases/prod'], 'MONGODB_REPLICA_URI', 'mongodb://solidstate.local:27018/multiDomainCMS');
  setIfNonEmpty(kvBundle['databases/prod'], 'FORUM_MONGODB_URI', cmsEnv.FORUM_MONGODB_URI || 'mongodb://ww2.local:27017/lawforum');
  setIfNonEmpty(kvBundle['databases/prod'], 'JURIS_BANKING_MONGODB_URI', extraBundle.jurisBanking?.MONGODB_URI || existingDatabases.JURIS_BANKING_MONGODB_URI || 'mongodb://ww2.local:27017/juris_banking');
  setIfNonEmpty(kvBundle['databases/prod'], 'MYSQL_PRIMARY_HOST', 'ww2.local');
  setIfNonEmpty(kvBundle['databases/prod'], 'MYSQL_PRIMARY_PORT', '3306');
  setIfNonEmpty(kvBundle['databases/prod'], 'MYSQL_ROOT_USER', 'root');
  setIfNonEmpty(kvBundle['databases/prod'], 'MYSQL_ROOT_PASSWORD', extraBundle.mysqlRootPassword || existingDatabases.MYSQL_ROOT_PASSWORD || mysqlRootPassword);
  setIfNonEmpty(kvBundle['databases/prod'], 'USERS_BACKEND_MYSQL_DATABASE', extraBundle.usersBackend?.DB_DATABASE || existingDatabases.USERS_BACKEND_MYSQL_DATABASE || 'users_prod');
  setIfNonEmpty(kvBundle['databases/prod'], 'USERS_BACKEND_MYSQL_USER', extraBundle.usersBackend?.DB_USER || existingDatabases.USERS_BACKEND_MYSQL_USER || cmsEnv.USERS_BACKEND_DB_USER);
  setIfNonEmpty(kvBundle['databases/prod'], 'USERS_BACKEND_MYSQL_PASSWORD', extraBundle.usersBackend?.DB_PASSWORD || existingDatabases.USERS_BACKEND_MYSQL_PASSWORD || cmsEnv.USERS_BACKEND_DB_PASSWORD);
  setIfNonEmpty(kvBundle['databases/prod'], 'AFFILIATE_MYSQL_DATABASE', extraBundle.affiliate?.DB_DATABASE || existingDatabases.AFFILIATE_MYSQL_DATABASE || 'affiliate');
  setIfNonEmpty(kvBundle['databases/prod'], 'AFFILIATE_MYSQL_USER', extraBundle.affiliate?.DB_USERNAME || existingDatabases.AFFILIATE_MYSQL_USER || cmsEnv.USERS_BACKEND_DB_USER);
  setIfNonEmpty(kvBundle['databases/prod'], 'AFFILIATE_MYSQL_PASSWORD', extraBundle.affiliate?.DB_PASSWORD || existingDatabases.AFFILIATE_MYSQL_PASSWORD || cmsEnv.USERS_BACKEND_DB_PASSWORD);
  setIfNonEmpty(kvBundle['databases/prod'], 'REDIS_URL', cmsEnv.REDIS_URL || 'redis://ww2.local:6379');

  // 11. awin/prod
  setIfNonEmpty(kvBundle['awin/prod'], 'AWIN_PUBLISHER_ID', cmsEnv.AWIN_PUBLISHER_ID || '2971961');
  setIfNonEmpty(kvBundle['awin/prod'], 'AWIN_MERCHANT_ID', cmsEnv.AWIN_MERCHANT_ID || '88085');
  setIfNonEmpty(kvBundle['awin/prod'], 'AWIN_DATAFEED_API_KEY', cmsEnv.AWIN_DATAFEED_API_KEY);
  setIfNonEmpty(kvBundle['awin/prod'], 'AWIN_PORTAL_USERNAME', awinLogin?.username);
  setIfNonEmpty(kvBundle['awin/prod'], 'AWIN_PORTAL_PASSWORD', awinLogin?.password);

  // 12. cloudflare-dns/prod (Authoritative BIND9 + Let's Encrypt HTTP-01 state)
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'DNS_AUTHORITY_MODE', 'self-hosted-bind9');
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'PRIMARY_NAMESERVER_HOST', 'ww2.local');
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'SECONDARY_NAMESERVER_HOST', 'watercooled.local');
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'TLS_ACME_PROVIDER', 'letsencrypt-certbot-http01');
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'CLOUDFLARE_API_STATUS', 'not_in_use_self_hosted_bind9');
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'GODADDY_API_STATUS', cmsEnv.GODADDY_API_KEY ? 'configured' : 'unconfigured_self_hosted_bind9');
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'CLOUDFLARE_API_TOKEN', process.env.CLOUDFLARE_API_TOKEN || cmsEnv.CLOUDFLARE_API_TOKEN);
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'GODADDY_API_KEY', cmsEnv.GODADDY_API_KEY);
  setIfNonEmpty(kvBundle['cloudflare-dns/prod'], 'GODADDY_API_SECRET', cmsEnv.GODADDY_API_SECRET);

  // 13. github/prod & oauth/prod
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_CLIENT_ID', cmsEnv.GITHUB_CLIENT_ID);
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_CLIENT_SECRET', cmsEnv.GITHUB_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_WEBHOOK_SECRET', cmsEnv.GITHUB_WEBHOOK_SECRET);
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_PRIMARY_USER', 'rbaindourov');
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_ORG_HANDLE', '@WinWinHost');
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_PORTAL_USERNAME', githubLogin?.username);
  setIfNonEmpty(kvBundle['github/prod'], 'GITHUB_PORTAL_PASSWORD', githubLogin?.password);
  setIfNonEmpty(kvBundle['github/prod'], 'WORKSTATION_SSH_PUBLIC_KEY', sshPubKey);

  setIfNonEmpty(kvBundle['oauth/prod'], 'GITHUB_CLIENT_ID', cmsEnv.GITHUB_CLIENT_ID);
  setIfNonEmpty(kvBundle['oauth/prod'], 'GITHUB_CLIENT_SECRET', cmsEnv.GITHUB_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['oauth/prod'], 'GITHUB_WEBHOOK_SECRET', cmsEnv.GITHUB_WEBHOOK_SECRET);
  setIfNonEmpty(kvBundle['oauth/prod'], 'LINKEDIN_CLIENT_ID', cmsEnv.LINKEDIN_CLIENT_ID);
  setIfNonEmpty(kvBundle['oauth/prod'], 'LINKEDIN_CLIENT_SECRET', cmsEnv.LINKEDIN_CLIENT_SECRET);

  // 14. google-apis/prod & mcp/prod
  setIfNonEmpty(kvBundle['google-apis/prod'], 'GOOGLE_CLIENT_ID', cmsEnv.GOOGLE_CLIENT_ID);
  setIfNonEmpty(kvBundle['google-apis/prod'], 'GOOGLE_CLIENT_SECRET', cmsEnv.GOOGLE_CLIENT_SECRET);
  setIfNonEmpty(kvBundle['google-apis/prod'], 'GEMINI_API_KEY', cmsEnv.GEMINI_API_KEY);
  setIfNonEmpty(kvBundle['google-apis/prod'], 'OPENROUTER_API_KEY', cmsEnv.OPENROUTER_API_KEY);
  setIfNonEmpty(kvBundle['google-apis/prod'], 'INDEXNOW_KEY', cmsEnv.INDEXNOW_KEY);

  setIfNonEmpty(kvBundle['mcp/prod'], 'SPARK_MCP_API_KEY', cmsEnv.SPARK_MCP_API_KEY);
  setIfNonEmpty(kvBundle['mcp/prod'], 'SPARK_MCP_AUTH_JSON', extraBundle.sparkMcpJson);
  setIfNonEmpty(kvBundle['mcp/prod'], 'OBS_WEBSOCKET_URL', mcpConfig?.mcpServers?.obs?.env?.OBS_WEBSOCKET_URL || 'ws://127.0.0.1:4455');
  setIfNonEmpty(kvBundle['mcp/prod'], 'OBS_WEBSOCKET_PASSWORD', mcpConfig?.mcpServers?.obs?.env?.OBS_WEBSOCKET_PASSWORD);
  setIfNonEmpty(kvBundle['mcp/prod'], 'MOLTBOOK_AGENT_ID', moltbookCreds?.agent_id);
  setIfNonEmpty(kvBundle['mcp/prod'], 'MOLTBOOK_API_KEY', moltbookCreds?.api_key);
  setIfNonEmpty(kvBundle['mcp/prod'], 'GEMINI_API_KEY', cmsEnv.GEMINI_API_KEY);
  setIfNonEmpty(kvBundle['mcp/prod'], 'OPENROUTER_API_KEY', cmsEnv.OPENROUTER_API_KEY);

  // Build single-batch Winome Browser Vault payload (1 canonical login per .local / router UI origin for zero-click auto-fill!)
  const browserLogins = [];
  if (adminPassword) {
    for (const [origin, formAction, notes] of [
      ['http://cockpit.local', 'http://cockpit.local/login', 'CMS Internal Control Plane (cockpit.local)'],
      ['http://admin.local', 'http://admin.local/login', 'CMS Internal Control Plane (admin.local)'],
      ['http://vault.local', 'http://vault.local/ui', 'Native Secrets Vault Web UI (Winome SSO)'],
      ['http://control.local:3020', 'http://control.local:3020/login', 'CMS Admin Direct Node Fallback (control.local:3020)'],
      ['http://varnish.local:3020', 'http://varnish.local:3020/login', 'CMS Admin Direct Node Fallback (varnish.local:3020)'],
      ['http://solidstate.local:3020', 'http://solidstate.local:3020/login', 'CMS Admin Direct Node Fallback (solidstate.local:3020)']
    ]) {
      browserLogins.push({
        origin,
        formAction,
        username: 'rbaindourov@gmail.com',
        password: adminPassword,
        notes
      });
    }
  }
  if (grafanaAdminPass) {
    browserLogins.push({
      origin: 'http://grafana.local',
      formAction: 'http://grafana.local/login',
      username: grafanaAdminUser,
      password: grafanaAdminPass,
      notes: 'Cluster Telemetry Grafana Dashboard (grafana.local)'
    });
  }
  if (r7000Pass) {
    for (const routerOrigin of ['https://www.routerlogin.net', 'http://www.routerlogin.net', 'http://routerlogin.net']) {
      browserLogins.push({
        origin: routerOrigin,
        formAction: `${routerOrigin}/start.htm`,
        username: r7000User,
        password: r7000Pass,
        notes: 'Netgear Nighthawk R7000 WAN Cutover Router Admin'
      });
    }
  }

  const sensitiveForms = [];
  const controlPlaneFields = {};
  setIfNonEmpty(controlPlaneFields, 'ADMIN_API_KEY', cmsEnv.ADMIN_API_KEY);
  setIfNonEmpty(controlPlaneFields, 'WINOME_GOD_API_KEY', winomeEnv.WINOME_API_KEY);
  setIfNonEmpty(controlPlaneFields, 'CRM_API_KEY', crmApiKey);
  setIfNonEmpty(controlPlaneFields, 'SPARK_MCP_API_KEY', cmsEnv.SPARK_MCP_API_KEY);
  if (Object.keys(controlPlaneFields).length > 0) {
    sensitiveForms.push({
      id: 'infra-cluster-control-plane-keys',
      category: 'secret_field',
      label: 'WinWinHost Cluster Control Plane API Keys (.local)',
      origins: [
        'http://cockpit.local',
        'http://admin.local',
        'http://vault.local',
        'http://jobs.local',
        'http://crm.local',
        'http://orders.local',
        'http://users.local'
      ],
      fields: controlPlaneFields
    });
  }

  const integrationsPayload = {
    crmUrl: 'http://crm.local',
    ...(crmApiKey ? { crmApiKey } : {}),
    cmsPitchUrl: 'http://ww2.local:8081',
    ...(cmsEnv.ADMIN_API_KEY ? { cmsPitchApiKey: cmsEnv.ADMIN_API_KEY } : {})
  };

  return {
    primaryUserId,
    kvBundle,
    browserPayload: { logins: browserLogins, sensitiveForms },
    integrationsPayload
  };
}

async function runAuditMatrix(vaultBaseUrl, rootToken, primaryUserId) {
  const pathsRes = await httpJsonRequest(vaultBaseUrl, 'GET', '/api/v1/paths', null, rootToken);
  if (pathsRes.status !== 200) {
    throw new Error(`Failed to list Vault paths (HTTP ${pathsRes.status})`);
  }
  const byPath = new Map();
  for (const item of pathsRes.body.paths || []) {
    byPath.set(item.path, item);
  }

  console.log('\n=== Infrastructure KV v2 Completeness Matrix ===');
  let allComplete = true;
  for (const row of REQUIRED_INFRA_MATRIX) {
    const meta = byPath.get(row.path);
    const presentSet = new Set(meta ? meta.keyNames || [] : []);
    const missing = row.requiredKeys.filter((k) => !presentSet.has(k));
    if (missing.length > 0) allComplete = false;
    const statusLabel = !meta
      ? 'MISSING_PATH'
      : missing.length === 0
      ? `COMPLETE (v${meta.currentVersion}, ${meta.keyCount} keys)`
      : `PARTIAL (missing: ${missing.join(', ')})`;
    console.log(`  [${missing.length === 0 && meta ? 'OK' : 'GAP'}] secret/${row.path.padEnd(22)} -> ${statusLabel}`);
  }

  if (primaryUserId && primaryUserId !== 'default') {
    console.log(`\n=== Winome Browser Origins Matrix (userId=${primaryUserId}) ===`);
    for (const origin of [
      'http://cockpit.local',
      'http://admin.local',
      'http://vault.local',
      'http://grafana.local',
      'https://www.routerlogin.net',
      'http://routerlogin.net'
    ]) {
      const q = await httpJsonRequest(
        vaultBaseUrl,
        'GET',
        `/api/v1/browser/${encodeURIComponent(primaryUserId)}/logins?origin=${encodeURIComponent(origin)}`,
        null,
        rootToken
      );
      const count = q.body?.count || 0;
      if (count === 0) allComplete = false;
      const users = (q.body?.logins || []).map((l) => `${l.username}[${l.matchType}]`).join(', ');
      console.log(`  [${count > 0 ? 'OK' : 'GAP'}] ${origin.padEnd(28)} -> ${count} login(s) (${users || 'none'})`);
    }
  }

  const auditVerify = await httpJsonRequest(vaultBaseUrl, 'GET', '/api/v1/audit/verify', null, '');
  const stats = await httpJsonRequest(vaultBaseUrl, 'GET', '/api/v1/status', null, '');
  const kvKeys = stats.body?.kvSecretKeysCount ?? stats.body?.totalKeys ?? stats.body?.secretKeysTotal;
  const kvPaths = stats.body?.kvPathsCount ?? '-';
  const browserLogins = stats.body?.browserLoginsCount ?? '-';
  const totalPaths = stats.body?.totalPaths ?? stats.body?.secretPathsTotal;
  console.log('\n=== Vault Cryptographic & Audit Receipt ===');
  console.log(`  Active Vault Endpoint : ${vaultBaseUrl}`);
  console.log(`  KV Secret Keys        : ${kvKeys} (across ${kvPaths} KV paths)`);
  console.log(`  Saved Browser Logins  : ${browserLogins}`);
  console.log(`  Total Secret Paths    : ${totalPaths}`);
  console.log(`  Total Versions        : ${stats.body?.secretVersionsTotal}`);
  console.log(`  Audit Chain Verified  : ${auditVerify.body?.valid} (${auditVerify.body?.totalEntries} entries, head=${String(auditVerify.body?.headHash || '').slice(0, 16)}...)`);
  console.log(`  Completeness Verdict  : ${allComplete ? '100% COMPLETE' : 'GAPS DETECTED'}`);
  return allComplete;
}

async function main() {
  const argv = process.argv.slice(2);
  const auditOnly = argv.includes('--audit');
  const dryRun = argv.includes('--dry-run');
  const bundleArg = argv.find((a) => a.startsWith('--extra-bundle='));
  const extraBundlePath = bundleArg ? bundleArg.slice('--extra-bundle='.length) : '';

  const rootToken = resolveRootToken();
  if (!rootToken) {
    throw new Error(
      'Vault root token unavailable. Set VAULT_TOKEN or place unseal-init.json in .vault-data/unseal-init.json (mode 0600).'
    );
  }

  const { baseUrl } = await resolveActiveVaultEndpoint();
  console.log(`Connected to unsealed Native Secrets Vault at ${baseUrl}`);

  const built = await buildBatchPayloads(baseUrl, rootToken, extraBundlePath);

  if (auditOnly) {
    await runAuditMatrix(baseUrl, rootToken, built.primaryUserId);
    return;
  }

  // 1. Single Atomic Smart-Ingest Batch for ALL KV v2 Infrastructure Namespaces
  const kvIngestRes = await httpJsonRequest(
    baseUrl,
    'POST',
    '/api/v1/ingest/smart',
    {
      format: 'kv-bundle-json',
      merge: true,
      dryRun,
      payload: built.kvBundle
    },
    rootToken,
    20000
  );
  if (kvIngestRes.status !== 200 || !kvIngestRes.body?.ok) {
    throw new Error(`KV smart-ingest failed (HTTP ${kvIngestRes.status}): ${JSON.stringify(kvIngestRes.body)}`);
  }
  console.log('\n=== 1. KV v2 Smart-Ingest Batch Receipt ===');
  console.log({
    endpoint: `${baseUrl}/api/v1/ingest/smart`,
    detectedFormat: kvIngestRes.body.detectedFormat,
    dryRun: kvIngestRes.body.dryRun,
    totalInputItems: kvIngestRes.body.totalInputItems,
    mutatedPaths: kvIngestRes.body.mutated,
    skippedUnchangedPaths: kvIngestRes.body.skippedUnchanged,
    targetPathsCount: (kvIngestRes.body.targetPaths || []).length,
    targetPaths: kvIngestRes.body.targetPaths
  });

  // 2. Single Atomic Browser Smart-Ingest Batch for Winome .local / Router Logins & Sensitive Forms
  if (built.primaryUserId && built.primaryUserId !== 'default') {
    const browserIngestRes = await httpJsonRequest(
      baseUrl,
      'POST',
      `/api/v1/browser/${encodeURIComponent(built.primaryUserId)}/ingest`,
      {
        format: 'browser-logins-json',
        dryRun,
        payload: built.browserPayload
      },
      rootToken,
      20000
    );
    if (browserIngestRes.status !== 200 || !browserIngestRes.body?.ok) {
      throw new Error(
        `Browser smart-ingest failed (HTTP ${browserIngestRes.status}): ${JSON.stringify(browserIngestRes.body)}`
      );
    }
    console.log('\n=== 2. Winome Browser Smart-Ingest Batch Receipt ===');
    console.log({
      endpoint: `${baseUrl}/api/v1/browser/${built.primaryUserId}/ingest`,
      detectedFormat: browserIngestRes.body.detectedFormat,
      dryRun: browserIngestRes.body.dryRun,
      totalInputItems: browserIngestRes.body.totalInputItems,
      mutatedItems: browserIngestRes.body.mutated,
      skippedUnchangedItems: browserIngestRes.body.skippedUnchanged,
      rejected: browserIngestRes.body.rejected,
      targetPaths: browserIngestRes.body.targetPaths
    });

    if (!dryRun && Object.keys(built.integrationsPayload).length > 0) {
      const intRes = await httpJsonRequest(
        baseUrl,
        'PUT',
        `/api/v1/browser/${encodeURIComponent(built.primaryUserId)}/integrations`,
        built.integrationsPayload,
        rootToken
      );
      console.log('  Winome ABM/CRM integrations updated -> HTTP', intRes.status);
    }
  }

  await runAuditMatrix(baseUrl, rootToken, built.primaryUserId);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[batch_audit_and_ingest_infra error]: ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  REQUIRED_INFRA_MATRIX,
  resolveActiveVaultEndpoint,
  buildBatchPayloads,
  runAuditMatrix
};
