import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { createVaultServer } from '../src/server';
import { fromBase64Url, toBase64Url } from '../src/browser/webauthnPasskey';

function httpJson(
  port: number,
  method: string,
  reqPath: string,
  body?: unknown,
  headers: Record<string, string> = {}
): Promise<{ status: number; body: any }> {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : undefined;
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers: {
          Accept: 'application/json',
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': String(payload.length) } : {}),
          ...headers
        }
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          try {
            resolve({ status: res.statusCode || 0, body: JSON.parse(text) });
          } catch {
            resolve({ status: res.statusCode || 0, body: text });
          }
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('Android Credential Manager Passkeys & Zero-Trust Host Guard', () => {
  let tmpDir: string;
  let server: http.Server;
  let port: number;
  let rootToken: string;

  const mockDns: Record<string, string[]> = {
    'solidstate.local': ['192.168.11.25'],
    'ww2.local': ['192.168.11.32'],
    'water.local': ['192.168.11.7'],
    'darter.local': ['192.168.11.36'],
    'webdesigner.local': ['192.168.11.15'],
    'phone.local': ['192.168.11.99']
  };

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsv-android-hostguard-'));
    const built = createVaultServer({
      dataDir: tmpDir,
      hostGuard: {
        blockedHosts: ['solidstate.local', 'ww2.local'],
        personalBlockedHosts: ['solidstate.local', 'ww2.local'],
        personalAllowedHosts: ['water.local', 'darter.local', 'webdesigner.local', 'phone.local'],
        resolver: async (h) => mockDns[h] || []
      }
    });
    server = built.server;
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    port = (server.address() as any).port;

    const initRes = await httpJson(port, 'POST', '/v1/sys/init', { secret_shares: 1, secret_threshold: 1 });
    expect(initRes.status).toBe(200);
    rootToken = initRes.body.root_token;
    const unsealRes = await httpJson(port, 'POST', '/v1/sys/unseal', { key: initRes.body.keys[0] });
    expect(unsealRes.body.sealed).toBe(false);
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test('blocks solidstate.local and ww2.local with HTTP 403 while permitting water, darter, webdesigner, and phone', async () => {
    // Blocked on both KV and personal browser passkey routes
    for (const blockedIp of ['192.168.11.25', '192.168.11.32']) {
      const pkRes = await httpJson(port, 'GET', '/api/v1/browser/robert/passkeys', undefined, {
        'X-Vault-Token': rootToken,
        'X-Real-IP': blockedIp
      });
      expect(pkRes.status).toBe(403);
      expect(pkRes.body.errors[0]).toMatch(/blocked/i);

      const kvRes = await httpJson(port, 'GET', '/api/v1/paths', undefined, {
        'X-Vault-Token': rootToken,
        'X-Real-IP': blockedIp
      });
      expect(kvRes.status).toBe(403);
    }

    // Permitted on synced workstations + phone
    for (const allowedIp of ['192.168.11.7', '192.168.11.36', '192.168.11.15', '192.168.11.99']) {
      const okRes = await httpJson(port, 'GET', '/api/v1/browser/robert/passkeys', undefined, {
        'X-Vault-Token': rootToken,
        'X-Real-IP': allowedIp
      });
      expect(okRes.status).toBe(200);
      expect(okRes.body.ok).toBe(true);
    }

    // Unknown LAN IP rejected by personalAllowedHosts on /api/v1/browser/*
    const strangerRes = await httpJson(port, 'GET', '/api/v1/browser/robert/passkeys', undefined, {
      'X-Vault-Token': rootToken,
      'X-Real-IP': '192.168.11.200'
    });
    expect(strangerRes.status).toBe(403);
  });

  test('shares ES256 passkey seamlessly between desktop browser (https://github.com) and Android Credential Manager (android:apk-key-hash + clientDataHashBase64Url)', async () => {
    const challenge = toBase64Url(crypto.randomBytes(32));
    const userHandle = toBase64Url(Buffer.from('rbaindourov-uid-1'));

    // 1. Register on desktop workstation (water.local)
    const regRes = await httpJson(
      port,
      'POST',
      '/api/v1/browser/robert/passkeys/register',
      {
        origin: 'https://github.com',
        rpId: 'github.com',
        rpName: 'GitHub',
        userHandleBase64Url: userHandle,
        userName: 'rbaindourov',
        userDisplayName: 'Robert Baindourov',
        challengeBase64Url: challenge,
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }]
      },
      { 'X-Vault-Token': rootToken, 'X-Real-IP': '192.168.11.7' }
    );
    expect(regRes.status).toBe(201);
    const credId = regRes.body.credential.id;
    const spkiBuf = fromBase64Url(regRes.body.credential.publicKeySpkiBase64Url);

    // 2. Authenticate from Android phone using android:apk-key-hash + pre-hashed 32-byte clientDataHashBase64Url
    const androidOrigin = 'android:apk-key-hash:AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz01234';
    const rawClientData = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: toBase64Url(crypto.randomBytes(32)),
        origin: androidOrigin,
        androidPackageName: 'com.github.android'
      }),
      'utf8'
    );
    const clientDataHash = crypto.createHash('sha256').update(rawClientData).digest();

    const authRes = await httpJson(
      port,
      'POST',
      '/api/v1/browser/robert/passkeys/authenticate',
      {
        origin: androidOrigin,
        rpId: 'github.com',
        credentialId: credId,
        clientDataHashBase64Url: toBase64Url(clientDataHash)
      },
      { 'X-Vault-Token': rootToken, 'X-Real-IP': '192.168.11.99' }
    );
    expect(authRes.status).toBe(200);

    // 3. Cryptographically verify the Vault signature against the public key & clientDataHash
    const authData = fromBase64Url(authRes.body.assertion.authenticatorDataBase64Url);
    const sig = fromBase64Url(authRes.body.assertion.signatureBase64Url);
    const pubKey = crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' });
    const verified = crypto.verify('sha256', Buffer.concat([authData, clientDataHash]), pubKey, sig);
    expect(verified).toBe(true);
  });

  test('rejects invalid Android APK origin missing explicit rpId or using bare TLD', async () => {
    const res = await httpJson(
      port,
      'POST',
      '/api/v1/browser/robert/passkeys/register',
      {
        origin: 'android:apk-key-hash:AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz01234',
        rpId: 'com',
        userHandleBase64Url: toBase64Url(Buffer.from('u1')),
        userName: 'rbaindourov',
        clientDataHashBase64Url: toBase64Url(crypto.randomBytes(32))
      },
      { 'X-Vault-Token': rootToken, 'X-Real-IP': '192.168.11.99' }
    );
    expect(res.status).toBe(400);
    expect(res.body.errors[0]).toMatch(/not a registrable domain/i);
  });
});
