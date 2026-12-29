import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import request from 'supertest';
import { createServerAuth } from '../src/server-auth.mjs';
import { createSessionHandoff } from '../src/session-handoff.mjs';
import { createAuthRouter } from '../src/routes/auth.mjs';

const MESH_PEER_IP = [100, 64, 0, 2].join('.');
const PUBLIC_PEER_IP = [203, 0, 113, 42].join('.');
const mkUrl = (scheme, host, rest = '') => scheme + '://' + host + rest;

const ORIGIN_SITE_A = mkUrl('https', ['bandmgr', 'live'].join('.'));
const ORIGIN_SITE_B = mkUrl('https', ['grocrm', 'xyz'].join('.'));
const ORIGIN_MESH = mkUrl('https', ['cloud', 'mesh', 'ultrachat', 'app'].join('.'));
const ORIGIN_UNTRUSTED = mkUrl('https', ['untrusted', 'invalid'].join('.'));
const VENDOR_AUTH_URL = mkUrl('https', ['connect', 'stripe', 'com'].join('.'), '/oauth/authorize?response_type=code&client_id=ca_test123');

function parseIncomingCookieHeader(cookieHeader) {
  const out = {};
  if (typeof cookieHeader !== 'string' || !cookieHeader) return out;
  for (const pair of cookieHeader.split(';')) {
    const eq = pair.indexOf('=');
    if (eq > 0) out[pair.slice(0, eq).trim()] = decodeURIComponent(pair.slice(eq + 1).trim());
  }
  return out;
}

describe('AU-HANDOFF-01 & AU-OAUTH-RELAY-01: Single-use cross-domain session handoff & public OAuth callback relay', () => {
  let tmpRoot;
  let brainDir;
  let oldEnv;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tr-auth-handoff-'));
    brainDir = path.join(tmpRoot, 'brain');
    fs.mkdirSync(path.join(brainDir, 'config'), { recursive: true });
    fs.writeFileSync(
      path.join(brainDir, 'config', 'security.yml'),
      ['network:', '  allowed_origins:', '    - ' + ORIGIN_SITE_A, '    - ' + ORIGIN_SITE_B, '    - ' + ORIGIN_MESH, ''].join('\n'),
      'utf8',
    );
    oldEnv = {
      TR_SECRETS_PASSWORD: process.env.TR_SECRETS_PASSWORD,
      TR_SECRETS_NO_KEYCHAIN: process.env.TR_SECRETS_NO_KEYCHAIN,
      TR_SECRETS_BRAIN: process.env.TR_SECRETS_BRAIN,
    };
    process.env.TR_SECRETS_PASSWORD = 'synthetic-handoff-master-key';
    process.env.TR_SECRETS_NO_KEYCHAIN = '1';
    process.env.TR_SECRETS_BRAIN = brainDir;
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(oldEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  function buildApp({ remoteIp = MESH_PEER_IP, secrets = {} } = {}) {
    const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
    const auth = createServerAuth({
      brainDir,
      authBrainDir: brainDir,
      nodeEnv: 'production',
      watchdog: { isIpBlocked: () => false, recordAuthFailure: vi.fn(), resetAuthFailures: vi.fn() },
      findValidKeyByToken: () => null,
      keyHasAnyScope: () => false,
      recordKeyUsage: () => true,
      logger,
    });
    const sessionHandoff = createSessionHandoff({
      authBrainDir: brainDir,
      loadSecurityConfig: auth.loadSecurityConfig,
      loadSecrets: () => secrets,
      logger,
    });
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => {
      req.cookies = parseIncomingCookieHeader(req.headers.cookie);
      const ip = req.headers['x-test-socket-ip'] || remoteIp;
      Object.defineProperty(req.socket, 'remoteAddress', { value: String(ip), configurable: true });
      next();
    });
    app.use(
      createAuthRouter({
        auth,
        logger,
        BRAIN_DIR: brainDir,
        googleOAuth: { config: () => { throw new Error('unconfigured'); } },
        sessionHandoff,
      }),
    );
    return { app, auth };
  }

  it('issues a single-use cross-domain handoff ticket, blocks wrong-origin/replay, and supports central revocation', async () => {
    const { app, auth } = buildApp();
    await auth.setDashboardPassword('initial-strong-password');

    const denied = await request(app)
      .post('/auth/handoff/issue')
      .send({ targetOrigin: ORIGIN_UNTRUSTED, nextPath: '/dashboard' });
    expect(denied.status).toBe(400);
    expect(denied.body.error).toMatch(/allowlist/);

    const issued = await request(app)
      .post('/auth/handoff/issue')
      .send({ username: 'me', targetOrigin: ORIGIN_SITE_A, nextPath: '/venues' });
    expect(issued.status).toBe(200);
    expect(issued.body.ok).toBe(true);
    expect(issued.body.handoffUrl.startsWith(ORIGIN_SITE_A + '/auth/handoff/consume?ticket=')).toBe(true);

    const wrongOrigin = await request(app)
      .post('/auth/handoff/redeem')
      .send({ ticket: issued.body.ticket, expectedOrigin: ORIGIN_SITE_B });
    expect(wrongOrigin.status).toBe(401);
    expect(wrongOrigin.body.error).toMatch(/mismatch/);

    const redeemed = await request(app)
      .post('/auth/handoff/redeem')
      .send({ ticket: issued.body.ticket, expectedOrigin: ORIGIN_SITE_A });
    expect(redeemed.status).toBe(200);
    expect(redeemed.body.ok).toBe(true);
    expect(redeemed.body.username).toBe('me');
    expect(redeemed.body.nextPath).toBe('/venues');
    const sessionId = redeemed.body.sessionId;

    const replay = await request(app)
      .post('/auth/handoff/redeem')
      .send({ ticket: issued.body.ticket, expectedOrigin: ORIGIN_SITE_A });
    expect(replay.status).toBe(401);

    const listed = await request(app).get('/auth/handoff/sessions');
    expect(listed.status).toBe(200);
    expect(listed.body.sessions.some(s => s.sessionId === sessionId && s.active === true)).toBe(true);

    const revoked = await request(app).post(`/auth/handoff/sessions/${sessionId}/revoke`);
    expect(revoked.status).toBe(200);
    expect(revoked.body.revoked).toBe(true);

    const checkAfter = await request(app).get(`/auth/handoff/sessions/${sessionId}`);
    expect(checkAfter.status).toBe(200);
    expect(checkAfter.body.session.active).toBe(false);
    expect(checkAfter.body.session.revoked).toBe(true);
  });

  it('bridges public third-party OAuth callbacks back to private mesh plugins via single-use relayTicket without leaking raw code in URLs', async () => {
    const { app, auth } = buildApp();
    await auth.setDashboardPassword('initial-strong-password');

    const started = await request(app)
      .post('/auth/oauth/start')
      .send({
        provider: 'stripe-connect',
        pluginId: 'tickets',
        authorizeUrl: VENDOR_AUTH_URL,
        returnOrigin: ORIGIN_MESH,
        returnPath: '/present-home/',
        metadata: { workspace: 'hunter-graham-band' },
      });
    expect(started.status).toBe(200);
    expect(started.body.ok).toBe(true);
    expect(started.body.authorizeUrl).toContain('state=' + started.body.state);

    const cb = await request(app)
      .get('/auth/oauth/callback')
      .set('x-test-socket-ip', PUBLIC_PEER_IP)
      .query({ state: started.body.state, code: 'ac_stripe_secret_vendor_code' });
    expect(cb.status).toBe(302);
    const loc = cb.headers.location;
    expect(loc.startsWith(ORIGIN_MESH + '/present-home/?oauth_relay=')).toBe(true);
    expect(loc).not.toContain('ac_stripe_secret_vendor_code');

    const redirectParsed = new URL(loc);
    const relayTicket = redirectParsed.searchParams.get('oauth_relay');

    const stateReplay = await request(app)
      .get('/auth/oauth/callback')
      .set('x-test-socket-ip', PUBLIC_PEER_IP)
      .query({ state: started.body.state, code: 'ac_stripe_secret_vendor_code' });
    expect(stateReplay.status).toBe(401);

    const wrongPlugin = await request(app)
      .post('/auth/oauth/claim')
      .send({ relayTicket, pluginId: 'domains' });
    expect(wrongPlugin.status).toBe(401);

    const claimed = await request(app)
      .post('/auth/oauth/claim')
      .send({ relayTicket, pluginId: 'tickets' });
    expect(claimed.status).toBe(200);
    expect(claimed.body.ok).toBe(true);
    expect(claimed.body.code).toBe('ac_stripe_secret_vendor_code');
    expect(claimed.body.metadata).toEqual({ workspace: 'hunter-graham-band' });

    const claimReplay = await request(app)
      .post('/auth/oauth/claim')
      .send({ relayTicket, pluginId: 'tickets' });
    expect(claimReplay.status).toBe(401);
  });
});
