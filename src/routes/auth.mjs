import crypto from 'node:crypto';
import express from 'express';
import { createGoogleOAuth } from '../google-oauth.mjs';
import { createPasswordlessAuth, normalizeUsername } from '../passwordless-auth.mjs';
import { createSessionHandoff } from '../session-handoff.mjs';
import { listPasskeys, beginAuthentication, finishAuthentication } from '../webauthn-store.mjs';
import { hostSecretsBrainDir } from '../host-secrets-store.mjs';
import { importHostModule } from '../host-runtime.mjs';
import { createDevicesRouter } from './devices.mjs';

// A host content-brain override must not change where Bearer credentials live.
const servingBrain = process.env.TR_BRAIN && process.env.TR_PACKAGE_ROOT
  ? (await importHostModule('src/core/local-config.mjs')).brainDir
  : undefined;

const USERNAME_COOKIE = 'tr_username';
const PAIR_COOKIE = 'tr_gateway_pair';
const USERNAME_COOKIE_MAX_AGE_MS = 400 * 24 * 60 * 60 * 1000;
const PAIR_COOKIE_MAX_AGE_MS = 15 * 60 * 1000;

function clampSessionTtlHours(raw, fallbackHours = 168) {
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) return fallbackHours;
  return Math.min(168, Math.max(1, Math.floor(num)));
}

function sanitizeRelativeRedirect(raw, fallback = '/') {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//')) return fallback;
  return raw;
}

function ensurePairCookie(req, res, sessionCookieOptions) {
  const existing = typeof req.cookies?.[PAIR_COOKIE] === 'string' ? req.cookies[PAIR_COOKIE].trim() : '';
  if (/^[0-9a-f]{64}$/.test(existing)) return existing;
  const fresh = crypto.randomBytes(32).toString('hex');
  res.cookie(PAIR_COOKIE, fresh, sessionCookieOptions(req, PAIR_COOKIE_MAX_AGE_MS));
  return fresh;
}

function setKnownUsernameCookie(req, res, username, sessionCookieOptions) {
  const clean = normalizeUsername(username);
  if (!clean) return;
  const opts = sessionCookieOptions(req, USERNAME_COOKIE_MAX_AGE_MS);
  res.cookie(USERNAME_COOKIE, clean, { ...opts, httpOnly: false });
}

function resolveTrustedMagicBaseUrl(req, config) {
  const configuredUrl = config?.dashboard?.public_url || config?.network?.public_url;
  if (typeof configuredUrl === 'string' && configuredUrl.trim()) {
    try {
      const parsed = new URL(configuredUrl.trim());
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.origin;
      }
    } catch { /* fall through */ }
  }

  const allowedOrigins = new Set(config?.network?.allowed_origins || []);
  const originHeader = req.headers?.origin;
  if (typeof originHeader === 'string' && allowedOrigins.has(originHeader)) {
    return originHeader.replace(/\/+$/, '');
  }

  // Accept X-Forwarded-Host only when the resulting origin is explicitly in allowed_origins.
  const rawForwardedHost = typeof req.headers?.['x-forwarded-host'] === 'string'
    ? req.headers['x-forwarded-host'].split(',')[0].trim()
    : '';
  const rawForwardedProto = typeof req.headers?.['x-forwarded-proto'] === 'string'
    ? req.headers['x-forwarded-proto'].split(',')[0].trim().toLowerCase()
    : '';
  if (rawForwardedHost && /^[a-zA-Z0-9.-]+(?::\d{1,5})?$/.test(rawForwardedHost)) {
    const proto = rawForwardedProto === 'http' || rawForwardedProto === 'https'
      ? rawForwardedProto
      : (req.secure === true ? 'https' : 'https');
    const candidateOrigin = `${proto}://${rawForwardedHost}`;
    if (allowedOrigins.has(candidateOrigin)) {
      return candidateOrigin;
    }
  }

  // Never trust X-Forwarded-Host unless it matched allowed_origins above;
  // only accept clean Host values (hostname[:port]) on direct loopback/mesh requests.
  const rawHost = typeof req.headers?.host === 'string' ? req.headers.host.trim() : '';
  const hasForwardedHost = Boolean(req.headers?.['x-forwarded-host']);
  if (rawHost && !hasForwardedHost && /^[a-zA-Z0-9.-]+(?::\d{1,5})?$/.test(rawHost)) {
    const proto = req.secure === true ? 'https' : 'http';
    return `${proto}://${rawHost}`;
  }

  const fallbackPort = config?.bind?.port || 3000;
  return `http://localhost:${fallbackPort}`;
}

export function createAuthRouter({ auth, logger, BRAIN_DIR, googleOAuth, passwordlessAuth, sessionHandoff }) {
const { requireAuth, requireScope, authRateLimiter, isLocalRequest, loadSecurityConfig,
  loginHandler, logoutHandler, changePasswordHandler, signSessionToken,
  dashboardAuthState, sessionCookieOptions } = auth;
const google = googleOAuth || createGoogleOAuth({ brainDir: hostSecretsBrainDir() });
const passwordless = passwordlessAuth || createPasswordlessAuth({
  authBrainDir: hostSecretsBrainDir(),
  loadSecurityConfig,
  logger,
});
const handoff = sessionHandoff || createSessionHandoff({
  authBrainDir: hostSecretsBrainDir(),
  loadSecurityConfig,
  logger,
});
const browserCookie = 'tr_google_oauth';
const browserCookieOptions = req => ({ httpOnly: true, secure: req.secure === true, sameSite: 'lax', path: '/auth/google', maxAge: 600000 });

const authRouter = express.Router();
authRouter.use('/auth', authRateLimiter());
const deviceBrainDir = BRAIN_DIR === process.env.TR_BRAIN && servingBrain ? servingBrain : BRAIN_DIR;
authRouter.use(createDevicesRouter({ brainDir: deviceBrainDir, auth, logger }));

// ─── Consolidated Auth Routes ──────────────────────────────────────────────────

authRouter.post('/auth/login', loginHandler);
authRouter.post('/auth/logout', logoutHandler);
authRouter.post('/auth/change-password', requireAuth, (req, res) => {
  if (req.auth?.type !== 'dashboard_session') return res.status(403).json({ error: 'A dashboard session is required to change its password' });
  return changePasswordHandler(req, res);
});
authRouter.get('/auth/me', requireAuth, (req, res) => res.json({ authenticated: true, method: req.auth?.method || 'session' }));

authRouter.get('/auth/status', (req, res) => {
  loadSecurityConfig();
  const configured = dashboardAuthState().configured;
  res.json({ configured });
});

/**
 * Discovery endpoint for all active authentication providers.
 */
authRouter.get('/auth/providers', async (req, res) => {
  try {
    const config = loadSecurityConfig();
    const passkeys = listPasskeys(BRAIN_DIR);
    let clientId = null;
    try { clientId = google.config().clientId; } catch { /* disabled until host settings are complete */ }
    const meshEligible = Boolean(auth.isUnproxiedMeshPeer?.(req, config));
    const hintedUsername = normalizeUsername(
      (typeof req.query?.username === 'string' ? req.query.username : '') ||
        req.cookies?.[USERNAME_COOKIE] ||
        '',
    );
    const gateway = typeof passwordless.gatewayStatus === 'function'
      ? passwordless.gatewayStatus({ hintedUsername })
      : null;
    res.json({
      password: { configured: dashboardAuthState().configured },
      passkey: {
        enabled: true,
        has_passkeys: passkeys.length > 0,
        count: passkeys.length,
      },
      google: {
        configured: Boolean(clientId),
        client_id: clientId ? `${clientId.slice(0, 12)}…` : null,
      },
      passwordless: passwordless.status(),
      ...(gateway ? { gateway } : {}),
      mesh: {
        eligible: meshEligible,
        paused: meshEligible && req.cookies?.tr_mesh_logged_out === '1',
      },
    });
  } catch (err) {
    logger.warn('auth', `Failed to query auth providers: ${err.message}`);
    res.status(500).json({ error: 'Failed to inspect authentication providers' });
  }
});

/**
 * Resume direct WireGuard/Headscale mesh session after an explicit logout pause.
 */
authRouter.post('/auth/mesh-login', (req, res) => {
  const config = loadSecurityConfig();
  if (!auth.isUnproxiedMeshPeer?.(req, config)) {
    return res.status(403).json({
      error: 'Mesh sign-in requires a direct unproxied WireGuard mesh connection',
    });
  }
  const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 24);
  const token = signSessionToken({ user: 'admin', auth_type: 'mesh' }, { ttlSeconds: ttlHours * 3600 });
  auth.clearMeshLogoutPause?.(req, res);
  res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
  logger?.info?.('auth', 'Direct WireGuard mesh session resumed');
  return res.json({ success: true, user: 'admin', method: 'mesh' });
});

/**
 * Trusted-Gateway Sign-In Request:
 * Sends a 6-digit passcode and magic link over Telnyx SMS (with automatic Telegram
 * failover when SMS is unavailable), binds a cross-device pairing cookie (`tr_gateway_pair`)
 * so the waiting desktop browser signs in automatically when tapped on mobile, and sets
 * a mutable mobile redirect target (Present `/remote/?present=1` for Present users, or
 * the target application URL for non-Present users).
 */
authRouter.post('/auth/gateway/send', async (req, res) => {
  try {
    const config = loadSecurityConfig();
    const {
      username = '',
      channel = 'auto',
      destination = '',
      nextPath = '/',
      mobileTargetUrl = '',
      appName = '',
    } = req.body || {};
    const hinted = normalizeUsername(username || req.cookies?.[USERNAME_COOKIE] || '');
    const pairToken = ensurePairCookie(req, res, sessionCookieOptions);
    const baseUrl = resolveTrustedMagicBaseUrl(req, config);
    const result = await passwordless.requestChallenge({
      channel,
      destination,
      username: hinted,
      pairToken,
      baseUrl,
      nextPath,
      mobileTargetUrl,
      appName,
      gatewayMode: true,
    });
    if (result.username) {
      setKnownUsernameCookie(req, res, result.username, sessionCookieOptions);
    }
    return res.json(result);
  } catch (err) {
    logger?.warn?.('auth', `Trusted-gateway challenge send refused: ${err.message}`);
    return res.status(400).json({ error: err.message || 'Unable to send sign-in link' });
  }
});

/**
 * Register a new username through the Trusted Gateway (commits to SSSS only after
 * 6-digit code or magic-link ownership verification).
 */
authRouter.post('/auth/gateway/register', async (req, res) => {
  try {
    const config = loadSecurityConfig();
    const {
      username = '',
      displayName = '',
      phone = '',
      telegramChatId = '',
      email = '',
      presentUser = false,
      defaultTargetUrl = '',
      channel = 'auto',
      nextPath = '/',
      mobileTargetUrl = '',
      appName = '',
    } = req.body || {};
    const pairToken = ensurePairCookie(req, res, sessionCookieOptions);
    const baseUrl = resolveTrustedMagicBaseUrl(req, config);
    const result = await passwordless.requestRegistration({
      username,
      displayName,
      phone,
      telegramChatId,
      email,
      presentUser,
      defaultTargetUrl,
      channel,
      pairToken,
      baseUrl,
      nextPath,
      mobileTargetUrl,
      appName,
    });
    return res.json(result);
  } catch (err) {
    logger?.warn?.('auth', `Trusted-gateway registration refused: ${err.message}`);
    return res.status(400).json({ error: err.message || 'Unable to register username' });
  }
});

/**
 * Claim an approved cross-device session from the browser holding `tr_gateway_pair`.
 */
authRouter.post('/auth/gateway/claim', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const pairToken = typeof req.cookies?.[PAIR_COOKIE] === 'string' ? req.cookies[PAIR_COOKIE].trim() : '';
  const claimed = passwordless.claimPair(pairToken);
  if (claimed.status !== 'approved') {
    return res.json({ ok: true, status: 'waiting' });
  }

  const config = loadSecurityConfig();
  const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 168);
  const token = signSessionToken(
    {
      user: 'admin',
      auth_type: 'gateway',
      channel: claimed.channel,
      ...(claimed.username ? { username: claimed.username } : {}),
    },
    { ttlSeconds: ttlHours * 3600 },
  );
  auth.clearMeshLogoutPause?.(req, res);
  const { maxAge: _m, ...clearPairOpts } = sessionCookieOptions(req, 0);
  res.clearCookie(PAIR_COOKIE, clearPairOpts);
  res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
  if (claimed.username) {
    setKnownUsernameCookie(req, res, claimed.username, sessionCookieOptions);
  }
  logger?.info?.('auth', 'Trusted-gateway paired browser session claimed', {
    username: claimed.username || 'admin',
    channel: claimed.channel,
  });
  return res.json({
    ok: true,
    status: 'approved',
    user: claimed.username || 'admin',
    displayName: claimed.displayName || '',
    presentUser: claimed.presentUser,
    method: 'gateway',
    channel: claimed.channel,
    nextPath: sanitizeRelativeRedirect(claimed.nextPath, '/'),
  });
});

/**
 * Verify a 6-digit passcode directly on the Trusted Gateway.
 */
authRouter.post('/auth/gateway/verify', (req, res) => {
  try {
    const { challengeId, code } = req.body || {};
    const verified = passwordless.verifyCode({ challengeId, code });
    if (!verified.ok) {
      return res.status(401).json({ error: verified.error || 'Invalid or expired verification code' });
    }
    const config = loadSecurityConfig();
    const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 168);
    const token = signSessionToken(
      {
        user: 'admin',
        auth_type: 'gateway',
        channel: verified.channel,
        ...(verified.username ? { username: verified.username } : {}),
      },
      { ttlSeconds: ttlHours * 3600 },
    );
    auth.clearMeshLogoutPause?.(req, res);
    res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
    if (verified.username) {
      setKnownUsernameCookie(req, res, verified.username, sessionCookieOptions);
    }
    return res.json({
      success: true,
      ok: true,
      user: verified.username || 'admin',
      displayName: verified.displayName || '',
      presentUser: verified.presentUser,
      registered: Boolean(verified.registered),
      method: 'gateway',
      channel: verified.channel,
      nextPath: sanitizeRelativeRedirect(verified.nextPath, '/'),
      mobileTargetUrl: verified.mobileTargetUrl || '/',
    });
  } catch (err) {
    logger?.warn?.('auth', `Trusted-gateway code verification failed: ${err.message}`);
    return res.status(400).json({ error: err.message || 'Verification failed' });
  }
});

/**
 * Send a 10-minute 6-digit verification code and one-tap magic link over
 * Auth-configured SMTP2GO email, Telnyx SMS, or Telegram fallback.
 */
authRouter.post('/auth/recovery/send', async (req, res) => {
  try {
    const config = loadSecurityConfig();
    const { channel = 'email', destination = '', nextPath = '/', username = '' } = req.body || {};
    const baseUrl = resolveTrustedMagicBaseUrl(req, config);
    const result = await passwordless.requestChallenge({
      channel,
      destination,
      username,
      baseUrl,
      nextPath,
    });
    return res.json(result);
  } catch (err) {
    logger?.warn?.('auth', `Passwordless challenge send refused: ${err.message}`);
    return res.status(400).json({ error: err.message || 'Unable to send verification code' });
  }
});

/**
 * Verify a 6-digit email/SMS recovery code, optionally update/reset the
 * dashboard password in the same step, and mint a dashboard session cookie.
 */
authRouter.post('/auth/recovery/verify', async (req, res) => {
  try {
    const { challengeId, code, newPassword } = req.body || {};
    const wantsPasswordUpdate = newPassword !== undefined && newPassword !== null && newPassword !== '';
    if (wantsPasswordUpdate) {
      if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 4096) {
        return res.status(400).json({ error: 'Password must be at least 8 characters' });
      }
      if (typeof auth.setDashboardPassword !== 'function') {
        return res.status(501).json({ error: 'Password reset is unavailable on this host' });
      }
    }

    const verified = passwordless.verifyCode({ challengeId, code });
    if (!verified.ok) {
      return res.status(401).json({ error: verified.error || 'Invalid or expired verification code' });
    }

    if (wantsPasswordUpdate) {
      await auth.setDashboardPassword(newPassword);
    }

    const config = loadSecurityConfig();
    const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 24);
    const token = signSessionToken(
      { user: 'admin', auth_type: 'passwordless', channel: verified.channel },
      { ttlSeconds: ttlHours * 3600 },
    );
    auth.clearMeshLogoutPause?.(req, res);
    res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
    if (verified.username) {
      setKnownUsernameCookie(req, res, verified.username, sessionCookieOptions);
    }
    logger?.info?.('auth', 'Passwordless code login verified', {
      channel: verified.channel,
      passwordUpdated: wantsPasswordUpdate,
    });
    return res.json({
      success: true,
      user: 'admin',
      method: 'passwordless',
      channel: verified.channel,
      passwordUpdated: wantsPasswordUpdate,
      nextPath: sanitizeRelativeRedirect(verified.nextPath, '/'),
    });
  } catch (err) {
    logger?.warn?.('auth', `Passwordless code verification failed: ${err.message}`);
    return res.status(400).json({ error: err.message || 'Verification failed' });
  }
});

/**
 * Consume a single-use magic link token:
 * 1. Marks any paired desktop login request (`tr_gateway_pair`) as approved.
 * 2. Authenticates the tapping device immediately (`session` + `tr_username` cookie).
 * 3. Redirects to the mutable target URL (Present `/remote/?present=1` for Present users,
 *    or the validated application destination for non-Present users).
 */
authRouter.get('/auth/magic', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const rawToken = typeof req.query.token === 'string' ? req.query.token : '';
  const overrideTarget = typeof req.query.target === 'string' ? req.query.target : '';
  const verified = passwordless.verifyMagicToken(rawToken, { overrideTargetUrl: overrideTarget });
  if (!verified.ok) {
    return res.status(401).json({ error: verified.error || 'Invalid or expired magic link' });
  }

  const config = loadSecurityConfig();
  const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 168);
  const token = signSessionToken(
    {
      user: 'admin',
      auth_type: verified.gatewayMode ? 'gateway' : 'passwordless',
      channel: verified.channel,
      ...(verified.username ? { username: verified.username } : {}),
    },
    { ttlSeconds: ttlHours * 3600 },
  );
  auth.clearMeshLogoutPause?.(req, res);
  res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
  if (verified.username) {
    setKnownUsernameCookie(req, res, verified.username, sessionCookieOptions);
  }

  const redirectDestination = verified.gatewayMode
    ? (verified.mobileTargetUrl || sanitizeRelativeRedirect(verified.nextPath, '/'))
    : sanitizeRelativeRedirect(
        typeof req.query.next === 'string' ? req.query.next : verified.nextPath,
        '/',
      );

  if (req.query.format === 'json' || req.headers.accept?.includes('application/json')) {
    return res.json({
      success: true,
      user: verified.username || 'admin',
      displayName: verified.displayName || '',
      presentUser: Boolean(verified.presentUser),
      method: verified.gatewayMode ? 'gateway' : 'passwordless',
      channel: verified.channel,
      nextPath: redirectDestination,
    });
  }
  return res.redirect(redirectDestination);
});

/**
 * Generate WebAuthn authentication options for Passkey login.
 */
authRouter.post('/auth/passkey/options', async (req, res) => {
  try {
    const options = await beginAuthentication(BRAIN_DIR, req);
    res.json(options);
  } catch (err) {
    logger.warn('auth', `Passkey login options generation failed: ${err.message}`);
    res.status(400).json({ error: err.message });
  }
});

/**
 * Verify WebAuthn response and issue dashboard session cookie upon success.
 */
authRouter.post('/auth/passkey/verify', async (req, res) => {
  try {
    const body = req.body || {};
    const response = body.response || body;
    if (!response?.id) {
      return res.status(400).json({ error: 'WebAuthn assertion response required' });
    }
    const result = await finishAuthentication(BRAIN_DIR, req, response);
    if (!result?.verified) {
      return res.status(401).json({ error: 'Passkey verification failed' });
    }

    const config = loadSecurityConfig();
    const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 24);
    const token = signSessionToken(
      { user: 'admin', auth_type: 'passkey', credential_id: result.credentialId },
      { ttlSeconds: ttlHours * 3600 },
    );

    auth.clearMeshLogoutPause?.(req, res);
    res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
    logger.info('auth', 'Passkey login successful', { credentialId: result.credentialId });
    res.json({ success: true, user: 'admin', method: 'passkey' });
  } catch (err) {
    logger.warn('auth', `Passkey assertion verification failed: ${err.message}`);
    res.status(401).json({ error: err.message || 'Passkey verification failed' });
  }
});

/** Browser initiation owns state/cookie custody; CLI opens this endpoint. */
authRouter.get('/auth/google', (req, res) => {
  try {
    const attempt = google.begin();
    res.set('Cache-Control', 'no-store');
    res.cookie(browserCookie, attempt.browser, browserCookieOptions(req));
    if (req.query.format === 'json' || req.headers.accept?.includes('application/json')) return res.json({ url: attempt.url, redirectUri: attempt.redirectUri });
    return res.redirect(attempt.url);
  } catch {
    return res.status(400).json({ error: 'Configure Google credentials, a trusted callback URI and an account allowlist through auth' });
  }
});

authRouter.get('/auth/google/callback', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const { maxAge, ...clearOptions } = browserCookieOptions(req);
  res.clearCookie(browserCookie, clearOptions);
  try {
    if (req.query.error) return res.status(400).json({ error: 'Google authorization was declined' });
    const user = await google.complete({ code: req.query.code, state: req.query.state, browser: req.cookies?.[browserCookie] });
    const config = loadSecurityConfig();
    const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 24);
    const token = signSessionToken({ user: user.email, google_sub: user.sub, auth_type: 'google_oauth2', name: user.name, email: user.email }, { ttlSeconds: ttlHours * 3600 });
    auth.clearMeshLogoutPause?.(req, res);
    res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
    if (req.query.format === 'json' || req.headers.accept?.includes('application/json')) return res.json({ success: true, user: user.email, method: 'google_oauth2' });
    return res.redirect('/');
  } catch (err) {
    logger.warn('auth', `Google OAuth callback verification failed: ${err.message}`);
    return res.status(401).json({ error: 'Google authentication failed; restart sign-in' });
  }
});

authRouter.get('/auth/google/accounts', requireAuth, requireScope('config:read'), (_req, res) => {
  try { return res.json({ accounts: google.status() }); }
  catch { return res.status(500).json({ error: 'Unable to read connection metadata' }); }
});
authRouter.post('/auth/google/accounts/:id/refresh', requireAuth, requireScope('config:write'), async (req, res) => {
  try { await google.access(req.params.id); return res.json({ accounts: google.status() }); }
  catch { return res.status(409).json({ error: 'Unable to refresh connection; inspect status or reconnect' }); }
});
authRouter.post('/auth/google/accounts/:id/disconnect', requireAuth, requireScope('config:write'), async (req, res) => {
  try { return res.json(await google.disconnect(req.params.id)); }
  catch { return res.status(409).json({ error: 'Unable to revoke connection; no disconnect confirmed' }); }
});


authRouter.post('/auth/handoff/issue', requireAuth, requireScope('config:write'), (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const config = loadSecurityConfig();
    const selfOrigin = resolveTrustedMagicBaseUrl(req, config);
    const { targetOrigin, nextPath = '/', consumePath = '/auth/handoff/consume', ttlMs } = req.body || {};
    const username = normalizeUsername(req.body?.username || req.auth?.username || req.cookies?.[USERNAME_COOKIE] || req.auth?.user || 'admin') || 'admin';
    const issued = handoff.issueHandoffTicket({
      username,
      displayName: String(req.body?.displayName || ''),
      targetOrigin,
      consumePath,
      nextPath,
      selfOrigin,
      ttlMs,
    });
    return res.json(issued);
  } catch (err) {
    logger?.warn?.('auth', `Session handoff issue refused: ${err.message}`);
    return res.status(400).json({ ok: false, error: err.message || 'Could not issue handoff ticket' });
  }
});

authRouter.post('/auth/handoff/redeem', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const config = loadSecurityConfig();
  const isDirectMesh = Boolean(auth.isUnproxiedMeshPeer?.(req, config));
  if (!isDirectMesh && !isLocalRequest(req)) {
    return requireAuth(req, res, () => {
      const { ticket, expectedOrigin } = req.body || {};
      const redeemed = handoff.redeemHandoffTicket({ ticket, expectedOrigin });
      return res.status(redeemed.ok ? 200 : 401).json(redeemed);
    });
  }
  const { ticket, expectedOrigin } = req.body || {};
  const redeemed = handoff.redeemHandoffTicket({ ticket, expectedOrigin });
  return res.status(redeemed.ok ? 200 : 401).json(redeemed);
});

authRouter.get('/auth/handoff/consume', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const config = loadSecurityConfig();
  const selfOrigin = resolveTrustedMagicBaseUrl(req, config);
  const ticket = typeof req.query.ticket === 'string' ? req.query.ticket : '';
  const redeemed = handoff.redeemHandoffTicket({ ticket, expectedOrigin: selfOrigin });
  if (!redeemed.ok) {
    return res.status(401).json({ ok: false, error: redeemed.error || 'Invalid or expired handoff ticket' });
  }
  const ttlHours = clampSessionTtlHours(config.dashboard?.session_ttl_hours, 168);
  const token = signSessionToken(
    {
      user: 'admin',
      auth_type: 'handoff',
      handoff_session_id: redeemed.sessionId,
      ...(redeemed.username ? { username: redeemed.username } : {}),
    },
    { ttlSeconds: ttlHours * 3600 },
  );
  auth.clearMeshLogoutPause?.(req, res);
  res.cookie('session', token, sessionCookieOptions(req, ttlHours * 60 * 60 * 1000));
  if (redeemed.username) setKnownUsernameCookie(req, res, redeemed.username, sessionCookieOptions);
  const dest = sanitizeRelativeRedirect(typeof req.query.next === 'string' ? req.query.next : redeemed.nextPath, '/');
  if (req.query.format === 'json' || req.headers.accept?.includes('application/json')) {
    return res.json({ ok: true, sessionId: redeemed.sessionId, user: redeemed.username, nextPath: dest });
  }
  return res.redirect(dest);
});

authRouter.get('/auth/handoff/sessions', requireAuth, requireScope('config:read'), (_req, res) => {
  res.set('Cache-Control', 'no-store');
  return res.json({ ok: true, sessions: handoff.listSessions() });
});

authRouter.get('/auth/handoff/sessions/:id', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const config = loadSecurityConfig();
  const check = () => {
    const s = handoff.getSession(req.params.id);
    if (!s) return res.status(404).json({ ok: false, error: 'Session not found' });
    return res.json({ ok: true, session: s });
  };
  if (Boolean(auth.isUnproxiedMeshPeer?.(req, config)) || isLocalRequest(req)) return check();
  return requireAuth(req, res, check);
});

authRouter.post('/auth/handoff/sessions/:id/revoke', requireAuth, requireScope('config:write'), (req, res) => {
  res.set('Cache-Control', 'no-store');
  const out = handoff.revokeSession(req.params.id);
  return res.status(out.ok ? 200 : 404).json(out);
});

authRouter.post('/auth/oauth/start', requireAuth, requireScope('config:write'), (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const config = loadSecurityConfig();
    const selfOrigin = resolveTrustedMagicBaseUrl(req, config);
    const { provider, pluginId = 'auth', authorizeUrl, returnOrigin, returnPath = '/present-home/', metadata = {} } = req.body || {};
    const started = handoff.beginOAuthRelay({
      provider,
      pluginId,
      authorizeUrl,
      returnOrigin: returnOrigin || selfOrigin,
      returnPath,
      selfOrigin,
      metadata,
    });
    return res.json(started);
  } catch (err) {
    logger?.warn?.('auth', `OAuth relay start refused: ${err.message}`);
    return res.status(400).json({ ok: false, error: err.message || 'Unable to start OAuth relay' });
  }
});

authRouter.get('/auth/oauth/callback', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const state = typeof req.query.state === 'string' ? req.query.state : '';
  const code = typeof req.query.code === 'string' ? req.query.code : '';
  const error = typeof req.query.error === 'string' ? req.query.error : '';
  const errorDescription = typeof req.query.error_description === 'string' ? req.query.error_description : '';
  const completed = handoff.completeOAuthRelay({ state, code, error, errorDescription });
  if (!completed.ok) {
    return res.status(401).json({ ok: false, error: completed.error || 'Invalid or expired OAuth callback state' });
  }
  if (req.query.format === 'json' || req.headers.accept?.includes('application/json')) {
    return res.json(completed);
  }
  return res.redirect(completed.redirectUrl);
});

authRouter.post('/auth/oauth/claim', requireAuth, requireScope('config:write'), (req, res) => {
  res.set('Cache-Control', 'no-store');
  const { relayTicket, pluginId = '' } = req.body || {};
  const claimed = handoff.claimOAuthRelay({ relayTicket, pluginId });
  return res.status(claimed.ok ? 200 : 401).json(claimed);
});

/**
 * First-run: claim an unconfigured brain by setting its dashboard password.
 */
authRouter.post('/auth/setup', async (req, res) => {
  const config = loadSecurityConfig();
  const alreadyConfigured = dashboardAuthState().configured;
  if (alreadyConfigured) {
    return res.status(400).json({ error: 'Dashboard password is already configured' });
  }
  if (!isLocalRequest(req)) {
    logger.warn(
      'auth',
      `Refused remote first-run setup from ${req.ip || req.socket?.remoteAddress || 'unknown'} `
      + '— an unconfigured brain may only be claimed from the machine it runs on.',
    );
    return res.status(403).json({
      error:
        'First-run setup must come from the machine running this brain. '
        + 'On a headless host, set the password with the CLI instead: '
        + 'npx total-recall reset-password',
    });
  }
  const origin = req.headers.origin;
  if (origin || req.headers['sec-fetch-site'] === 'cross-site') {
    let allowed = false;
    try {
      const url = new URL(origin);
      const loopbackSet = new Set(['localhost', '[::1]', [127, 0, 0, 1].join('.')]);
      allowed = ['http:', 'https:'].includes(url.protocol) &&
        (loopbackSet.has(url.hostname) || (config.network?.allowed_origins || []).includes(origin));
    } catch { /* absent, opaque or malformed browser origin */ }
    if (!allowed) return res.status(403).json({ error: 'First-run setup requires a trusted browser origin' });
  }
  return changePasswordHandler(req, res);
});

return authRouter;
}
