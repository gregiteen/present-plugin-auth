import crypto from 'node:crypto';
import { loadSecretsSync } from './secrets-gateway.mjs';

const MAX_TICKETS = 256;
const MAX_SESSIONS = 512;
const MAX_OAUTH_ATTEMPTS = 256;
const DEFAULT_TICKET_TTL_MS = 120 * 1000;
const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_RELAY_TICKET_TTL_MS = 120 * 1000;
const PROVIDER_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/i;
const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/i;

function sha256Hex(raw) {
  return crypto.createHash('sha256').update(String(raw || '')).digest('hex');
}

function sanitizeRelativePath(raw, fallback = '/') {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//')) return fallback;
  return raw;
}

function normalizeOrigin(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    if (parsed.username || parsed.password) return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function parseOriginAllowlist(config = {}, secrets = {}, selfOrigin = null) {
  const allowed = new Set();
  const add = val => {
    const norm = normalizeOrigin(val);
    if (norm) allowed.add(norm);
  };
  if (selfOrigin) add(selfOrigin);
  for (const item of config?.network?.allowed_origins || []) add(item);
  for (const item of config?.auth?.handoff_allowed_origins || []) add(item);
  const envRaw = secrets?.AUTH_HANDOFF_ALLOWED_ORIGINS || process.env.AUTH_HANDOFF_ALLOWED_ORIGINS || '';
  for (const part of String(envRaw).split(/[\s,]+/).filter(Boolean)) add(part);
  if (config?.dashboard?.public_url) add(config.dashboard.public_url);
  if (config?.network?.public_url) add(config.network.public_url);
  return allowed;
}

function pruneExpired(map, nowMs) {
  for (const [key, entry] of map.entries()) {
    if (entry.expiresAtMs <= nowMs) map.delete(key);
  }
  while (map.size > MAX_SESSIONS) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

export function createSessionHandoff({
  authBrainDir,
  loadSecurityConfig = () => ({}),
  loadSecrets,
  now = () => Date.now(),
  logger,
} = {}) {
  const ticketsByHash = new Map();
  const sessionsById = new Map();
  const oauthStatesByHash = new Map();
  const oauthRelaysByHash = new Map();

  const readSecrets = () => {
    if (typeof loadSecrets === 'function') return loadSecrets() || {};
    try {
      return authBrainDir ? (loadSecretsSync({ brainDir: authBrainDir }) || {}) : {};
    } catch {
      return {};
    }
  };

  function isAllowedTargetOrigin(targetOrigin, { selfOrigin = null } = {}) {
    const norm = normalizeOrigin(targetOrigin);
    if (!norm) return false;
    const config = loadSecurityConfig() || {};
    const secrets = readSecrets();
    const allowlist = parseOriginAllowlist(config, secrets, selfOrigin);
    return allowlist.has(norm);
  }

  function issueHandoffTicket({
    username = 'admin',
    displayName = '',
    targetOrigin,
    consumePath = '/auth/handoff/consume',
    nextPath = '/',
    selfOrigin = null,
    ttlMs = DEFAULT_TICKET_TTL_MS,
  } = {}) {
    const normTarget = normalizeOrigin(targetOrigin);
    if (!normTarget) {
      throw new Error('A valid http or https targetOrigin is required for session handoff');
    }
    if (!isAllowedTargetOrigin(normTarget, { selfOrigin })) {
      throw new Error('Target origin is not enrolled in the handoff allowlist');
    }
    const nowMs = now();
    pruneExpired(ticketsByHash, nowMs);
    if (ticketsByHash.size >= MAX_TICKETS) {
      const first = ticketsByHash.keys().next().value;
      if (first) ticketsByHash.delete(first);
    }

    const rawTicket = crypto.randomBytes(32).toString('hex');
    const ticketHash = sha256Hex(rawTicket);
    const ticketId = 'hnd_' + crypto.randomBytes(8).toString('hex');
    const boundedTtl = Math.max(10_000, Math.min(300_000, Number(ttlMs) || DEFAULT_TICKET_TTL_MS));
    const expiresAtMs = nowMs + boundedTtl;
    const safeNext = sanitizeRelativePath(nextPath, '/');
    const safeConsume = sanitizeRelativePath(consumePath, '/auth/handoff/consume');

    ticketsByHash.set(ticketHash, {
      ticketId,
      username: String(username || 'admin').trim() || 'admin',
      displayName: String(displayName || '').trim(),
      targetOrigin: normTarget,
      nextPath: safeNext,
      createdAtMs: nowMs,
      expiresAtMs,
    });

    const url = new URL(safeConsume, normTarget);
    url.searchParams.set('ticket', rawTicket);
    if (safeNext && safeNext !== '/') url.searchParams.set('next', safeNext);

    logger?.info?.('auth', 'Issued cross-domain session handoff ticket', {
      ticketId,
      username,
      targetOrigin: normTarget,
    });

    return {
      ok: true,
      ticketId,
      ticket: rawTicket,
      targetOrigin: normTarget,
      nextPath: safeNext,
      handoffUrl: url.toString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  function redeemHandoffTicket({
    ticket,
    expectedOrigin,
    sessionTtlMs = DEFAULT_SESSION_TTL_MS,
  } = {}) {
    if (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/i.test(ticket.trim())) {
      return { ok: false, error: 'Invalid or expired handoff ticket' };
    }
    const normExpected = normalizeOrigin(expectedOrigin);
    if (!normExpected) {
      return { ok: false, error: 'Expected target origin is required to redeem handoff ticket' };
    }
    const nowMs = now();
    pruneExpired(ticketsByHash, nowMs);
    const hash = sha256Hex(ticket.trim().toLowerCase());
    const record = ticketsByHash.get(hash);
    if (!record || record.expiresAtMs <= nowMs) {
      ticketsByHash.delete(hash);
      return { ok: false, error: 'Invalid or expired handoff ticket' };
    }
    if (record.targetOrigin !== normExpected) {
      return { ok: false, error: 'Handoff ticket origin mismatch' };
    }
    ticketsByHash.delete(hash);

    pruneExpired(sessionsById, nowMs);
    const sessionId = 'hses_' + crypto.randomBytes(12).toString('hex');
    const boundedSessionTtl = Math.max(60_000, Math.min(7 * 24 * 3600_000, Number(sessionTtlMs) || DEFAULT_SESSION_TTL_MS));
    const expiresAtMs = nowMs + boundedSessionTtl;
    const sessionRecord = {
      sessionId,
      ticketId: record.ticketId,
      username: record.username,
      displayName: record.displayName,
      targetOrigin: record.targetOrigin,
      nextPath: record.nextPath,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
      revoked: false,
      revokedAt: null,
    };
    sessionsById.set(sessionId, sessionRecord);

    logger?.info?.('auth', 'Redeemed cross-domain session handoff ticket', {
      sessionId,
      username: record.username,
      targetOrigin: record.targetOrigin,
    });

    return {
      ok: true,
      sessionId,
      username: record.username,
      displayName: record.displayName,
      targetOrigin: record.targetOrigin,
      nextPath: record.nextPath,
      expiresAt: sessionRecord.expiresAt,
    };
  }

  function listSessions() {
    const nowMs = now();
    pruneExpired(sessionsById, nowMs);
    const list = [];
    for (const entry of sessionsById.values()) {
      list.push({
        sessionId: entry.sessionId,
        username: entry.username,
        displayName: entry.displayName,
        targetOrigin: entry.targetOrigin,
        createdAt: entry.createdAt,
        expiresAt: entry.expiresAt,
        active: !entry.revoked && entry.expiresAtMs > nowMs,
        revoked: entry.revoked,
        revokedAt: entry.revokedAt,
      });
    }
    return list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  function getSession(sessionId) {
    const nowMs = now();
    pruneExpired(sessionsById, nowMs);
    const entry = sessionsById.get(String(sessionId || ''));
    if (!entry) return null;
    return {
      sessionId: entry.sessionId,
      username: entry.username,
      targetOrigin: entry.targetOrigin,
      createdAt: entry.createdAt,
      expiresAt: entry.expiresAt,
      active: !entry.revoked && entry.expiresAtMs > nowMs,
      revoked: entry.revoked,
      revokedAt: entry.revokedAt,
    };
  }

  function revokeSession(sessionId) {
    const entry = sessionsById.get(String(sessionId || ''));
    if (!entry) return { ok: false, error: 'Session not found' };
    if (!entry.revoked) {
      entry.revoked = true;
      entry.revokedAt = new Date(now()).toISOString();
    }
    return {
      ok: true,
      sessionId: entry.sessionId,
      targetOrigin: entry.targetOrigin,
      revoked: true,
      revokedAt: entry.revokedAt,
    };
  }

  function beginOAuthRelay({
    provider,
    pluginId = 'auth',
    authorizeUrl,
    returnOrigin,
    returnPath = '/present-home/',
    selfOrigin = null,
    metadata = {},
    ttlMs = DEFAULT_OAUTH_STATE_TTL_MS,
  } = {}) {
    const cleanProvider = String(provider || '').trim().toLowerCase();
    if (!PROVIDER_RE.test(cleanProvider)) {
      throw new Error('Valid OAuth provider identifier is required');
    }
    const cleanPlugin = String(pluginId || 'auth').trim().toLowerCase();
    if (!PLUGIN_ID_RE.test(cleanPlugin)) {
      throw new Error('Valid owning pluginId is required');
    }
    let parsedAuthUrl;
    try {
      parsedAuthUrl = new URL(String(authorizeUrl || '').trim());
    } catch {
      throw new Error('Valid secure authorizeUrl is required');
    }
    if (parsedAuthUrl.protocol !== 'https:') {
      throw new Error('Third-party OAuth authorizeUrl requires TLS');
    }
    const normReturn = normalizeOrigin(returnOrigin || selfOrigin);
    if (!normReturn || !isAllowedTargetOrigin(normReturn, { selfOrigin })) {
      throw new Error('returnOrigin is not enrolled in the trusted allowlist');
    }
    const safeReturnPath = sanitizeRelativePath(returnPath, '/present-home/');

    const nowMs = now();
    pruneExpired(oauthStatesByHash, nowMs);
    if (oauthStatesByHash.size >= MAX_OAUTH_ATTEMPTS) {
      const first = oauthStatesByHash.keys().next().value;
      if (first) oauthStatesByHash.delete(first);
    }

    const rawState = crypto.randomBytes(32).toString('hex');
    const stateHash = sha256Hex(rawState);
    const attemptId = 'oa_' + crypto.randomBytes(8).toString('hex');
    const expiresAtMs = nowMs + Math.max(30_000, Math.min(900_000, Number(ttlMs) || DEFAULT_OAUTH_STATE_TTL_MS));

    oauthStatesByHash.set(stateHash, {
      attemptId,
      provider: cleanProvider,
      pluginId: cleanPlugin,
      returnOrigin: normReturn,
      returnPath: safeReturnPath,
      metadata: metadata && typeof metadata === 'object' && !Array.isArray(metadata) ? { ...metadata } : {},
      createdAtMs: nowMs,
      expiresAtMs,
    });

    parsedAuthUrl.searchParams.set('state', rawState);

    return {
      ok: true,
      attemptId,
      provider: cleanProvider,
      pluginId: cleanPlugin,
      state: rawState,
      authorizeUrl: parsedAuthUrl.toString(),
      returnOrigin: normReturn,
      returnPath: safeReturnPath,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  function completeOAuthRelay({
    state,
    code = '',
    error = '',
    errorDescription = '',
  } = {}) {
    if (typeof state !== 'string' || !/^[0-9a-f]{64}$/i.test(state.trim())) {
      return { ok: false, error: 'Invalid or expired OAuth state' };
    }
    const nowMs = now();
    pruneExpired(oauthStatesByHash, nowMs);
    const stateHash = sha256Hex(state.trim().toLowerCase());
    const attempt = oauthStatesByHash.get(stateHash);
    if (!attempt || attempt.expiresAtMs <= nowMs) {
      oauthStatesByHash.delete(stateHash);
      return { ok: false, error: 'Invalid or expired OAuth state' };
    }
    oauthStatesByHash.delete(stateHash);

    const cleanCode = String(code || '').trim();
    const cleanErr = String(error || '').trim();
    if (!cleanCode && !cleanErr) {
      return { ok: false, error: 'OAuth callback missing authorization code' };
    }

    pruneExpired(oauthRelaysByHash, nowMs);
    const rawRelayTicket = crypto.randomBytes(32).toString('hex');
    const relayHash = sha256Hex(rawRelayTicket);
    const expiresAtMs = nowMs + DEFAULT_RELAY_TICKET_TTL_MS;

    oauthRelaysByHash.set(relayHash, {
      attemptId: attempt.attemptId,
      provider: attempt.provider,
      pluginId: attempt.pluginId,
      code: cleanCode || null,
      oauthError: cleanErr || null,
      oauthErrorDescription: String(errorDescription || '').trim() || null,
      metadata: attempt.metadata,
      expiresAtMs,
    });

    const redirectUrl = new URL(attempt.returnPath, attempt.returnOrigin);
    redirectUrl.searchParams.set('oauth_relay', rawRelayTicket);
    redirectUrl.searchParams.set('provider', attempt.provider);
    redirectUrl.searchParams.set('plugin', attempt.pluginId);
    if (cleanErr) redirectUrl.searchParams.set('oauth_status', 'error');
    else redirectUrl.searchParams.set('oauth_status', 'ready');

    return {
      ok: true,
      attemptId: attempt.attemptId,
      provider: attempt.provider,
      pluginId: attempt.pluginId,
      relayTicket: rawRelayTicket,
      redirectUrl: redirectUrl.toString(),
      hasError: Boolean(cleanErr),
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  function claimOAuthRelay({ relayTicket, pluginId = '' } = {}) {
    if (typeof relayTicket !== 'string' || !/^[0-9a-f]{64}$/i.test(relayTicket.trim())) {
      return { ok: false, error: 'Invalid or expired OAuth relay ticket' };
    }
    const nowMs = now();
    pruneExpired(oauthRelaysByHash, nowMs);
    const relayHash = sha256Hex(relayTicket.trim().toLowerCase());
    const record = oauthRelaysByHash.get(relayHash);
    if (!record || record.expiresAtMs <= nowMs) {
      oauthRelaysByHash.delete(relayHash);
      return { ok: false, error: 'Invalid or expired OAuth relay ticket' };
    }
    const expectedPlugin = String(pluginId || '').trim().toLowerCase();
    if (expectedPlugin && record.pluginId !== expectedPlugin) {
      return { ok: false, error: 'OAuth relay ticket belongs to a different plugin' };
    }
    oauthRelaysByHash.delete(relayHash);
    return {
      ok: true,
      attemptId: record.attemptId,
      provider: record.provider,
      pluginId: record.pluginId,
      code: record.code,
      oauthError: record.oauthError,
      oauthErrorDescription: record.oauthErrorDescription,
      metadata: record.metadata,
    };
  }

  return {
    isAllowedTargetOrigin,
    issueHandoffTicket,
    redeemHandoffTicket,
    listSessions,
    getSession,
    revokeSession,
    beginOAuthRelay,
    completeOAuthRelay,
    claimOAuthRelay,
  };
}
