import crypto from 'node:crypto';
import path from 'node:path';
import { loadSecretsSync, saveSecretsSync } from './secrets-gateway.mjs';
import { authState, appendAuthMetadata, assertNoSecretValues } from './metadata-state.mjs';

const STORE_KEY = 'google_oauth_accounts';
const PENDING_KEY = 'google_oauth_pending';
const LEGACY_ACCOUNTS_KEY = 'GOOGLE_ACCOUNTS_TOKENS';
const CLI_PENDING_TTL_MS = 15 * 60 * 1000;
export const GOOGLE_WORKSPACE_SCOPES = [
  'openid', 'email', 'profile',
  'https://mail.google.com/',
  'https://www.googleapis.com/auth/drive',
  'https://www.googleapis.com/auth/calendar',
  'https://www.googleapis.com/auth/contacts',
  'https://www.googleapis.com/auth/documents',
  'https://www.googleapis.com/auth/spreadsheets',
  'https://www.googleapis.com/auth/presentations',
  'https://www.googleapis.com/auth/tasks',
];
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const subject = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,255}$/.test(value)) throw new Error('Invalid Google account identifier');
  return value;
};
function trustedRedirect(value) {
  let url;
  try { url = new URL(value || ''); }
  catch { throw new Error('Configure a trusted GOOGLE_REDIRECT_URI ending in /auth/google/callback or pass --loopback'); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) || url.username || url.password || url.search || url.hash || url.pathname !== '/auth/google/callback') {
    throw new Error('Configure a trusted GOOGLE_REDIRECT_URI ending in /auth/google/callback');
  }
  return url.href;
}
function parseLegacyAccounts(raw) {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try { const parsed = JSON.parse(raw); return parsed?.accounts && typeof parsed.accounts === 'object' ? parsed.accounts : {}; }
    catch { return {}; }
  }
  return raw?.accounts && typeof raw.accounts === 'object' ? raw.accounts : {};
}

/** Tokens remain opaque encrypted auth resources. SSSS stores lifecycle metadata only. */
export function createGoogleOAuth({ brainDir, load = loadSecretsSync, save = saveSecretsSync,
  fetchImpl = fetch, now = Date.now, metadata, record } = {}) {
  if (!brainDir) throw new Error('An explicit auth store is required');
  const state = metadata || authState(path.join(brainDir, 'config/google-oauth-metadata.json'));
  const audit = record || (row => appendAuthMetadata(path.join(brainDir, 'logs/google-oauth.jsonl'), row));
  const pending = new Map();
  const refreshes = new Map();
  const config = () => {
    const values = load(brainDir);
    if (![values.GOOGLE_CLIENT_ID, values.GOOGLE_CLIENT_SECRET].every(value => typeof value === 'string' && value.trim())) throw new Error('Google OAuth is not configured');
    const redirect = new URL(values.GOOGLE_REDIRECT_URI || '');
    if ((redirect.protocol !== 'https:' && !(redirect.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(redirect.hostname))) || redirect.username || redirect.password || redirect.search || redirect.hash || redirect.pathname !== '/auth/google/callback') throw new Error('Configure a trusted GOOGLE_REDIRECT_URI ending in /auth/google/callback');
    const configured = values.GOOGLE_ALLOWED_EMAILS;
    const emails = Array.isArray(configured) ? configured : typeof configured === 'string' ? configured.split(',') : [];
    const allowedEmails = new Set(emails.map(email => typeof email === 'string' ? email.trim().toLowerCase() : '').filter(Boolean));
    if (!allowedEmails.size || [...allowedEmails].some(email => !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) throw new Error('Configure a non-empty GOOGLE_ALLOWED_EMAILS dashboard allowlist');
    const scope = values.GOOGLE_SCOPES || 'openid email profile';
    if (typeof scope !== 'string' || !['openid', 'email'].every(value => scope.split(/\s+/).includes(value))) throw new Error('Google OAuth requires openid and email scopes');
    return { clientId: values.GOOGLE_CLIENT_ID, clientSecret: values.GOOGLE_CLIENT_SECRET, redirectUri: redirect.href, scope, allowedEmails };
  };
  const desktopConfig = ({ scopes } = {}) => {
    const values = load(brainDir);
    const hasDesktop = [values.GOOGLE_ACCOUNTS_CLIENT_ID, values.GOOGLE_ACCOUNTS_CLIENT_SECRET].every(v => typeof v === 'string' && v.trim());
    const hasWeb = [values.GOOGLE_CLIENT_ID, values.GOOGLE_CLIENT_SECRET].every(v => typeof v === 'string' && v.trim());
    if (!hasDesktop && !hasWeb) throw new Error('Google OAuth is not configured; set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET (or GOOGLE_ACCOUNTS_CLIENT_ID/SECRET) in auth');
    const clientId = (hasDesktop ? values.GOOGLE_ACCOUNTS_CLIENT_ID : values.GOOGLE_CLIENT_ID).trim();
    const clientSecret = (hasDesktop ? values.GOOGLE_ACCOUNTS_CLIENT_SECRET : values.GOOGLE_CLIENT_SECRET).trim();
    const redirectUri = (values.GOOGLE_ACCOUNTS_REDIRECT_URI || values.GOOGLE_REDIRECT_URI || '').trim();
    const extraScopes = typeof values.GOOGLE_ACCOUNTS_SCOPES === 'string' ? values.GOOGLE_ACCOUNTS_SCOPES.split(/\s+/).filter(Boolean) : [];
    const requestedScopes = typeof scopes === 'string' && scopes.trim()
      ? scopes.trim().split(/[\s,]+/).filter(Boolean)
      : Array.isArray(scopes) && scopes.length
        ? scopes.filter(Boolean)
        : [...GOOGLE_WORKSPACE_SCOPES, ...extraScopes];
    const scope = [...new Set(['openid', 'email', 'profile', ...requestedScopes])].join(' ');
    return { clientId, clientSecret, redirectUri, scope };
  };
  const status = () => {
    const rows = state.read({}); assertNoSecretValues(rows);
    const list = Object.values(rows);
    const seenEmails = new Set(list.map(r => (r.email || '').toLowerCase()).filter(Boolean));
    const legacy = parseLegacyAccounts(load(brainDir)?.[LEGACY_ACCOUNTS_KEY]);
    for (const [email, rec] of Object.entries(legacy)) {
      const norm = email.toLowerCase();
      if (seenEmails.has(norm)) continue;
      list.push({
        account_id: norm,
        email: norm,
        status: rec.last_error?.code === 'invalid_grant' ? 'reconnect_required' : (rec.refresh_token ? 'connected' : 'reconnect_required'),
        expiry: rec.expires_at || null,
        scopes: typeof rec.scope === 'string' ? rec.scope.split(/\s+/).filter(Boolean) : [],
        can_refresh: Boolean(rec.refresh_token),
        updated_at: rec.last_refresh_at || rec.connected_at || null,
        last_error: rec.last_error || null,
        source: 'legacy',
      });
    }
    return list;
  };
  const commit = (id, credentials, phase) => {
    // Read both snapshots immediately before synchronous commits; never retain a stale whole store across HTTP awaits.
    const values = load(brainDir);
    const previous = values[STORE_KEY]?.[id] || {};
    const accounts = { ...(values[STORE_KEY] || {}) };
    const rows = state.read({});
    const timestamp = new Date(now()).toISOString();
    if (credentials === null) delete accounts[id];
    else accounts[id] = { ...previous, ...credentials };
    const account = accounts[id];
    rows[id] = { account_id: id, email: account?.email || rows[id]?.email || '',
      status: phase, expiry: account?.expires_at || null,
      scopes: account?.scope?.split(/\s+/).filter(Boolean) || [],
      can_refresh: Boolean(account?.refresh_token), updated_at: timestamp };
    assertNoSecretValues(rows);
    // Audit intent before external credential commit; completed metadata is never reported before encryption succeeds.
    audit({ action: 'google_oauth_intent', account_id: id, status: phase, timestamp });
    save(brainDir, { ...values, [STORE_KEY]: accounts });
    state.write(rows);
    audit({ action: 'google_oauth_committed', account_id: id, status: phase, timestamp });
    return rows[id];
  };
  const requestTokens = async (parameters, cfgOverride) => {
    const cfg = cfgOverride || config();
    const response = await fetchImpl('https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: cfg.clientId, client_secret: cfg.clientSecret, ...parameters }),
      signal: AbortSignal.timeout(15000), redirect: 'error',
    });
    const data = await response.json();
    if (!response.ok) {
      const error = new Error(data.error === 'invalid_grant' ? 'Google authorization expired or revoked; reconnect required' : 'Google token exchange failed');
      error.reconnect = data.error === 'invalid_grant';
      error.code = data.error || null;
      throw error;
    }
    if (typeof data.access_token !== 'string' || !data.access_token || data.token_type?.toLowerCase() !== 'bearer' || !Number.isFinite(Number(data.expires_in)) || Number(data.expires_in) <= 0) throw new Error('Invalid Google token response');
    return { access_token: data.access_token, ...(typeof data.refresh_token === 'string' && data.refresh_token ? { refresh_token: data.refresh_token } : {}),
      ...(typeof data.scope === 'string' ? { scope: data.scope } : {}), expires_at: new Date(now() + Number(data.expires_in) * 1000).toISOString() };
  };
  const resolveAccountRef = idOrEmail => {
    const values = load(brainDir);
    const accounts = values[STORE_KEY] || {};
    const legacy = parseLegacyAccounts(values[LEGACY_ACCOUNTS_KEY]);
    if (!idOrEmail) {
      const activeIds = Object.keys(accounts);
      if (activeIds.length === 1) return { kind: 'auth', id: activeIds[0], account: accounts[activeIds[0]] };
      const legacyEmails = Object.keys(legacy);
      if (activeIds.length === 0 && legacyEmails.length === 1) return { kind: 'legacy', id: legacyEmails[0], account: legacy[legacyEmails[0]] };
      throw new Error(activeIds.length + legacyEmails.length > 0
        ? 'Several Google accounts are connected; pass --account <email>'
        : 'No Google account is connected; run present auth google connect --loopback');
    }
    if (typeof idOrEmail === 'string' && idOrEmail.includes('@')) {
      const needle = idOrEmail.trim().toLowerCase();
      for (const [id, account] of Object.entries(accounts)) {
        if ((account?.email || '').toLowerCase() === needle) return { kind: 'auth', id, account };
      }
      if (legacy[needle]) return { kind: 'legacy', id: needle, account: legacy[needle] };
      throw new Error(`Google account ${needle} is not connected`);
    }
    const id = subject(idOrEmail);
    const account = accounts[id];
    if (!account) throw new Error('Google account is not connected');
    return { kind: 'auth', id, account };
  };
  const accessDetails = async idOrEmail => {
    const ref = resolveAccountRef(idOrEmail);
    const { kind, id, account } = ref;
    const email = (account.email || (kind === 'legacy' ? id : '')).toLowerCase();
    if (account.access_token && Date.parse(account.expires_at) > now() + 60000) {
      return { account_id: id, email, token: account.access_token, scope: account.scope || '', expires_at: account.expires_at };
    }
    if (!account.refresh_token) {
      if (kind === 'auth') commit(id, null, 'reconnect_required');
      throw new Error('Google account must be reconnected');
    }
    const key = `${kind}:${id}`;
    if (!refreshes.has(key)) {
      const operation = (async () => {
        const useDesktop = kind === 'legacy' || account.client_mode === 'desktop';
        const cfgOverride = useDesktop ? desktopConfig() : null;
        try {
          const tokens = await requestTokens({ refresh_token: account.refresh_token, grant_type: 'refresh_token' }, cfgOverride);
          if (kind === 'auth') {
            const current = load(brainDir)[STORE_KEY]?.[id];
            if (!current || current.refresh_token !== account.refresh_token) throw new Error('Google connection changed while refreshing');
            commit(id, tokens, 'connected');
          } else {
            const values = load(brainDir);
            const updatedLegacy = parseLegacyAccounts(values[LEGACY_ACCOUNTS_KEY]);
            updatedLegacy[id] = { ...(updatedLegacy[id] || {}), ...tokens, last_refresh_at: new Date(now()).toISOString(), last_error: null };
            save(brainDir, { ...values, [LEGACY_ACCOUNTS_KEY]: JSON.stringify({ accounts: updatedLegacy }) });
          }
          return { account_id: id, email, token: tokens.access_token, scope: tokens.scope || account.scope || '', expires_at: tokens.expires_at };
        } catch (error) {
          if (error.reconnect) {
            if (kind === 'auth') {
              const current = load(brainDir)[STORE_KEY]?.[id];
              if (current?.refresh_token === account.refresh_token) commit(id, null, 'reconnect_required');
            } else {
              try {
                const values = load(brainDir);
                const updatedLegacy = parseLegacyAccounts(values[LEGACY_ACCOUNTS_KEY]);
                if (updatedLegacy[id]) {
                  updatedLegacy[id] = { ...updatedLegacy[id], last_error: { at: new Date(now()).toISOString(), message: error.message, code: error.code || 'invalid_grant' } };
                  save(brainDir, { ...values, [LEGACY_ACCOUNTS_KEY]: JSON.stringify({ accounts: updatedLegacy }) });
                }
              } catch { /* advisory */ }
            }
          }
          throw error;
        }
      })().finally(() => refreshes.delete(key));
      refreshes.set(key, operation);
    }
    return refreshes.get(key);
  };
  return {
    config, desktopConfig, status,
    begin(options = {}) {
      const cfg = config();
      for (const [key, value] of pending) if (value.expires <= now()) pending.delete(key);
      if (pending.size >= 1000) throw new Error('Too many pending authorizations');
      const stateValue = crypto.randomBytes(32).toString('base64url');
      const browser = crypto.randomBytes(32).toString('base64url');
      const verifier = crypto.randomBytes(48).toString('base64url');
      const scope = options.scope || cfg.scope;
      pending.set(stateValue, { browser: digest(browser), verifier, expires: now() + 600000, redirectUri: cfg.redirectUri });
      const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      for (const [key, value] of Object.entries({ client_id: cfg.clientId, redirect_uri: cfg.redirectUri, response_type: 'code', scope,
        state: stateValue, access_type: 'offline', prompt: 'consent select_account', code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' })) url.searchParams.set(key, value);
      return { url: url.href, redirectUri: cfg.redirectUri, browser };
    },
    async complete({ code, state: stateValue, browser }) {
      const attempt = typeof stateValue === 'string' ? pending.get(stateValue) : null;
      if (!attempt || attempt.expires <= now() || typeof browser !== 'string' || !crypto.timingSafeEqual(Buffer.from(attempt.browser), Buffer.from(digest(browser)))) throw new Error('Invalid or expired OAuth browser state');
      pending.delete(stateValue);
      if (typeof code !== 'string' || !code || code.length > 8192 || config().redirectUri !== attempt.redirectUri) throw new Error('Invalid OAuth callback');
      const tokens = await requestTokens({ code, redirect_uri: attempt.redirectUri, grant_type: 'authorization_code', code_verifier: attempt.verifier });
      const response = await fetchImpl('https://www.googleapis.com/oauth2/v3/userinfo', { headers: { Authorization: `Bearer ${tokens.access_token}` }, signal: AbortSignal.timeout(15000), redirect: 'error' });
      if (!response.ok) throw new Error('Google identity verification failed');
      const user = await response.json();
      const id = subject(user.sub);
      if (user.email_verified !== true || typeof user.email !== 'string' || !user.email.includes('@')) throw new Error('Google identity is not verified');
      if (!config().allowedEmails.has(user.email.toLowerCase())) throw new Error('Google account is not authorized for this dashboard');
      commit(id, { ...tokens, email: user.email, name: typeof user.name === 'string' ? user.name : '' }, 'connected');
      return { sub: id, email: user.email, name: typeof user.name === 'string' ? user.name : '' };
    },
    beginCli({ redirectUri, loginHint, scopes, loopback = false } = {}) {
      const cfg = desktopConfig({ scopes });
      const redirect = trustedRedirect(redirectUri || cfg.redirectUri);
      const stateValue = crypto.randomBytes(24).toString('base64url');
      const verifier = crypto.randomBytes(48).toString('base64url');
      const values = load(brainDir);
      save(brainDir, { ...values, [PENDING_KEY]: { state: stateValue, verifier, redirect_uri: redirect, expires_at: now() + CLI_PENDING_TTL_MS } });
      const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      const params = {
        client_id: cfg.clientId,
        redirect_uri: redirect,
        response_type: 'code',
        scope: cfg.scope,
        access_type: 'offline',
        prompt: 'consent',
        state: stateValue,
        ...(!loopback ? { include_granted_scopes: 'true' } : {}),
        code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
        ...(loginHint ? { login_hint: loginHint } : {}),
      };
      for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
      return { url: url.href, redirect_uri: redirect, scopes: cfg.scope.split(/\s+/).filter(Boolean) };
    },
    async completeCli(callbackUrl) {
      let parsed;
      try { parsed = new URL(callbackUrl); }
      catch { throw new Error('Supply the full OAuth callback URL'); }
      const values = load(brainDir);
      const pendingAttempt = values[PENDING_KEY];
      if (!pendingAttempt?.state || !pendingAttempt.verifier) throw new Error('No sign-in is pending; run present auth google connect first');
      if (pendingAttempt.expires_at <= now()) throw new Error('The pending sign-in expired; run connect again');
      if (parsed.username || parsed.password || parsed.hash || `${parsed.origin}${parsed.pathname}` !== pendingAttempt.redirect_uri) {
        throw new Error('Callback URL does not match the pending redirect URI');
      }
      const receivedState = Buffer.from(parsed.searchParams.get('state') || '');
      const expectedState = Buffer.from(pendingAttempt.state);
      if (parsed.searchParams.getAll('state').length !== 1 || receivedState.length !== expectedState.length || !crypto.timingSafeEqual(receivedState, expectedState)) {
        throw new Error('Callback state does not match the pending sign-in');
      }
      const consentError = parsed.searchParams.get('error');
      if (consentError) {
        save(brainDir, { ...load(brainDir), [PENDING_KEY]: { consumed_at: new Date(now()).toISOString() } });
        throw new Error(`Google consent failed: ${consentError}`);
      }
      const code = parsed.searchParams.get('code');
      if (!code || parsed.searchParams.getAll('code').length !== 1) throw new Error('Callback URL must contain one authorization code');
      const cfg = desktopConfig();
      const tokens = await requestTokens({ code, grant_type: 'authorization_code', redirect_uri: pendingAttempt.redirect_uri, code_verifier: pendingAttempt.verifier }, cfg);
      const latestValues = load(brainDir);
      if (latestValues[PENDING_KEY]?.state === pendingAttempt.state) {
        save(brainDir, { ...latestValues, [PENDING_KEY]: { consumed_at: new Date(now()).toISOString() } });
      }
      const response = await fetchImpl('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
        signal: AbortSignal.timeout(15000),
        redirect: 'error',
      });
      if (!response.ok) throw new Error('Google identity verification failed');
      const user = await response.json();
      const id = subject(user.sub);
      if (user.email_verified !== true || typeof user.email !== 'string' || !user.email.includes('@')) {
        throw new Error('Google identity is not verified');
      }
      if (!tokens.refresh_token) throw new Error('Google returned no refresh token; revoke the app at myaccount.google.com/permissions and connect again');
      const email = user.email.toLowerCase();
      commit(id, { ...tokens, email, name: typeof user.name === 'string' ? user.name : '', client_mode: 'desktop' }, 'connected');
      return { sub: id, email, name: typeof user.name === 'string' ? user.name : '', scopes: (tokens.scope || '').split(/\s+/).filter(Boolean) };
    },
    accessDetails,
    async access(id) {
      return (await accessDetails(id)).token;
    },
    async disconnect(idOrEmail) {
      const ref = (() => {
        try { return resolveAccountRef(idOrEmail); }
        catch { return { kind: 'auth', id: typeof idOrEmail === 'string' && !idOrEmail.includes('@') ? subject(idOrEmail) : idOrEmail, account: null }; }
      })();
      const { kind, id, account } = ref;
      if (!account) return { account_id: id, disconnected: true };
      const response = await fetchImpl('https://oauth2.googleapis.com/revoke', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: account.refresh_token || account.access_token }), signal: AbortSignal.timeout(15000), redirect: 'error' });
      if (!response.ok) throw new Error('Google revocation failed; connection retained');
      if (kind === 'auth') {
        const current = load(brainDir)[STORE_KEY]?.[id];
        if (current?.refresh_token !== account.refresh_token || current?.access_token !== account.access_token) throw new Error('Google connection changed during revocation');
        commit(id, null, 'disconnected');
      } else {
        const values = load(brainDir);
        const updatedLegacy = parseLegacyAccounts(values[LEGACY_ACCOUNTS_KEY]);
        delete updatedLegacy[id];
        save(brainDir, { ...values, [LEGACY_ACCOUNTS_KEY]: JSON.stringify({ accounts: updatedLegacy }) });
      }
      return { account_id: id, disconnected: true };
    },
  };
}
