import crypto from 'node:crypto';
import path from 'node:path';
import { hostSecretsBrainDir } from './host-secrets-store.mjs';
import { loadSecretsSync } from './secrets-gateway.mjs';
import { authState, assertNoSecretValues } from './metadata-state.mjs';

const CHALLENGE_TTL_MS = 10 * 60 * 1000;
const APPROVED_CLAIM_TTL_MS = 5 * 60 * 1000;
const MAX_ACTIVE_CHALLENGES = 24;
const MAX_VERIFY_ATTEMPTS = 5;
const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,30}$/;

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

export function normalizeUsername(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.trim().toLowerCase().replace(/^@+/, '');
  return USERNAME_RE.test(cleaned) ? cleaned : '';
}

export function formatDisplayName(rawName, fallbackUsername = '') {
  if (typeof rawName === 'string') {
    const trimmed = rawName.trim().replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 48);
    if (trimmed) return trimmed;
  }
  const handle = normalizeUsername(fallbackUsername);
  if (!handle) return '';
  const firstPart = handle.split(/[._-]/)[0] || handle;
  return firstPart.charAt(0).toUpperCase() + firstPart.slice(1);
}

export function normalizeEmail(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed) ? trimmed : '';
}

export function normalizePhone(raw) {
  if (typeof raw !== 'string') return '';
  const digits = raw.replace(/[^\d+]/g, '');
  if (/^\+[1-9]\d{7,14}$/.test(digits)) return digits;
  const bare = digits.replace(/\D/g, '');
  if (bare.length === 10) return `+1${bare}`;
  if (bare.length === 11 && bare.startsWith('1')) return `+${bare}`;
  return '';
}

export function normalizeTelegramChatId(raw) {
  if (typeof raw !== 'string' && typeof raw !== 'number') return '';
  const trimmed = String(raw).trim();
  return /^-?\d{4,20}$/.test(trimmed) ? trimmed : '';
}

export function maskEmail(email) {
  const clean = normalizeEmail(email);
  if (!clean) return null;
  const [local, domain] = clean.split('@');
  const head = local.slice(0, 2);
  return `${head}${'*'.repeat(Math.max(2, Math.min(6, local.length - head.length)))}@${domain}`;
}

export function maskPhone(phone) {
  const clean = normalizePhone(phone);
  if (!clean) return null;
  return `${clean.slice(0, 3)}•••${clean.slice(-4)}`;
}

export function maskTelegramChat(chatId) {
  const clean = normalizeTelegramChatId(chatId);
  if (!clean) return null;
  return `tg•••${clean.slice(-4)}`;
}

function splitList(val) {
  if (Array.isArray(val)) return val.map(String).map((s) => s.trim()).filter(Boolean);
  if (typeof val === 'string') return val.split(/[,;\n]/).map((s) => s.trim()).filter(Boolean);
  return [];
}

function firstNonEmpty(secrets, keys) {
  for (const key of keys) {
    const val = secrets?.[key];
    if (typeof val === 'string' && val.trim()) return val.trim();
  }
  return '';
}

function sanitizeNextPath(raw, fallback = '/') {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//')) return fallback;
  return raw;
}

/**
 * Validate a mutable redirect destination (relative path OR trusted app origin).
 * Blocks protocol-relative (`//evil.example`) and untrusted external hosts.
 */
export function resolveMutableTargetUrl(rawTarget, { allowedOrigins = [], fallback = '/' } = {}) {
  const allowedSet = new Set(allowedOrigins.map((o) => String(o).replace(/\/+$/, '')));
  const checkCandidate = (candidate) => {
    if (typeof candidate !== 'string' || !candidate.trim()) return null;
    const trimmed = candidate.trim();
    if (trimmed.startsWith('/') && !trimmed.startsWith('//')) return trimmed;
    try {
      const parsed = new URL(trimmed);
      if ((parsed.protocol === 'https:' || parsed.protocol === 'http:') && allowedSet.has(parsed.origin)) {
        return parsed.toString();
      }
    } catch {
      // ignore malformed URL
    }
    return null;
  };
  return checkCandidate(rawTarget) || checkCandidate(fallback) || '/';
}

export function createPasswordlessAuth({
  authBrainDir = hostSecretsBrainDir(),
  loadSecurityConfig,
  loadSecrets = () => loadSecretsSync(authBrainDir),
  fetchImpl = globalThis.fetch,
  logger,
} = {}) {
  const challenges = new Map();
  let cachedTelnyxFrom = '';
  const usersFile = path.join(authBrainDir, 'config', 'gateway-users');

  function readRegisteredUsers() {
    try {
      const store = authState(usersFile);
      const rows = store.read([]);
      if (!Array.isArray(rows)) return [];
      return rows.filter((r) => r && typeof r === 'object' && normalizeUsername(r.username));
    } catch {
      return [];
    }
  }

  function saveRegisteredUser(record) {
    const cleanUsername = normalizeUsername(record?.username);
    if (!cleanUsername) throw new Error('Enter a valid username (2–31 letters, numbers, dots, or hyphens)');
    const cleanEntry = {
      username: cleanUsername,
      displayName: formatDisplayName(record.displayName, cleanUsername),
      phone: normalizePhone(record.phone || ''),
      email: normalizeEmail(record.email || ''),
      telegramChatId: normalizeTelegramChatId(record.telegramChatId || ''),
      presentUser: Boolean(record.presentUser),
      defaultTargetUrl: typeof record.defaultTargetUrl === 'string' ? record.defaultTargetUrl.slice(0, 256) : '',
      role: record.role === 'operator' ? 'operator' : 'member',
      createdAt: record.createdAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    assertNoSecretValues(cleanEntry);
    const store = authState(usersFile);
    for (let attempt = 0; attempt < 3; attempt++) {
      const current = readRegisteredUsers();
      const idx = current.findIndex((u) => normalizeUsername(u.username) === cleanUsername);
      const next = idx >= 0
        ? current.map((u, i) => (i === idx ? { ...u, ...cleanEntry, createdAt: u.createdAt || cleanEntry.createdAt } : u))
        : [...current, cleanEntry];
      try {
        store.write(next);
        return cleanEntry;
      } catch (err) {
        if (attempt >= 2 || !String(err?.message || '').includes('version conflict')) throw err;
      }
    }
    return cleanEntry;
  }

  function pruneExpired() {
    const now = Date.now();
    for (const [id, entry] of challenges.entries()) {
      const maxChecksReached = !entry.approved && entry.attempts >= MAX_VERIFY_ATTEMPTS;
      if (entry.expiresAt <= now || maxChecksReached) {
        challenges.delete(id);
      }
    }
    while (challenges.size > MAX_ACTIVE_CHALLENGES) {
      const oldestKey = challenges.keys().next().value;
      if (!oldestKey) break;
      challenges.delete(oldestKey);
    }
  }

  function resolveRecoveryTargets() {
    const config = (typeof loadSecurityConfig === 'function' ? loadSecurityConfig() : {}) || {};
    let secrets = {};
    try {
      secrets = loadSecrets() || {};
    } catch {
      secrets = {};
    }

    const emailCandidates = [
      ...splitList(config.dashboard?.recovery_emails),
      ...splitList(secrets.AUTH_RECOVERY_EMAIL),
      ...splitList(secrets.GOOGLE_ALLOWED_EMAILS),
      ...splitList(secrets.OPERATOR_EMAIL),
      ...splitList(secrets.JSN_NOTIFY_OPERATOR_EMAIL),
      ...splitList(secrets.PORTFOLIO_WEBMAIL_EMAIL),
    ]
      .map(normalizeEmail)
      .filter(Boolean);

    const phoneCandidates = [
      ...splitList(config.dashboard?.recovery_phones),
      ...splitList(secrets.AUTH_RECOVERY_PHONE),
      ...splitList(secrets.OPERATOR_PHONE),
      ...splitList(secrets.JSN_NOTIFY_OPERATOR_PHONE),
    ]
      .map(normalizePhone)
      .filter(Boolean);

    const telegramCandidates = [
      ...splitList(config.dashboard?.telegram_chat_ids),
      ...splitList(secrets.AUTH_TELEGRAM_CHAT_ID),
      ...splitList(secrets.TELEGRAM_ALLOWED_USERS),
      ...splitList(secrets.TELEGRAM_CHAT_ID),
    ]
      .map(normalizeTelegramChatId)
      .filter(Boolean);

    const allowedEmails = [...new Set(emailCandidates)];
    const allowedPhones = [...new Set(phoneCandidates)];
    const allowedTelegramChats = [...new Set(telegramCandidates)];

    const smtp2goKey = firstNonEmpty(secrets, [
      'AUTH_SMTP2GO_API_KEY',
      'SMTP2GO_API_KEY',
      'DEVELOPER_SMTP2GO_API_KEY',
    ]);
    const senderEmail = normalizeEmail(
      config.dashboard?.recovery_sender_email ||
        firstNonEmpty(secrets, ['AUTH_RECOVERY_SENDER', 'SMTP2GO_SENDER_EMAIL', 'PORTFOLIO_WEBMAIL_EMAIL']) ||
        allowedEmails[0] ||
        '',
    );

    const telnyxKey = firstNonEmpty(secrets, [
      'AUTH_TELNYX_API_KEY',
      'DEVELOPER_TELNYX_API_KEY',
      'TELNYX_API_KEY',
    ]);
    const telnyxFrom = normalizePhone(
      config.dashboard?.recovery_sender_phone ||
        firstNonEmpty(secrets, [
          'AUTH_TELNYX_FROM',
          'TELNYX_FROM_NUMBER',
          'TELNYX_SYSTEM_SMS_NUMBER',
          'TELNYX_SYSTEM_PHONE_NUMBER',
          'TELNYX_PHONE_NUMBER',
        ]),
    );
    const telnyxMessagingProfileId = firstNonEmpty(secrets, [
      'AUTH_TELNYX_MESSAGING_PROFILE_ID',
      'DEVELOPER_TELNYX_MESSAGING_PROFILE_ID',
      'TELNYX_MESSAGING_PROFILE_ID',
    ]);

    const telegramBotToken = firstNonEmpty(secrets, [
      'AUTH_TELEGRAM_BOT_TOKEN',
      'TELEGRAM_BOT_TOKEN',
    ]);

    const operatorUsername = normalizeUsername(
      config.dashboard?.operator_username ||
        firstNonEmpty(secrets, ['AUTH_OPERATOR_USERNAME', 'OPERATOR_USERNAME']) ||
        (allowedEmails[0] ? allowedEmails[0].split('@')[0] : ''),
    );
    const operatorDisplayName = formatDisplayName(
      config.dashboard?.operator_name ||
        firstNonEmpty(secrets, ['AUTH_OPERATOR_NAME', 'OPERATOR_NAME']),
      operatorUsername,
    );

    const allowedOrigins = [
      ...splitList(config.network?.allowed_origins),
      ...splitList(config.dashboard?.trusted_apps),
      ...(config.dashboard?.public_url ? [config.dashboard.public_url] : []),
      ...(config.dashboard?.present_url ? [config.dashboard.present_url] : []),
    ];

    const presentHomePath = typeof config.dashboard?.present_home_path === 'string' && config.dashboard.present_home_path.trim()
      ? config.dashboard.present_home_path.trim()
      : '/remote/?present=1';

    return {
      allowedEmails,
      allowedPhones,
      allowedTelegramChats,
      smtp2goKey,
      senderEmail,
      telnyxKey,
      telnyxFrom,
      telnyxMessagingProfileId,
      telegramBotToken,
      operatorUsername,
      operatorDisplayName,
      allowedOrigins,
      presentHomePath,
    };
  }

  function resolveUserProfile(rawUsername, targets = resolveRecoveryTargets()) {
    const requested = normalizeUsername(rawUsername);
    const registered = readRegisteredUsers();
    if (requested) {
      const exact = registered.find((u) => normalizeUsername(u.username) === requested);
      if (exact) return exact;
      if (targets.operatorUsername && requested === targets.operatorUsername) {
        return {
          username: targets.operatorUsername,
          displayName: targets.operatorDisplayName || formatDisplayName('', targets.operatorUsername),
          phone: targets.allowedPhones[0] || '',
          email: targets.allowedEmails[0] || '',
          telegramChatId: targets.allowedTelegramChats[0] || '',
          presentUser: true,
          defaultTargetUrl: targets.presentHomePath,
          role: 'operator',
        };
      }
      return null;
    }
    const operatorRow = registered.find((u) => u.role === 'operator') || registered[0];
    if (operatorRow) return operatorRow;
    if (targets.operatorUsername) {
      return {
        username: targets.operatorUsername,
        displayName: targets.operatorDisplayName || formatDisplayName('', targets.operatorUsername),
        phone: targets.allowedPhones[0] || '',
        email: targets.allowedEmails[0] || '',
        telegramChatId: targets.allowedTelegramChats[0] || '',
        presentUser: true,
        defaultTargetUrl: targets.presentHomePath,
        role: 'operator',
      };
    }
    return null;
  }

  function status() {
    const targets = resolveRecoveryTargets();
    const emailReady = Boolean(targets.smtp2goKey && targets.senderEmail && targets.allowedEmails.length > 0);
    const smsReady = Boolean(targets.telnyxKey && targets.allowedPhones.length > 0);
    return {
      enabled: emailReady || smsReady,
      email: emailReady,
      sms: smsReady,
      masked_email: targets.allowedEmails[0] ? maskEmail(targets.allowedEmails[0]) : null,
      masked_phone: targets.allowedPhones[0] ? maskPhone(targets.allowedPhones[0]) : null,
    };
  }

  function gatewayStatus({ hintedUsername = '' } = {}) {
    const targets = resolveRecoveryTargets();
    const smsReady = Boolean(targets.telnyxKey && (targets.allowedPhones.length > 0 || readRegisteredUsers().some((u) => u.phone)));
    const telegramReady = Boolean(targets.telegramBotToken && (targets.allowedTelegramChats.length > 0 || readRegisteredUsers().some((u) => u.telegramChatId)));
    const emailReady = Boolean(targets.smtp2goKey && targets.senderEmail);
    const profile = resolveUserProfile(hintedUsername, targets);
    return {
      enabled: smsReady || telegramReady || emailReady,
      sms: smsReady,
      telegram: telegramReady,
      email: emailReady,
      allow_registration: Boolean(targets.telnyxKey || targets.telegramBotToken || (targets.smtp2goKey && targets.senderEmail)),
      present_home_path: targets.presentHomePath,
      masked_phone: (profile?.phone || targets.allowedPhones[0]) ? maskPhone(profile?.phone || targets.allowedPhones[0]) : null,
      masked_telegram: (profile?.telegramChatId || targets.allowedTelegramChats[0])
        ? maskTelegramChat(profile?.telegramChatId || targets.allowedTelegramChats[0])
        : null,
      known_user: profile
        ? {
            username: profile.username,
            display_name: profile.displayName || formatDisplayName('', profile.username),
            present_user: Boolean(profile.presentUser),
          }
        : null,
    };
  }

  async function resolveTelnyxSender(targets) {
    if (targets.telnyxFrom) return { from: targets.telnyxFrom };
    if (targets.telnyxMessagingProfileId) {
      return { messaging_profile_id: targets.telnyxMessagingProfileId };
    }
    if (cachedTelnyxFrom) return { from: cachedTelnyxFrom };

    const endpoint = `https://${'api.telnyx.com'}/v2/phone_numbers?page[size]=20`;
    const res = await fetchImpl(endpoint, {
      headers: {
        Authorization: `Bearer ${targets.telnyxKey}`,
        Accept: 'application/json',
      },
    });
    if (!res.ok) {
      throw new Error(`SMS sender lookup failed (HTTP ${res.status})`);
    }
    const body = await res.json().catch(() => ({}));
    const items = Array.isArray(body?.data) ? body.data : [];
    const messagingItems = items.filter(
      (item) => normalizePhone(item?.phone_number || '') && item?.messaging_profile_id,
    );
    const ranked = [
      ...messagingItems.filter((item) => item?.phone_number_type === 'toll_free'),
      ...messagingItems.filter((item) => item?.phone_number_type !== 'toll_free'),
      ...items,
    ];
    const firstPhone = ranked
      .map((item) => normalizePhone(item?.phone_number || ''))
      .find(Boolean);
    if (!firstPhone) {
      throw new Error('No outbound SMS number is configured in Auth');
    }
    cachedTelnyxFrom = firstPhone;
    return { from: firstPhone };
  }

  async function sendEmailChallenge({ to, code, magicUrl, targets, appLabel = 'Present' }) {
    const endpoint = `https://${'api.smtp2go.com'}/v3/email/send`;
    const subject = `Your ${appLabel} sign-in code: ${code}`;
    const textBody = [
      `Your ${appLabel} sign-in & recovery code is: ${code}`,
      '',
      `One-tap magic link (valid for 10 minutes):`,
      magicUrl,
      '',
      'If you did not request this sign-in, you can ignore this message.',
    ].join('\n');
    const htmlBody = [
      '<div style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:480px;margin:0 auto;padding:24px;background:#0b1220;color:#f8fafc;border-radius:16px;border:1px solid #1e293b">',
      `<h2 style="margin:0 0 8px;font-size:20px;color:#f8fafc">${appLabel} Sign-In</h2>`,
      '<p style="margin:0 0 16px;color:#94a3b8;font-size:14px">Enter this 6-digit verification code or tap the magic link below (expires in 10 minutes):</p>',
      `<div style="font-size:32px;font-weight:700;letter-spacing:0.22em;padding:16px;text-align:center;background:#070d1a;border:1px solid #38bdf8;border-radius:12px;color:#f8fafc;margin-bottom:18px">${code}</div>`,
      `<a href="${magicUrl}" style="display:block;text-align:center;padding:12px 18px;background:#2563eb;color:#ffffff;text-decoration:none;border-radius:10px;font-weight:600;font-size:14px">Approve &amp; Open ${appLabel}</a>`,
      '</div>',
    ].join('');

    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        api_key: targets.smtp2goKey,
        to: [to],
        sender: targets.senderEmail,
        subject,
        text_body: textBody,
        html_body: htmlBody,
      }),
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok || payload?.data?.failed > 0) {
      throw new Error(payload?.data?.error || `Email delivery failed (HTTP ${res.status})`);
    }
  }

  async function sendSmsChallenge({ to, code, magicUrl, targets, appLabel = 'Present' }) {
    const senderFields = await resolveTelnyxSender(targets);
    const endpoint = `https://${'api.telnyx.com'}/v2/messages`;
    const text = `${appLabel} code: ${code}\nApprove & open: ${magicUrl}`;
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${targets.telnyxKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        ...senderFields,
        to,
        text,
      }),
    });
    if (!res.ok) {
      const payload = await res.json().catch(() => ({}));
      const detail = payload?.errors?.[0]?.detail || `HTTP ${res.status}`;
      throw new Error(`SMS delivery failed (${detail})`);
    }
  }

  async function sendTelegramChallenge({ chatId, code, magicUrl, targets, appLabel = 'Present', displayName = '' }) {
    const endpoint = `https://${'api.telegram.org'}/bot${targets.telegramBotToken}/sendMessage`;
    const greeting = displayName ? `Hi ${displayName} — ` : '';
    const text = `${greeting}${appLabel} sign-in code: ${code}\nApprove & open: ${magicUrl}`;
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        disable_web_page_preview: true,
      }),
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok || payload?.ok === false) {
      const detail = payload?.description || `HTTP ${res.status}`;
      throw new Error(`Telegram delivery failed (${detail})`);
    }
  }

  async function requestChallenge({
    channel = 'email',
    destination = '',
    username = '',
    pairToken = '',
    baseUrl,
    nextPath = '/',
    mobileTargetUrl = '',
    appName = '',
    gatewayMode = false,
    pendingRegistration = null,
  } = {}) {
    pruneExpired();
    const targets = resolveRecoveryTargets();
    const cleanNext = sanitizeNextPath(nextPath, '/');
    const origin = String(baseUrl || 'http://localhost:3000').replace(/\/+$/, '');
    const allowedOrigins = [...new Set([origin, ...targets.allowedOrigins])];

    let profile = null;
    if (pendingRegistration) {
      profile = pendingRegistration;
    } else if (username && username.trim()) {
      profile = resolveUserProfile(username, targets);
      if (!profile) {
        throw new Error(`Username "${normalizeUsername(username) || username.trim()}" is not registered yet`);
      }
    } else if (gatewayMode) {
      profile = resolveUserProfile('', targets);
    }

    const isPresentUser = profile ? Boolean(profile.presentUser) : false;
    const cleanAppLabel = typeof appName === 'string' && appName.trim()
      ? appName.trim().replace(/[\u0000-\u001f\u007f<>]/g, '').slice(0, 40)
      : (isPresentUser ? 'Present' : 'Total Recall');

    const defaultPhoneTarget = isPresentUser
      ? (profile?.defaultTargetUrl || targets.presentHomePath)
      : cleanNext;
    const resolvedMobileTarget = mobileTargetUrl && mobileTargetUrl.trim()
      ? resolveMutableTargetUrl(mobileTargetUrl, { allowedOrigins, fallback: defaultPhoneTarget })
      : (gatewayMode
          ? resolveMutableTargetUrl(defaultPhoneTarget, { allowedOrigins, fallback: cleanNext })
          : cleanNext);

    const requestedChannel = ['auto', 'sms', 'telegram', 'email'].includes(channel) ? channel : 'email';
    let resolvedChannel = requestedChannel === 'auto' ? 'sms' : requestedChannel;
    let fallbackFrom = null;
    let targetAddress = '';
    let telegramFallbackChat = profile?.telegramChatId || targets.allowedTelegramChats[0] || '';

    if (resolvedChannel === 'sms') {
      const candidatePhone = destination && destination.trim()
        ? normalizePhone(destination)
        : (profile?.phone || targets.allowedPhones[0] || '');

      if (!pendingRegistration && destination && destination.trim() && !targets.allowedPhones.includes(candidatePhone) && profile?.phone !== candidatePhone) {
        throw new Error('Phone number does not match an authorized operator phone');
      }

      const canAttemptSms = Boolean(targets.telnyxKey && candidatePhone);
      if (!canAttemptSms) {
        if ((requestedChannel === 'auto' || gatewayMode) && targets.telegramBotToken && telegramFallbackChat) {
          resolvedChannel = 'telegram';
          fallbackFrom = 'sms';
          targetAddress = telegramFallbackChat;
        } else {
          throw new Error('SMS sign-in is not configured in Auth secrets');
        }
      } else {
        targetAddress = candidatePhone;
      }
    } else if (resolvedChannel === 'telegram') {
      const candidateChat = destination && destination.trim()
        ? normalizeTelegramChatId(destination)
        : telegramFallbackChat;
      if (!targets.telegramBotToken || !candidateChat) {
        throw new Error('Telegram sign-in is not configured in Auth secrets');
      }
      if (!pendingRegistration && destination && destination.trim() && !targets.allowedTelegramChats.includes(candidateChat) && profile?.telegramChatId !== candidateChat) {
        throw new Error('Telegram chat does not match an authorized user');
      }
      targetAddress = candidateChat;
    } else {
      if (!targets.smtp2goKey || !targets.senderEmail || (!pendingRegistration && targets.allowedEmails.length === 0 && !profile?.email)) {
        throw new Error('Email sign-in is not configured in Auth secrets');
      }
      if (destination && destination.trim()) {
        const candidate = normalizeEmail(destination);
        if (!pendingRegistration && !targets.allowedEmails.includes(candidate) && profile?.email !== candidate) {
          throw new Error('Email address does not match an authorized operator email');
        }
        targetAddress = candidate;
      } else {
        targetAddress = profile?.email || targets.allowedEmails[0];
      }
    }

    const challengeId = crypto.randomUUID();
    const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
    const magicToken = crypto.randomBytes(24).toString('base64url');
    const magicQuery = new URLSearchParams({ token: magicToken });
    if (!gatewayMode) {
      magicQuery.set('next', cleanNext);
    }
    const magicUrl = `${origin}/auth/magic?${magicQuery.toString()}`;

    try {
      if (resolvedChannel === 'sms') {
        try {
          await sendSmsChallenge({ to: targetAddress, code, magicUrl, targets, appLabel: cleanAppLabel });
        } catch (smsErr) {
          if (targets.telegramBotToken && telegramFallbackChat) {
            logger?.warn?.('auth', `SMS delivery failed (${smsErr.message}); failing over to Telegram`);
            await sendTelegramChallenge({
              chatId: telegramFallbackChat,
              code,
              magicUrl,
              targets,
              appLabel: cleanAppLabel,
              displayName: profile?.displayName || '',
            });
            resolvedChannel = 'telegram';
            fallbackFrom = 'sms';
            targetAddress = telegramFallbackChat;
          } else {
            throw smsErr;
          }
        }
      } else if (resolvedChannel === 'telegram') {
        await sendTelegramChallenge({
          chatId: targetAddress,
          code,
          magicUrl,
          targets,
          appLabel: cleanAppLabel,
          displayName: profile?.displayName || '',
        });
      } else {
        await sendEmailChallenge({ to: targetAddress, code, magicUrl, targets, appLabel: cleanAppLabel });
      }
    } catch (err) {
      logger?.warn?.('auth', `Passwordless ${resolvedChannel} delivery failed: ${err.message}`);
      throw err;
    }

    challenges.set(challengeId, {
      id: challengeId,
      channel: resolvedChannel,
      fallbackFrom,
      destination: targetAddress,
      username: profile?.username || '',
      displayName: profile?.displayName || '',
      presentUser: isPresentUser,
      codeHash: sha256Hex(code),
      tokenHash: sha256Hex(magicToken),
      pairHash: typeof pairToken === 'string' && pairToken.length >= 32 ? sha256Hex(pairToken) : null,
      approved: false,
      nextPath: cleanNext,
      mobileTargetUrl: resolvedMobileTarget,
      gatewayMode: Boolean(gatewayMode),
      pendingRegistration: pendingRegistration || null,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
      attempts: 0,
    });

    const maskedDestination =
      resolvedChannel === 'sms'
        ? maskPhone(targetAddress)
        : resolvedChannel === 'telegram'
          ? maskTelegramChat(targetAddress)
          : maskEmail(targetAddress);

    return {
      ok: true,
      challengeId,
      channel: resolvedChannel,
      ...(fallbackFrom ? { fallbackFrom } : {}),
      ...(profile?.username ? { username: profile.username, displayName: profile.displayName } : {}),
      maskedDestination,
      mobileTargetUrl: resolvedMobileTarget,
      expiresInSeconds: Math.floor(CHALLENGE_TTL_MS / 1000),
    };
  }

  async function requestRegistration({
    username,
    displayName = '',
    phone = '',
    telegramChatId = '',
    email = '',
    presentUser = false,
    defaultTargetUrl = '',
    channel = 'auto',
    pairToken = '',
    baseUrl,
    nextPath = '/',
    mobileTargetUrl = '',
    appName = '',
  } = {}) {
    const cleanUsername = normalizeUsername(username);
    if (!cleanUsername) {
      throw new Error('Choose a valid username (2–31 lowercase letters, numbers, dots, or hyphens)');
    }
    const targets = resolveRecoveryTargets();
    if (resolveUserProfile(cleanUsername, targets)) {
      throw new Error(`Username "${cleanUsername}" is already taken`);
    }
    const cleanPhone = normalizePhone(phone);
    const cleanTelegram = normalizeTelegramChatId(telegramChatId);
    const cleanEmail = normalizeEmail(email);
    if (!cleanPhone && !cleanTelegram && !cleanEmail) {
      throw new Error('Provide a mobile phone number or Telegram chat ID to verify your new username');
    }

    const pendingRecord = {
      username: cleanUsername,
      displayName: formatDisplayName(displayName, cleanUsername),
      phone: cleanPhone,
      telegramChatId: cleanTelegram,
      email: cleanEmail,
      presentUser: Boolean(presentUser),
      defaultTargetUrl: typeof defaultTargetUrl === 'string' ? defaultTargetUrl.trim() : '',
      role: 'member',
    };

    const chosenChannel = channel !== 'auto'
      ? channel
      : cleanPhone
        ? 'sms'
        : cleanTelegram
          ? 'telegram'
          : 'email';
    const chosenDest = chosenChannel === 'sms'
      ? cleanPhone
      : chosenChannel === 'telegram'
        ? cleanTelegram
        : cleanEmail;

    return requestChallenge({
      channel: chosenChannel,
      destination: chosenDest,
      pairToken,
      baseUrl,
      nextPath,
      mobileTargetUrl,
      appName,
      gatewayMode: true,
      pendingRegistration: pendingRecord,
    });
  }

  function finalizeChallengeApproval(id, entry) {
    let savedUser = null;
    if (entry.pendingRegistration) {
      savedUser = saveRegisteredUser(entry.pendingRegistration);
      entry.username = savedUser.username;
      entry.displayName = savedUser.displayName;
      entry.presentUser = savedUser.presentUser;
      entry.pendingRegistration = null;
    }
    if (entry.pairHash) {
      entry.approved = true;
      entry.codeHash = '';
      entry.tokenHash = '';
      entry.expiresAt = Math.min(entry.expiresAt, Date.now() + APPROVED_CLAIM_TTL_MS);
    } else {
      challenges.delete(id);
    }
    return {
      ok: true,
      destination: entry.destination,
      channel: entry.channel,
      username: entry.username || '',
      displayName: entry.displayName || '',
      presentUser: Boolean(entry.presentUser),
      nextPath: entry.nextPath,
      mobileTargetUrl: entry.mobileTargetUrl || entry.nextPath,
      gatewayMode: Boolean(entry.gatewayMode),
      registered: Boolean(savedUser),
    };
  }

  function verifyCode({ challengeId, code } = {}) {
    pruneExpired();
    const cleanCode = String(code || '').trim().replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleanCode)) {
      return { ok: false, error: 'Enter a valid 6-digit verification code' };
    }
    const codeDigest = sha256Hex(cleanCode);

    if (challengeId && challenges.has(challengeId)) {
      const entry = challenges.get(challengeId);
      if (!entry.codeHash) return { ok: false, error: 'Invalid or expired verification code' };
      entry.attempts += 1;
      if (timingSafeHexEqual(entry.codeHash, codeDigest)) {
        return finalizeChallengeApproval(challengeId, entry);
      }
      if (entry.attempts >= MAX_VERIFY_ATTEMPTS) challenges.delete(challengeId);
      return { ok: false, error: 'Invalid or expired verification code' };
    }

    for (const [id, entry] of challenges.entries()) {
      if (!entry.codeHash) continue;
      entry.attempts += 1;
      if (timingSafeHexEqual(entry.codeHash, codeDigest)) {
        return finalizeChallengeApproval(id, entry);
      }
      if (entry.attempts >= MAX_VERIFY_ATTEMPTS) challenges.delete(id);
    }

    return { ok: false, error: 'Invalid or expired verification code' };
  }

  function verifyMagicToken(rawToken, { overrideTargetUrl = '' } = {}) {
    pruneExpired();
    if (typeof rawToken !== 'string' || rawToken.length < 16) {
      return { ok: false, error: 'Invalid or expired magic link' };
    }
    const tokenDigest = sha256Hex(rawToken.trim());
    for (const [id, entry] of challenges.entries()) {
      if (!entry.tokenHash) continue;
      if (timingSafeHexEqual(entry.tokenHash, tokenDigest)) {
        const result = finalizeChallengeApproval(id, entry);
        if (overrideTargetUrl) {
          const targets = resolveRecoveryTargets();
          result.mobileTargetUrl = resolveMutableTargetUrl(overrideTargetUrl, {
            allowedOrigins: targets.allowedOrigins,
            fallback: result.mobileTargetUrl || '/',
          });
        }
        return result;
      }
    }
    return { ok: false, error: 'Invalid or expired magic link' };
  }

  function claimPair(pairToken) {
    pruneExpired();
    if (typeof pairToken !== 'string' || pairToken.length < 32) {
      return { ok: true, status: 'waiting' };
    }
    const pairDigest = sha256Hex(pairToken);
    for (const [id, entry] of challenges.entries()) {
      if (entry.approved && entry.pairHash && timingSafeHexEqual(entry.pairHash, pairDigest)) {
        challenges.delete(id);
        return {
          ok: true,
          status: 'approved',
          channel: entry.channel,
          username: entry.username || '',
          displayName: entry.displayName || '',
          presentUser: Boolean(entry.presentUser),
          nextPath: entry.nextPath || '/',
        };
      }
    }
    return { ok: true, status: 'waiting' };
  }

  return {
    status,
    gatewayStatus,
    resolveUserProfile,
    saveRegisteredUser,
    requestChallenge,
    requestRegistration,
    verifyCode,
    verifyMagicToken,
    claimPair,
  };
}
