/**
 * Auth capability brick: cross-domain single-use SSO handoff tickets,
 * stateless signed handoff assertions, passwordless username + SMS/Telegram
 * magic-link challenges, and WebAuthn Level 3 Relying Party challenge stores.
 *
 * Host-free. All secrets, allowlists, and clocks are passed explicitly.
 */
import crypto from "node:crypto";

function normalizeOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    if (parsed.username || parsed.password) return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function sanitizeRelativePath(raw, fallback = "/") {
  if (typeof raw !== "string" || !raw.startsWith("/") || raw.startsWith("//")) return fallback;
  return raw;
}

function sha256Hex(raw) {
  return crypto.createHash("sha256").update(String(raw || "")).digest("hex");
}

function signToken(prefix, payloadObj, secret) {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("Signing secret must be at least 16 characters");
  }
  const encoded = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(`${prefix}.${encoded}`).digest("base64url");
  return `${prefix}.${encoded}.${sig}`;
}

function verifyToken(prefix, token, secret) {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("Signing secret must be at least 16 characters");
  }
  if (typeof token !== "string" || !token.startsWith(`${prefix}.`)) {
    return { ok: false, error: "malformed_token" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, error: "malformed_token" };
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`${prefix}.${parts[1]}`)
    .digest("base64url");
  const a = Buffer.from(parts[2], "utf8");
  const b = Buffer.from(expectedSig, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, error: "signature_mismatch" };
  }
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return { ok: true, claims };
  } catch {
    return { ok: false, error: "invalid_payload" };
  }
}

/**
 * In-process cross-domain `/auth/handoff/consume` single-use ticket broker.
 */
export function createHandoffBroker({
  allowedOrigins = [],
  ticketTtlMs = 120_000,
  sessionTtlMs = 7 * 24 * 60 * 60 * 1000,
  now = () => Date.now(),
} = {}) {
  const allowlist = new Set(allowedOrigins.map(normalizeOrigin).filter(Boolean));
  const ticketsByHash = new Map();

  return {
    issueHandoffTicket({
      username,
      displayName = "",
      targetOrigin,
      consumePath = "/auth/handoff/consume",
      nextPath = "/",
    } = {}) {
      if (typeof username !== "string" || !username.trim()) {
        throw new Error("username is required");
      }
      const normTarget = normalizeOrigin(targetOrigin);
      if (!normTarget || !allowlist.has(normTarget)) {
        throw new Error("Target origin is not enrolled in allowedOrigins");
      }
      const rawTicket = crypto.randomBytes(32).toString("hex");
      const hash = sha256Hex(rawTicket);
      const nowMs = now();
      const safeNext = sanitizeRelativePath(nextPath, "/");
      const safeConsume = sanitizeRelativePath(consumePath, "/auth/handoff/consume");
      ticketsByHash.set(hash, {
        username: username.trim(),
        displayName: String(displayName || "").trim(),
        targetOrigin: normTarget,
        nextPath: safeNext,
        expiresAtMs: nowMs + ticketTtlMs,
      });
      const url = new URL(safeConsume, normTarget);
      url.searchParams.set("ticket", rawTicket);
      if (safeNext !== "/") url.searchParams.set("next", safeNext);
      return {
        ok: true,
        ticket: rawTicket,
        targetOrigin: normTarget,
        nextPath: safeNext,
        handoffUrl: url.toString(),
        expiresAt: new Date(nowMs + ticketTtlMs).toISOString(),
      };
    },
    redeemHandoffTicket({ ticket, expectedOrigin } = {}) {
      if (typeof ticket !== "string" || !/^[0-9a-f]{64}$/i.test(ticket.trim())) {
        return { ok: false, error: "invalid_ticket" };
      }
      const normExpected = normalizeOrigin(expectedOrigin);
      const hash = sha256Hex(ticket.trim().toLowerCase());
      const record = ticketsByHash.get(hash);
      ticketsByHash.delete(hash);
      const nowMs = now();
      if (!record || record.expiresAtMs <= nowMs) {
        return { ok: false, error: "expired_or_consumed" };
      }
      if (!normExpected || record.targetOrigin !== normExpected) {
        return { ok: false, error: "origin_mismatch" };
      }
      return {
        ok: true,
        sessionId: `hses_${crypto.randomBytes(12).toString("hex")}`,
        username: record.username,
        displayName: record.displayName,
        targetOrigin: record.targetOrigin,
        nextPath: record.nextPath,
        expiresAt: new Date(nowMs + sessionTtlMs).toISOString(),
      };
    },
  };
}

/**
 * Stateless signed cross-service SSO handoff assertion with nonce replay tracking.
 */
export function signHandoffAssertion({
  secret,
  username,
  displayName = "",
  email = "",
  targetOrigin,
  nextPath = "/",
  ttlSeconds = 60,
  nowMs = Date.now(),
} = {}) {
  if (typeof username !== "string" || !username.trim()) throw new Error("username is required");
  const normOrigin = normalizeOrigin(targetOrigin);
  if (!normOrigin) throw new Error("Valid http/https targetOrigin is required");
  const nonce = crypto.randomBytes(16).toString("hex");
  const exp = nowMs + Math.max(10, Math.min(300, Number(ttlSeconds) || 60)) * 1000;
  const safeNext = sanitizeRelativePath(nextPath, "/");
  const token = signToken(
    "hnd1",
    { u: username.trim(), d: displayName, m: email, o: normOrigin, p: safeNext, n: nonce, exp },
    secret
  );
  const url = new URL("/auth/handoff/consume", normOrigin);
  url.searchParams.set("ticket", token);
  if (safeNext !== "/") url.searchParams.set("next", safeNext);
  return { token, nonce, handoffUrl: url.toString(), expiresAtMs: exp };
}

export function verifyHandoffAssertion({
  token,
  secret,
  expectedOrigin,
  consumedNonces = null,
  nowMs = Date.now(),
} = {}) {
  const normExpected = normalizeOrigin(expectedOrigin);
  if (!normExpected) return { ok: false, error: "invalid_expected_origin" };
  const verified = verifyToken("hnd1", token, secret);
  if (!verified.ok) return verified;
  const { u, d, m, o, p, n, exp } = verified.claims;
  if (o !== normExpected) return { ok: false, error: "origin_mismatch" };
  if (!Number.isFinite(exp) || exp <= nowMs) return { ok: false, error: "expired" };
  if (consumedNonces instanceof Set) {
    if (consumedNonces.has(n)) return { ok: false, error: "replayed_nonce" };
    consumedNonces.add(n);
  }
  return {
    ok: true,
    username: u,
    displayName: d || "",
    email: m || "",
    targetOrigin: o,
    nextPath: sanitizeRelativePath(p, "/"),
    nonce: n,
  };
}

/**
 * Passwordless Trusted-Gateway username + SMS/Telegram magic-link challenge tokens.
 */
export function issueMagicLinkChallenge({
  secret,
  username,
  channel = "sms",
  destination,
  loginOrigin,
  nextPath = "/",
  ttlSeconds = 600,
  nowMs = Date.now(),
} = {}) {
  if (typeof username !== "string" || !username.trim()) throw new Error("username is required");
  if (!["sms", "telegram"].includes(channel)) throw new Error("channel must be sms or telegram");
  if (typeof destination !== "string" || !destination.trim()) {
    throw new Error("destination is required");
  }
  const normOrigin = normalizeOrigin(loginOrigin);
  if (!normOrigin) throw new Error("Valid loginOrigin is required");
  const nonce = crypto.randomBytes(16).toString("hex");
  const exp = nowMs + Math.max(30, Math.min(1800, Number(ttlSeconds) || 600)) * 1000;
  const safeNext = sanitizeRelativePath(nextPath, "/");
  const token = signToken(
    "mlnk1",
    { u: username.trim(), c: channel, dst: destination.trim(), o: normOrigin, p: safeNext, n: nonce, exp },
    secret
  );
  const magicUrl = new URL("/api/auth/magic/verify", normOrigin);
  magicUrl.searchParams.set("token", token);
  return { token, nonce, channel, magicUrl: magicUrl.toString(), expiresAtMs: exp };
}

export function verifyMagicLinkChallenge({
  token,
  secret,
  expectedOrigin,
  consumedNonces = null,
  nowMs = Date.now(),
} = {}) {
  const normExpected = normalizeOrigin(expectedOrigin);
  if (!normExpected) return { ok: false, error: "invalid_expected_origin" };
  const verified = verifyToken("mlnk1", token, secret);
  if (!verified.ok) return verified;
  const { u, c, dst, o, p, n, exp } = verified.claims;
  if (o !== normExpected) return { ok: false, error: "origin_mismatch" };
  if (!Number.isFinite(exp) || exp <= nowMs) return { ok: false, error: "expired" };
  if (consumedNonces instanceof Set) {
    if (consumedNonces.has(n)) return { ok: false, error: "replayed_nonce" };
    consumedNonces.add(n);
  }
  return {
    ok: true,
    username: u,
    channel: c,
    destination: dst,
    nextPath: sanitizeRelativePath(p, "/"),
    nonce: n,
  };
}

/**
 * WebAuthn Level 3 Relying Party single-use challenge issuer and origin/RP verifier.
 */
export function createWebAuthnChallengeStore({
  rpId,
  rpName,
  expectedOrigin,
  ttlMs = 300_000,
  now = () => Date.now(),
} = {}) {
  if (typeof rpId !== "string" || !rpId.trim()) throw new Error("rpId is required");
  if (typeof rpName !== "string" || !rpName.trim()) throw new Error("rpName is required");
  const normOrigin = normalizeOrigin(expectedOrigin);
  if (!normOrigin) throw new Error("Valid expectedOrigin is required");
  const pending = new Map();

  return {
    beginChallenge({ username, ceremony = "authentication" } = {}) {
      if (typeof username !== "string" || !username.trim()) throw new Error("username is required");
      const challenge = crypto.randomBytes(32).toString("base64url");
      pending.set(challenge, {
        username: username.trim(),
        ceremony,
        expiresAtMs: now() + ttlMs,
      });
      return { challenge, rpId, rpName, expectedOrigin: normOrigin, timeout: ttlMs };
    },
    consumeChallenge({ challenge, clientOrigin, clientRpId } = {}) {
      const record = pending.get(challenge);
      pending.delete(challenge);
      if (!record || record.expiresAtMs <= now()) {
        return { ok: false, error: "expired_or_missing_challenge" };
      }
      if (normalizeOrigin(clientOrigin) !== normOrigin) {
        return { ok: false, error: "origin_mismatch" };
      }
      if (clientRpId !== rpId) {
        return { ok: false, error: "rp_id_mismatch" };
      }
      return { ok: true, username: record.username, ceremony: record.ceremony };
    },
  };
}
