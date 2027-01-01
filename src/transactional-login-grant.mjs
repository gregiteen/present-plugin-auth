/**
 * Unmounted Auth-owner verification foundation for Text's transactional-login
 * receipt store. This module does not create credentials, grant access, enroll
 * hosts, issue challenges, send messages, settle budgets or mount an HTTP route.
 * All input adapters belong to a separately qualified independent owner host.
 */
import { createHash, createPublicKey, verify } from 'node:crypto';

const OPERATION = 'text.transactional-login.request';
const AUDIENCE = 'text.transactional-login';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const SLUG = /^[a-z][a-z0-9-]{1,63}$/;
const PERMISSIONS = ['text:login:reserve', 'text:login:status', 'text:login:dispatch', 'text:login:outcome'];
const FIELDS = ['version', 'operation', 'audience', 'tenantId', 'appId', 'appOrigin', 'principalId',
  'permission', 'requestId', 'challengeId', 'recipientBindingId', 'senderBindingId', 'consentBindingId',
  'reservationId', 'purpose', 'issuedAt', 'expiresAt'];
const idFields = ['requestId', 'challengeId', 'recipientBindingId', 'senderBindingId', 'consentBindingId', 'reservationId'];
const exact = (object, keys) => object && Object.getPrototypeOf(object) === Object.prototype &&
  Object.keys(object).length === keys.length && keys.every(key => Object.hasOwn(object, key));
const uuid = value => typeof value === 'string' && UUID.test(value);
const slug = value => typeof value === 'string' && SLUG.test(value);
const sha = value => createHash('sha256').update(value).digest('hex');
const fail = code => Object.assign(new Error(code), { code });
const assert = (condition, code) => { if (!condition) throw fail(code); };
function httpsOrigin(value) {
  if (typeof value !== 'string') return false;
  try { const u = new URL(value); return u.protocol === 'https:' && u.origin === value && !u.username && !u.password; }
  catch { return false; }
}

/** Fixed field order and domain separation; no generic signer is included. */
export function transactionalLoginGrantBytes(input) {
  assert(exact(input, FIELDS) && input.version === 1 && input.operation === OPERATION &&
    input.audience === AUDIENCE && [input.tenantId, input.appId, input.principalId].every(slug) &&
    httpsOrigin(input.appOrigin) && PERMISSIONS.includes(input.permission) &&
    idFields.every(key => uuid(input[key])) && input.purpose === 'login' &&
    Number.isSafeInteger(input.issuedAt) && Number.isSafeInteger(input.expiresAt) &&
    input.expiresAt > input.issuedAt && input.expiresAt - input.issuedAt <= 120000,
    'invalid_descriptor');
  return Buffer.from('present.auth.transactional-login-grant.v1\n' +
    JSON.stringify(Object.fromEntries(FIELDS.map(key => [key, input[key]]))));
}

/**
 * Returns the strictly metadata-only verifier interface required by the Text
 * host-only store. There are no enrollment or grant-generation methods.
 * readGrant reads a durable, actively enrolled and revocable signed grant.
 * verifyServiceSession resolves an opaque authenticated session, not caller-
 * supplied identity, bearer or reflected principal. Challenge/consent, sender,
 * and app-funded budget are independently read back from their owner stores.
 */
export function createTransactionalLoginGrantVerifier({
  ownerPublicKey, ownerPin, tenantId, appId, appOrigin, appPrincipalId, transportPrincipalId,
  maxCostMicros, verifyServiceSession, readGrant, readChallenge, readSender, readBudgetReservation,
  clock = Date.now,
} = {}) {
  assert([tenantId, appId, appPrincipalId, transportPrincipalId].every(slug) &&
    appPrincipalId !== transportPrincipalId && httpsOrigin(appOrigin) &&
    Number.isSafeInteger(maxCostMicros) && maxCostMicros > 0 &&
    [verifyServiceSession, readGrant, readChallenge, readSender, readBudgetReservation, clock]
      .every(value => typeof value === 'function'), 'trusted_host_required');
  let pinnedKey;
  try {
    pinnedKey = ownerPublicKey?.type === 'public' ? ownerPublicKey : createPublicKey(ownerPublicKey);
    assert(pinnedKey.asymmetricKeyType === 'ed25519' && ownerPin ===
      'sha256:' + sha(pinnedKey.export({ format: 'der', type: 'spki' })), 'owner_pin_denied');
  } catch { throw fail('owner_pin_denied'); }

  function principal(permission) {
    return ['text:login:dispatch', 'text:login:outcome'].includes(permission) ? transportPrincipalId : appPrincipalId;
  }
  function live(descriptor) {
    const now = clock();
    return Number.isSafeInteger(now) && descriptor.issuedAt <= now && descriptor.expiresAt > now;
  }
  const bound = (object, descriptor, fields) =>
    fields.every(key => object?.[key] === descriptor[key]);
  const common = ['tenantId', 'appId', 'requestId', 'challengeId'];
  const scopeFields = [...common, 'principalId', 'permission'];
  function signed(record, context) {
    if (!record || record.active !== true || record.revoked !== false ||
        !exact(record, ['active', 'revoked', 'descriptor', 'signature']) ||
        typeof record.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(record.signature)) return null;
    const d = record.descriptor;
    const bytes = transactionalLoginGrantBytes(d);
    if (!bound(d, context, scopeFields) || d.appOrigin !== appOrigin || !live(d) ||
        !verify(null, bytes, pinnedKey, Buffer.from(record.signature, 'base64'))) return null;
    return d;
  }

  return Object.freeze({
    async verifyGrant(session, context) {
      // All outward failures are deliberately indistinguishable and contain no
      // provider payload, private challenge material, caller bearer or secret.
      try {
        if (!session || typeof session !== 'object' ||
            !exact(context, scopeFields) || context.tenantId !== tenantId || context.appId !== appId ||
            !uuid(context.requestId) || !uuid(context.challengeId) ||
            !PERMISSIONS.includes(context.permission) || context.principalId !== principal(context.permission)) return null;
        const verified = await verifyServiceSession(session);
        if (verified?.verified !== true || verified.kind !== 'service' || verified.enrolled !== true ||
            verified.revoked !== false || verified.principalId !== context.principalId ||
            verified.tenantId !== tenantId || verified.appId !== appId ||
            verified.origin !== appOrigin || !Number.isSafeInteger(verified.expiresAt) ||
            verified.expiresAt <= clock()) return null;
        const d = signed(await readGrant(Object.freeze({ ...context })), context);
        if (!d || d.expiresAt > verified.expiresAt) return null;
        const { tenantId: tenant, appId: application, requestId, challengeId, recipientBindingId,
          senderBindingId, consentBindingId, reservationId } = d;
        const binding = Object.freeze({ tenantId: tenant, appId: application, requestId, challengeId,
          recipientBindingId, senderBindingId, consentBindingId, reservationId });
        const [challenge, sender, budget] = await Promise.all([
          readChallenge(binding), readSender(binding), readBudgetReservation(binding),
        ]);
        if (!bound(challenge, d, [...common, 'recipientBindingId', 'consentBindingId']) ||
            challenge?.purpose !== 'login' || challenge.consented !== true ||
            challenge.revoked !== false || challenge.active !== true ||
            !Number.isSafeInteger(challenge.expiresAt) || challenge.expiresAt < d.expiresAt ||
            !bound(sender, d, ['tenantId', 'appId', 'senderBindingId']) ||
            sender.active !== true || sender.qualified !== true || sender.exclusive !== true ||
            sender.purpose !== 'login' ||
            !bound(budget, d, [...common, 'reservationId']) || budget.appFunded !== true || budget.currency !== 'USD' || budget.operation !== OPERATION ||
            budget.active !== true || budget.revoked !== false || !Number.isSafeInteger(budget.costMicros) ||
            budget.costMicros <= 0 || budget.costMicros > maxCostMicros ||
            !Number.isSafeInteger(budget.expiresAt) || budget.expiresAt < d.expiresAt) return null;
        const sendPhase = ['text:login:reserve', 'text:login:dispatch'].includes(context.permission);
        if (sendPhase ? budget.state !== 'reserved' :
            !['reserved', 'consumed', 'settled'].includes(budget.state)) return null;
        // The reference verifies a reservation exists and is bound. It does not
        // debit or reserve funds; that owner effect remains external.
        const current = signed(await readGrant(Object.freeze({ ...context })), context);
        const currentSession = await verifyServiceSession(session);
        if (!current || !transactionalLoginGrantBytes(current).equals(transactionalLoginGrantBytes(d)) ||
            !live(d) || currentSession?.verified !== true || currentSession.kind !== 'service' ||
            currentSession.enrolled !== true || currentSession.revoked !== false ||
            !bound(currentSession, verified, ['principalId', 'tenantId', 'appId', 'origin']) ||
            !Number.isSafeInteger(currentSession.expiresAt) || currentSession.expiresAt < d.expiresAt ||
            currentSession.expiresAt <= clock()) return null;
        // Exact output shape expected by Text grant() in native host receipt
        // foundation. Sender and consent identifiers remain inside Auth.
        return Object.freeze({ principalKind: 'service', principalId: d.principalId,
          tenantId, appId, audience: AUDIENCE, permission: d.permission, requestId, challengeId,
          recipientBindingId, reservationId, purpose: 'login', expiresAt: d.expiresAt, consented: true });
      } catch { return null; }
    },
  });
}
