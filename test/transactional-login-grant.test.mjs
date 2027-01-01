import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createTransactionalLoginGrantVerifier, transactionalLoginGrantBytes } from '../src/transactional-login-grant.mjs';

function fixture(permission = 'text:login:reserve') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const now = Date.now();
  const appPrincipalId = 'fixture-app-service', transportPrincipalId = 'fixture-text-service';
  const principalId = ['text:login:dispatch', 'text:login:outcome'].includes(permission) ? transportPrincipalId : appPrincipalId;
  const d = { version: 1, operation: 'text.transactional-login.request', audience: 'text.transactional-login',
    tenantId: 'fixture-tenant', appId: 'fixture-app', appOrigin: 'https://fixture.example',
    principalId, permission, requestId: crypto.randomUUID(), challengeId: crypto.randomUUID(),
    recipientBindingId: crypto.randomUUID(), senderBindingId: crypto.randomUUID(),
    consentBindingId: crypto.randomUUID(), reservationId: crypto.randomUUID(),
    purpose: 'login', issuedAt: now, expiresAt: now + 60000 };
  const context = Object.fromEntries(['tenantId', 'appId', 'requestId', 'challengeId', 'principalId', 'permission'].map(k => [k, d[k]]));
  const session = {};
  const state = {
    principal: { verified: true, kind: 'service', enrolled: true, revoked: false, principalId,
      tenantId: d.tenantId, appId: d.appId, origin: d.appOrigin, expiresAt: now + 90000 },
    challenge: { ...d, active: true, revoked: false, consented: true },
    sender: { ...d, active: true, qualified: true, exclusive: true },
    budget: { ...d, appFunded: true, active: true, revoked: false, costMicros: 20000, currency: 'USD', state: 'reserved' },
    active: true, revoked: false, descriptor: d,
  };
  function signed(descriptor = d) {
    return { active: state.active, revoked: state.revoked, descriptor,
      signature: crypto.sign(null, transactionalLoginGrantBytes(descriptor), privateKey).toString('base64') };
  }
  const options = { ownerPublicKey: publicKey,
    ownerPin: 'sha256:' + crypto.createHash('sha256').update(publicKey.export({ format: 'der', type: 'spki' })).digest('hex'),
    tenantId: d.tenantId, appId: d.appId, appOrigin: d.appOrigin, appPrincipalId, transportPrincipalId,
    maxCostMicros: 30000, clock: () => now,
    verifyServiceSession: proof => proof === session ? state.principal : null,
    readGrant: () => signed(state.descriptor), readChallenge: () => state.challenge,
    readSender: () => state.sender, readBudgetReservation: () => state.budget,
  };
  return { d, context, session, state, signed, now, options, verifier: createTransactionalLoginGrantVerifier(options) };
}
test('signed exact grant produces only the metadata contract expected by Text store', async () => {
  const f = fixture();
  const result = await f.verifier.verifyGrant(f.session, f.context);
  assert.deepEqual(result, { principalKind: 'service', principalId: f.d.principalId,
    tenantId: f.d.tenantId, appId: f.d.appId, audience: f.d.audience, permission: f.d.permission,
    requestId: f.d.requestId, challengeId: f.d.challengeId,
    recipientBindingId: f.d.recipientBindingId, reservationId: f.d.reservationId,
    purpose: 'login', expiresAt: f.d.expiresAt, consented: true });
  assert.ok(!JSON.stringify(result).includes(f.d.senderBindingId));
  assert.ok(!JSON.stringify(result).includes(f.d.consentBindingId));
  assert.equal(await f.verifier.verifyGrant({}, f.context), null);
  assert.equal(await f.verifier.verifyGrant(f.session, { ...f.context, text: 'fixture-private' }), null);
  assert.throws(() => transactionalLoginGrantBytes({ ...f.d, recipient: '+12025550124' }), { code: 'invalid_descriptor' });
});
test('pinning, request and scoped identity reject forged or swapped grants', async () => {
  const f = fixture();
  assert.throws(() => createTransactionalLoginGrantVerifier({ ...f.options, ownerPin: 'sha256:' + '0'.repeat(64) }), { code: 'owner_pin_denied' });
  assert.throws(() => createTransactionalLoginGrantVerifier({ ...f.options, transportPrincipalId: f.options.appPrincipalId }), { code: 'trusted_host_required' });
  for (const context of [
    { tenantId: 'foreign-tenant' }, { appId: 'foreign-app' }, { requestId: crypto.randomUUID() },
    { challengeId: crypto.randomUUID() }, { permission: 'text:login:dispatch' }, { principalId: 'foreign-service' },
  ]) assert.equal(await f.verifier.verifyGrant(f.session, { ...f.context, ...context }), null);
  const tampered = createTransactionalLoginGrantVerifier({ ...f.options,
    readGrant: () => ({ ...f.signed(), descriptor: { ...f.d, recipientBindingId: crypto.randomUUID() } }) });
  assert.equal(await tampered.verifyGrant(f.session, f.context), null);
  f.state.principal.kind = 'agent';
  assert.equal(await f.verifier.verifyGrant(f.session, f.context), null);
});
test('no application dispatch authority and no sending when consent, carrier or budget is invalid', async () => {
  const f = fixture('text:login:dispatch');
  assert.ok(await f.verifier.verifyGrant(f.session, f.context));
  f.state.principal.principalId = f.options.appPrincipalId;
  assert.equal(await f.verifier.verifyGrant(f.session, f.context), null);
  f.state.principal.principalId = f.d.principalId;
  for (const [object, field, bad] of [
    ['challenge', 'consented', false], ['challenge', 'recipientBindingId', crypto.randomUUID()],
    ['challenge', 'expiresAt', f.now], ['sender', 'qualified', false], ['sender', 'exclusive', false],
    ['sender', 'senderBindingId', crypto.randomUUID()], ['budget', 'costMicros', 30001],
    ['budget', 'currency', 'EUR'], ['budget', 'appFunded', false], ['budget', 'state', 'consumed'],
    ['budget', 'reservationId', crypto.randomUUID()], ['budget', 'challengeId', crypto.randomUUID()],
  ]) {
    const v = f.state[object][field]; f.state[object][field] = bad;
    assert.equal(await f.verifier.verifyGrant(f.session, f.context), null); f.state[object][field] = v;
  }
});
test('revocation, expiry, durable lookup failure and changed grant after dependency reads fail closed', async () => {
  const f = fixture();
  f.state.revoked = true; assert.equal(await f.verifier.verifyGrant(f.session, f.context), null);
  f.state.revoked = false;
  const expired = createTransactionalLoginGrantVerifier({ ...f.options, clock: () => f.now + 70000 });
  assert.equal(await expired.verifyGrant(f.session, f.context), null);
  const unavailable = createTransactionalLoginGrantVerifier({ ...f.options, readBudgetReservation: () => { throw Error('fixture-private'); } });
  assert.equal(await unavailable.verifyGrant(f.session, f.context), null);
  let reads = 0;
  const changed = createTransactionalLoginGrantVerifier({ ...f.options,
    readGrant: () => ++reads === 1 ? f.signed() : f.signed({ ...f.d, senderBindingId: crypto.randomUUID() }) });
  assert.equal(await changed.verifyGrant(f.session, f.context), null);
  const revokedDuringLookup = createTransactionalLoginGrantVerifier({ ...f.options,
    readChallenge: () => { f.state.principal.revoked = true; return f.state.challenge; } });
  assert.equal(await revokedDuringLookup.verifyGrant(f.session, f.context), null);
});
