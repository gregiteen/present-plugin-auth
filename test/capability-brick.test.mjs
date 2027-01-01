import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  createHandoffBroker,
  createWebAuthnChallengeStore,
  issueMagicLinkChallenge,
  signHandoffAssertion,
  verifyHandoffAssertion,
  verifyMagicLinkChallenge,
} from "../capability/index.mjs";

test("official npm release inventory includes the declared capability entry", () => {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const manifest = JSON.parse(readFileSync(new URL("../plugin.json", import.meta.url), "utf8"));
  const result = spawnSync("npm", ["pack", "--dry-run", "--ignore-scripts", "--offline", "--json"], {
    cwd: root, encoding: "utf8", timeout: 30_000,
  });
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  const pack = Array.isArray(report) ? report[0] : (report[pkg.name] || report);
  assert.equal(pack.name, pkg.name);
  assert.equal(pack.version, pkg.version);
  assert.ok(Array.isArray(pack.files));
  assert.equal(manifest.capability.entry, "capability/index.mjs");
  const capability = pack.files.filter(file => file.path.startsWith("capability/"));
  assert.deepEqual(capability.map(file => file.path), [manifest.capability.entry]);
});

test("signHandoffAssertion and verifyHandoffAssertion enforce origin binding and single-use replay rejection", () => {
  const secret = "handoff-shared-secret-key-32-chars";
  const nonces = new Set();
  const t0 = 1_798_500_000_000;

  const issued = signHandoffAssertion({
    secret,
    username: "me",
    displayName: "Operator",
    targetOrigin: "https://app.bandmgr.live",
    nextPath: "/dashboard",
    nowMs: t0,
  });

  const first = verifyHandoffAssertion({
    token: issued.token,
    secret,
    expectedOrigin: "https://app.bandmgr.live",
    consumedNonces: nonces,
    nowMs: t0 + 5_000,
  });
  assert.equal(first.ok, true);
  assert.equal(first.username, "me");
  assert.equal(first.nextPath, "/dashboard");

  // Negative control 1: replay rejected
  const replay = verifyHandoffAssertion({
    token: issued.token,
    secret,
    expectedOrigin: "https://app.bandmgr.live",
    consumedNonces: nonces,
    nowMs: t0 + 6_000,
  });
  assert.equal(replay.ok, false);
  assert.equal(replay.error, "replayed_nonce");

  // Negative control 2: wrong target origin rejected
  const wrongOrigin = verifyHandoffAssertion({
    token: issued.token,
    secret,
    expectedOrigin: "https://other.bandmgr.live",
    nowMs: t0 + 5_000,
  });
  assert.equal(wrongOrigin.ok, false);
  assert.equal(wrongOrigin.error, "origin_mismatch");
});

test("magic-link challenge and WebAuthn challenge store enforce single-use verification", () => {
  const secret = "magic-link-secret-key-32-characters";
  const nonces = new Set();
  const challenge = issueMagicLinkChallenge({
    secret,
    username: "me",
    channel: "sms",
    destination: "+13035550199",
    loginOrigin: "https://app.bandmgr.live",
    nextPath: "/setup/walkthrough",
  });
  assert.equal(
    verifyMagicLinkChallenge({
      token: challenge.token,
      secret,
      expectedOrigin: "https://app.bandmgr.live",
      consumedNonces: nonces,
    }).ok,
    true
  );
  assert.equal(
    verifyMagicLinkChallenge({
      token: challenge.token,
      secret,
      expectedOrigin: "https://app.bandmgr.live",
      consumedNonces: nonces,
    }).ok,
    false
  );

  const webauthn = createWebAuthnChallengeStore({
    rpId: "bandmgr.live",
    rpName: "bandmgr",
    expectedOrigin: "https://app.bandmgr.live",
  });
  const begun = webauthn.beginChallenge({ username: "me" });
  assert.equal(
    webauthn.consumeChallenge({
      challenge: begun.challenge,
      clientOrigin: "https://app.bandmgr.live",
      clientRpId: "bandmgr.live",
    }).ok,
    true
  );
  assert.equal(
    webauthn.consumeChallenge({
      challenge: begun.challenge,
      clientOrigin: "https://app.bandmgr.live",
      clientRpId: "bandmgr.live",
    }).ok,
    false
  );

  const broker = createHandoffBroker({ allowedOrigins: ["https://app.bandmgr.live"] });
  const ticket = broker.issueHandoffTicket({ username: "me", targetOrigin: "https://app.bandmgr.live" });
  assert.equal(broker.redeemHandoffTicket({ ticket: ticket.ticket, expectedOrigin: "https://app.bandmgr.live" }).ok, true);
  assert.equal(broker.redeemHandoffTicket({ ticket: ticket.ticket, expectedOrigin: "https://app.bandmgr.live" }).ok, false);
});
