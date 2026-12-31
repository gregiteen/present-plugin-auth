import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
test('owner qualification launches two real isolated native HTTP server processes and denies replay',()=>{
 const script=fileURLToPath(new URL('../scripts/use-only-qualification.mjs',import.meta.url));
 const env={PATH:process.env.PATH,...(process.env.TR_PACKAGE_ROOT?{TR_PACKAGE_ROOT:process.env.TR_PACKAGE_ROOT}:{}),TR_SECRETS_NO_KEYCHAIN:'1'};
 const p=spawnSync(process.execPath,[script],{env,encoding:'utf8',timeout:60000,maxBuffer:65536});
 assert.equal(p.status,0);const r=JSON.parse(p.stdout);
 assert.equal(r.ok,true);assert.equal(r.mode,'synthetic-native-http');assert.equal(r.liveProviderExecuted,false);assert.equal(r.liveCredentialEnrollment,false);assert.equal(Object.keys(r.checks).length,10);assert.ok(Object.values(r.checks).every(Boolean));
});
