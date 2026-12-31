import {describe,it,expect} from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {generateKeyPairSync,sign,createHash,randomBytes,randomUUID} from 'node:crypto';
import express from 'express';
import {createNativeUseOnlyService,createUseOnlyMasterKeyProvider,useOnlyApprovalBytes} from '../src/use-only-service.mjs';
import {createUseOnlyRouter} from '../src/routes/use-only.mjs';
import {createServerAuth} from '../src/server-auth.mjs';
import {createKeyStore} from '../src/access-keys.mjs';
import {getSecret,listSecretsMeta} from '../src/secrets-store.mjs';
const ORIGIN='https://api.github.com',OP='github.rate-limit', synthetic='synthetic-fixture-only-not-real';
async function fixture(fn){
 const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'auth-native-service-')));
 const brainDir=path.join(root,'brain'),custodyDir=path.join(root,'custody'),keyDir=path.join(root,'key');
 for(const d of [brainDir,custodyDir,keyDir])fs.mkdirSync(d,{mode:0o700});
 fs.mkdirSync(path.join(brainDir,'config'),{mode:0o700});
 fs.writeFileSync(path.join(keyDir,'use-only-master.key'),randomBytes(32),{mode:0o600});
 const issuer=generateKeyPairSync('ed25519'),ownerPin='sha256:'+createHash('sha256').update(issuer.publicKey.export({format:'der',type:'spki'})).digest('hex');
 const ks=createKeyStore({brainDir}),expires_at=new Date(Date.now()+300000).toISOString();
 const pat=ks.issueKey('synthetic runner',{scopes:['use-only:run'],expires_at});
 const alternate=ks.issueKey('other synthetic runner',{scopes:['use-only:run'],expires_at});
 const admin=ks.issueKey('synthetic wildcard',{scopes:['*'],expires_at});
 let calls=0;
 const options={brainDir,custodyDir,keyProvider:createUseOnlyMasterKeyProvider(keyDir),ownerPublicKey:issuer.publicKey,ownerPin,transport:async(url,init)=>{
  calls++;expect(url).toBe(ORIGIN+'/rate_limit');expect(init.headers.Authorization).toBe('Bearer '+synthetic);expect(init.redirect).toBe('error');
  const r=new Response(JSON.stringify({resources:{core:{limit:5,used:1,remaining:4,reset:1234}},echo:synthetic}));Object.defineProperty(r,'url',{value:url});return r;
 }};
 const approval=(kind,digest,opts={})=>{const a={kind,digest,approvalId:randomUUID(),issuedAt:Date.now()-1,expiresAt:Date.now()+60000,...opts};return {...a,signature:sign(null,useOnlyApprovalBytes(a),issuer.privateKey).toString('base64')};};
 const native=()=>createNativeUseOnlyService(options);
 const record={credentialRef:'uo.github.synthetic',projectId:'fixture-auth',provider:'github',origin:ORIGIN,value:synthetic};
 const grantInput=()=>({keyId:pat.id,projectId:record.projectId,credentialRef:record.credentialRef,operation:OP,expiresAt:Date.now()+120000});
 async function enroll(service, overrides={}){
  const p={...grantInput(),...overrides};const g=service.prepareGrant(p);return service.enrollGrant(p,approval('grant',g.digest));
 }
 async function provision(service){const p=await service.prepareCredential(record);return service.provisionCredential(record,approval('provision',p.commitment));}
 // Actual owner Auth middleware validates native PAT registry on every request.
 async function serve(service,run){
  const app=express(),logger={error(){},warn(){},info(){}};
  const auth=createServerAuth({brainDir,nodeEnv:'test',watchdog:{isIpBlocked:()=>false,recordAuthFailure(){}},findValidKeyByToken:ks.findValidKeyByToken,keyHasAnyScope:ks.keyHasAnyScope,recordKeyUsage:ks.recordKeyUsage,recordKeyUsageAsync:ks.recordKeyUsageAsync,logger});
  app.use(createUseOnlyRouter({service,requireAuth:auth.requireAuth}));
  const server=await new Promise(r=>{const s=app.listen(0,'127.0.0.1',()=>r(s));});
  try{const base='http://127.0.0.1:'+server.address().port;
   await run(async(input,token,route='/api/plugins/auth/use-only/run')=>{
    const response=await fetch(base+route,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(input)});
    return {status:response.status,body:await response.text()};
   });
  }finally{await new Promise(r=>server.close(r));}
 }
 try{await fn({root,brainDir,custodyDir,keyDir,ks,pat,alternate,admin,options,approval,native,record,grantInput,enroll,provision,serve,calls:()=>calls});}
 finally{fs.rmSync(root,{recursive:true,force:true});}
}
const input=(f,g)=>({operation:OP,credentialRef:f.record.credentialRef,grantId:g.grantId,requestId:g.requestId});
describe('native use-only HTTP service with real scoped PAT and durable owner grant',()=>{
 it('actual loopback route works after service reconstruction and rejects replay; no raw retrieval route',()=>fixture(async f=>{
  const first=f.native();expect((await f.provision(first)).ok).toBe(true);
  const grant=await f.enroll(first);
  await f.serve(f.native(),async post=>{
   const r=await post(input(f,grant),f.pat.token);expect(r.status).toBe(200);expect(JSON.parse(r.body).result.remaining).toBe(4);expect(r.body).not.toContain(synthetic);expect(r.body).not.toContain(f.pat.token);
   expect((await post(input(f,grant),f.pat.token)).status).toBe(403);
   expect((await post(input(f,grant),f.pat.token,'/api/plugins/auth/use-only/get')).status).toBe(404);
  });
  await f.serve(f.native(),async post=>{expect((await post(input(f,grant),f.pat.token)).status).toBe(403);});
  expect(f.calls()).toBe(1);
  expect(await getSecret(f.brainDir,f.record.credentialRef)).toMatchObject({found:false});
  expect((await listSecretsMeta(f.brainDir)).map(x=>x.key)).not.toContain(f.record.credentialRef);
 }));
 it('exact identity and scope, request ID, operation and origin bypass denied without consuming valid grant',()=>fixture(async f=>{
  const service=f.native();await f.provision(service);const grant=await f.enroll(service);
  await f.serve(service,async post=>{
   for(const [req,token] of [[input(f,grant),null],[input(f,grant),f.alternate.token],[input(f,grant),f.admin.token],[{...input(f,grant),requestId:randomUUID()},f.pat.token],[{...input(f,grant),origin:'https://example.invalid'},f.pat.token],[{...input(f,grant),operation:'arbitrary.http'},f.pat.token],[{...input(f,grant),credentialRef:'uo.other'},f.pat.token]]){
    const r=await post(req,token);expect(r.status).toBeGreaterThanOrEqual(400);expect(r.body).not.toContain(synthetic);
   }
   expect(f.calls()).toBe(0);expect((await post(input(f,grant),f.pat.token)).status).toBe(200);
  });
 }));
 it('rejects changed grant plan, wrong owner pin, expired signature, one-time owner approval reuse and key revocation',()=>fixture(async f=>{
  const service=f.native(),p=f.grantInput(),prepared=service.prepareGrant(p),approved=f.approval('grant',prepared.digest);
  expect(()=>createNativeUseOnlyService({...f.options,ownerPin:'sha256:'+'f'.repeat(64)})).toThrow('owner_pin_denied');
  await expect(service.enrollGrant({...p,credentialRef:'uo.different'},approved)).rejects.toThrow('owner_approval_denied');
  await expect(service.enrollGrant(p,f.approval('grant',prepared.digest,{issuedAt:Date.now()-2000,expiresAt:Date.now()-1000}))).rejects.toThrow('owner_approval_denied');
  const grant=await service.enrollGrant(p,approved);await expect(f.native().enrollGrant(p,approved)).rejects.toThrow('owner_approval_denied');
  f.ks.revokeKey(f.pat.id);
  await f.serve(f.native(),async post=>{expect((await post(input(f,grant),f.pat.token)).status).toBeGreaterThanOrEqual(400);});expect(f.calls()).toBe(0);
 }));
 it('concurrent same approved request has at most one provider dispatch',()=>fixture(async f=>{
  const service=f.native();await f.provision(service);const grant=await f.enroll(service);
  await f.serve(service,async post=>{const both=await Promise.all([post(input(f,grant),f.pat.token),post(input(f,grant),f.pat.token)]);expect(both.map(x=>x.status).sort()).toEqual([200,403]);});
  expect(f.calls()).toBe(1);
 }));
 it('rejects revoked grant before request and insecure/absent custody key',()=>fixture(async f=>{
  const service=f.native();await f.provision(service);const grant=await f.enroll(service);
  const digest=createHash('sha256').update(JSON.stringify({grantId:grant.grantId,operation:'revoke'})).digest('hex');
  await service.revokeGrant(grant.grantId,f.approval('revoke',digest));
  await f.serve(f.native(),async post=>{expect((await post(input(f,grant),f.pat.token)).status).toBe(403);});
  const file=path.join(f.keyDir,'use-only-master.key');fs.chmodSync(file,0o644);
  await expect(f.native().prepareCredential(f.record)).rejects.toThrow('provision_request_invalid');expect(f.calls()).toBe(0);
 }));
});
