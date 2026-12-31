import {describe,it,expect,vi} from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {randomBytes} from 'node:crypto';
import {createUseOnlyCustody} from '../src/use-only-custody.mjs';
import {encryptSecrets} from '../src/crypto.mjs';
import {getSecret,listSecretsMeta} from '../src/secrets-store.mjs';
import {buildEnvProjection} from '../src/secrets-env-export.mjs';
import {runtimeCredentials} from '../src/runtime-credentials.mjs';
vi.mock('../src/mesh-identity.mjs',()=>({identifyCaller:async()=>null,isKeyAllowed:async()=>false,allowedKeys:async()=>[],loadPolicy:async()=>({grants:[]})}));
const {createMeshSecretHandler,createMeshListHandler}=await import('../src/mesh-secrets.mjs');
const fixture='synthetic-custody-not-a-token', origin='https://api.github.com', operation='github.rate-limit', now=123456789;
const record={credentialRef:'uo.github.fixture',projectId:'fixture-project',provider:'github',origin,value:fixture};
const request={operation,credentialRef:record.credentialRef,grantId:'fixture-grant'};
const grant={grantId:request.grantId,credentialRef:record.credentialRef,principalId:'fixture-owner',projectId:record.projectId,operation,origin,scope:'github:rate-limit',active:true,issuedAt:now-1000,expiresAt:now+1000};
const res=()=>({code:200,body:null,set(){return this;},status(code){this.code=code;return this;},json(body){this.body=body;return this;}});
async function withFixture(fn){
 const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'use-only-fixture-')));
 const prior=process.env.TR_SECRETS_PASSWORD;process.env.TR_SECRETS_PASSWORD='legacy-fixture-only';
 const brain=path.join(root,'brain'),custodyDir=path.join(root,'custody');fs.mkdirSync(path.join(brain,'config'),{recursive:true,mode:0o700});fs.mkdirSync(custodyDir,{mode:0o700});
 try{
  fs.writeFileSync(path.join(brain,'config','secrets.enc'),await encryptSecrets({LEGACY_ONLY:'synthetic-legacy-value'},process.env.TR_SECRETS_PASSWORD),{mode:0o600});
  const master=randomBytes(32), events=[];let calls=0,consumed=false;
  const options={custodyDir,keyProvider:async()=>master,verifyApproval:async ({commitment,approval,consume})=>{
   if(consumed||approval!==commitment)return {verified:false};
   if(consume)consumed=true;
   return {verified:true,ownerApproved:true,approvalId:'fixture-approval',commitment,expiresAt:now+1000,consumed:!!consume};
  },verifyPrincipal:async()=>({verified:true,principalId:grant.principalId,projectId:grant.projectId}),readGrant:async()=>grant,appendAudit:async e=>{events.push(e);return true;},clock:()=>now,transport:async(url,opts)=>{
   calls++;expect(url).toBe(origin+'/rate_limit');expect(opts.headers.Authorization).toBe('Bearer '+fixture);
   const r=new Response(JSON.stringify({resources:{core:{limit:10,remaining:9,used:1,reset:now}}}));Object.defineProperty(r,'url',{value:url});return r;
  }};
  await fn({root,brain,custodyDir,options,events,calls:()=>calls});
 }finally{if(prior===undefined)delete process.env.TR_SECRETS_PASSWORD;else process.env.TR_SECRETS_PASSWORD=prior;fs.rmSync(root,{recursive:true,force:true});}
}
describe('separate encrypted use-only custody synthetic fixture',()=>{
 it('provisions only exact owner-approved value; persists encrypted, exposes only operation result; excluded from legacy get/env/mesh/runtime projection',()=>withFixture(async f=>{
  const c=createUseOnlyCustody(f.options);
  expect(Object.keys(c).sort()).toEqual(['prepare','provision','run']);
  const p=await c.prepare(record);
  expect(JSON.stringify(p)).not.toContain(fixture);
  expect(p.commitment).toMatch(/^[a-f0-9]{64}$/);
  await expect(c.provision({...record,value:'substitution'},p.commitment)).rejects.toThrow('owner_approval_required');
  expect(fs.existsSync(path.join(f.custodyDir,'use-only.enc'))).toBe(false);
  const issued=await c.provision(record,p.commitment);
  expect(issued.ok).toBe(true);expect(JSON.stringify(issued)).not.toContain(fixture);
  const file=path.join(f.custodyDir,'use-only.enc');expect(fs.statSync(file).mode&0o777).toBe(0o600);
  expect(fs.readFileSync(file).includes(Buffer.from(fixture))).toBe(false);
  const revived=createUseOnlyCustody(f.options);
  const outcome=await revived.run(request,{});
  expect(outcome.ok).toBe(true);expect(outcome.result.remaining).toBe(9);expect(f.calls()).toBe(1);
  expect(JSON.stringify([outcome,f.events])).not.toContain(fixture);
  expect(await getSecret(f.brain,record.credentialRef)).toMatchObject({found:false});
  const names=(await listSecretsMeta(f.brain)).map(r=>r.key);
  expect(names).toContain('LEGACY_ONLY');expect(names).not.toContain(record.credentialRef);
  const env=await buildEnvProjection(f.brain,{includeGlobal:true});
  expect(env.body).toContain('LEGACY_ONLY=');expect(env.keys).not.toContain(record.credentialRef);expect(env.body).not.toContain(fixture);
  expect(runtimeCredentials({brainDir:f.brain})).toEqual({});
  const mesh=res();await createMeshSecretHandler({brainDir:f.brain,policyFor:async()=>({}),allowed:async()=>true})({params:{key:record.credentialRef},meshIdentity:{node:'synthetic-peer'}},mesh);
  expect(mesh.code).toBe(404);expect(JSON.stringify(mesh.body)).not.toContain(fixture);
  const list=res();await createMeshListHandler({brainDir:f.brain,policyFor:async()=>({}),keysFor:async()=>names,filter:async(_i,keys)=>keys})({meshIdentity:{node:'synthetic-peer'}},list);
  expect(list.body.keys).not.toContain(record.credentialRef);
 }));
 it('never silently overwrites and rejects reused approval',()=>withFixture(async f=>{
  const c=createUseOnlyCustody(f.options),p=await c.prepare(record);await c.provision(record,p.commitment);
  await expect(c.provision(record,p.commitment)).rejects.toThrow('owner_approval_required');
  const alternate=createUseOnlyCustody({...f.options,verifyApproval:async({commitment,consume})=>({verified:true,ownerApproved:true,approvalId:'new-approval',commitment,expiresAt:now+1000,consumed:!!consume})});
  await expect(alternate.provision(record,'new')).rejects.toThrow('credential_collision');
  expect((await c.run(request,{})).ok).toBe(true);
 }));
 it('audit failure before publication leaves no custody file; after publication requires recovery without raw secret or false success',()=>withFixture(async f=>{
  const c=createUseOnlyCustody({...f.options,appendAudit:async()=>false}),p=await c.prepare(record);
  await expect(c.provision(record,p.commitment)).rejects.toThrow('custody_audit_unavailable');
  const file=path.join(f.custodyDir,'use-only.enc');expect(fs.existsSync(file)).toBe(false);
  const w=createUseOnlyCustody({...f.options,verifyApproval:async({commitment,consume})=>({verified:true,ownerApproved:true,approvalId:'new-approval',commitment,expiresAt:now+1000,consumed:!!consume}),appendAudit:async e=>e.phase!=='complete'});
  await expect(w.provision(record,'new')).rejects.toThrow('custody_recovery_required');
  expect(fs.existsSync(file)).toBe(true);expect(fs.readFileSync(file).includes(Buffer.from(fixture))).toBe(false);
 }));
 it('unprotected directory, symlink, wrong key and tampered ciphertext deny access',()=>withFixture(async f=>{
  const c=createUseOnlyCustody(f.options),p=await c.prepare(record);await c.provision(record,p.commitment);
  const wrong=createUseOnlyCustody({...f.options,keyProvider:async()=>randomBytes(32)});
  expect((await wrong.run(request,{})).ok).toBe(false);expect(f.calls()).toBe(0);
  const file=path.join(f.custodyDir,'use-only.enc'),bytes=fs.readFileSync(file);bytes[bytes.length-1]^=1;fs.writeFileSync(file,bytes);
  expect((await c.run(request,{})).ok).toBe(false);expect(f.calls()).toBe(0);
  fs.chmodSync(f.custodyDir,0o755);expect(()=>createUseOnlyCustody(f.options)).toThrow('unsafe_custody');fs.chmodSync(f.custodyDir,0o700);
  fs.unlinkSync(file);fs.symlinkSync(path.join(f.brain,'config','secrets.enc'),file);
  expect((await c.run(request,{})).ok).toBe(false);expect(f.calls()).toBe(0);
 }));
});
