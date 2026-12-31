import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createMeshEnrollmentApprovalAdapter,createMeshEnrollmentReceiptStore} from '../src/mesh-enrollment-approval.mjs';
const stable=x=>Array.isArray(x)?'['+x.map(stable).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}':JSON.stringify(x);
const digest=x=>createHash('sha256').update(stable(x)).digest('hex');
const signed=x=>({...x,digest:digest(x)});
const action='mesh.private-media.enroll-metadata/v1';
const scope={metadataOnly:true,mediaBytes:false,playback:false,copy:false,export:false};
const {publicKey,privateKey}=generateKeyPairSync('ml-dsa-87');
const publicKeyPin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
const proofFor=b=>({owner:b.owner,action,batchDigest:b.digest,nodeCount:b.nodeCount,rootCount:b.rootCount,scope,expiresAt:b.expiresAt,nodeObservations:b.entries.map(e=>({meshNodeId:e.plan.meshNodeId,nodeId:e.plan.nodeId,planDigest:e.plan.digest,observationRef:e.observationRef}))});
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'mesh-approval-fixture-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const now=Date.now(),owner='fixture.owner',workspace='fixture.workspace';
 const entry=(id)=>({plan:signed({schema:'mesh.media-enrollment-plan/v1',action,scope,meshNodeId:id,nodeId:'fixture.'+id,nonce:'2'.repeat(32),createdAt:now,expiresAt:now+300000,roots:[{target:'/home/fixture/Music',label:'Music',kinds:['audio'],dev:1,ino:Number(id)}]}),observationRef:'observation:'+id,observationExpiresAt:now+300000});
 const batch=signed({schema:'mesh.media-enrollment-batch/v1',action,scope,owner,createdAt:now,expiresAt:now+300000,nodeCount:2,rootCount:2,entries:[entry('1'),entry('2')]});
 const actor={id:owner,type:'dashboard_session',authentication:{provider:'total-recall-auth',assurance:'verified',stepUp:'passkey'},scopes:['mesh:media-enrollment:approve'],requestDigests:[batch.digest],workspaceIds:[workspace],expiresAt:now+300000};
 let keyReads=0;
 const config={workspace,ownerPublicKey:publicKey,publicKeyPin,clock:()=>now,readSigningKey:async()=>{keyReads++;return privateKey.export({type:'pkcs8',format:'pem'});},authorize:async()=>true,verifyNodeObservation:async({workspace,owner,plan,observationRef,observationExpiresAt})=>({ok:true,signatureVerified:true,eligibleLocalRootsVerified:true,workspace,owner,meshNodeId:plan.meshNodeId,nodeId:plan.nodeId,planDigest:plan.digest,receiptRef:observationRef,expiresAt:observationExpiresAt}),receiptStore:createMeshEnrollmentReceiptStore({vaultRoot:root})};
 return {root,now,batch,actor,config,keyReads:()=>keyReads,expected:proofFor(batch)};
}
test('direct verified owner exact request creates only one canonical SSSS receipt across concurrent retries and fresh adapter',async t=>{
 const f=fixture(t),adapter=createMeshEnrollmentApprovalAdapter(f.config),approval=await adapter.signApproval(f.batch,{actor:f.actor});
 assert.equal(f.keyReads(),1);assert.equal(fs.readdirSync(f.root).length,0);
 const invoke=()=>adapter.verifyAndConsumeApproval(approval,f.expected,{batch:f.batch,actor:f.actor});
 const results=await Promise.all([invoke(),invoke(),invoke()]);assert.equal(results.filter(r=>r.ok).length,1,JSON.stringify(results));
 assert.equal(results.find(r=>r.ok).oneUseConsumed,true);
 const fresh=createMeshEnrollmentApprovalAdapter(f.config),again=await fresh.signApproval(f.batch,{actor:f.actor});
 assert.equal((await fresh.verifyAndConsumeApproval(again,f.expected,{batch:f.batch,actor:f.actor})).ok,false);
 const files=fs.readdirSync(path.join(f.root,'system','mesh-media-approvals'));assert.equal(files.length,1);
 const receipt=fs.readFileSync(path.join(f.root,'system','mesh-media-approvals',files[0]),'utf8');
 assert.ok(!receipt.includes('/home/fixture')&&!receipt.includes(approval.signature)&&receipt.includes(f.batch.digest));
});
test('missing pin, absent explicit owner direct verified session, wrong scope, workspace or digest rejects before signing key access',async t=>{
 const f=fixture(t);assert.throws(()=>createMeshEnrollmentApprovalAdapter({...f.config,publicKeyPin:'0'.repeat(64)}));
 const adapter=createMeshEnrollmentApprovalAdapter(f.config);
 for(const actor of [{...f.actor,type:'pat'},{...f.actor,authentication:{...f.actor.authentication,stepUp:'none'}},{...f.actor,scopes:['media:approve']},{...f.actor,workspaceIds:['other']},{...f.actor,requestDigests:['0'.repeat(64)]},{...f.actor,id:'other'},{...f.actor,expiresAt:f.now-1}]){
  await assert.rejects(adapter.signApproval(f.batch,{actor}),/denied/);
 }
 assert.equal(f.keyReads(),0);
});
test('material owner scope and node mount/digest tamper, unverifiable node eligibility or expired consent reject',async t=>{
 const f=fixture(t),adapter=createMeshEnrollmentApprovalAdapter(f.config);
 const mutated=structuredClone(f.batch);mutated.entries[0].plan.roots[0].ino=99;
 await assert.rejects(adapter.signApproval(mutated,{actor:f.actor}),/denied/);
 const bad=createMeshEnrollmentApprovalAdapter({...f.config,verifyNodeObservation:async()=>({ok:true,signatureVerified:true})});
 await assert.rejects(bad.signApproval(f.batch,{actor:f.actor}),/denied/);
 assert.equal(f.keyReads(),0);
 const approval=await adapter.signApproval(f.batch,{actor:f.actor});
 const wrong=structuredClone(f.expected);wrong.nodeObservations[0].receiptRef='bad';
 assert.equal((await adapter.verifyAndConsumeApproval(approval,wrong,{batch:f.batch,actor:f.actor})).ok,false);
 const changed=structuredClone(approval);changed.approval.scope.playback=true;
 assert.equal((await adapter.verifyAndConsumeApproval(changed,f.expected,{batch:f.batch,actor:f.actor})).ok,false);
 const expired=createMeshEnrollmentApprovalAdapter({...f.config,clock:()=>f.now+120001});
 assert.equal((await expired.verifyAndConsumeApproval(approval,f.expected,{batch:f.batch,actor:f.actor})).ok,false);
 assert.equal(fs.readdirSync(f.root).length,0);
});
test('trusted authorizer revocation during signing or consumption, wrong key and abort fail closed',async t=>{
 const f=fixture(t);let calls=0;
 const veto=createMeshEnrollmentApprovalAdapter({...f.config,authorize:async()=>++calls===1});
 await assert.rejects(veto.signApproval(f.batch,{actor:f.actor}),/denied/);
 const wrong=generateKeyPairSync('ml-dsa-87').privateKey;
 const other=createMeshEnrollmentApprovalAdapter({...f.config,readSigningKey:async()=>wrong.export({type:'pkcs8',format:'pem'})});
 await assert.rejects(other.signApproval(f.batch,{actor:f.actor}),/denied/);
 const adapter=createMeshEnrollmentApprovalAdapter(f.config),approval=await adapter.signApproval(f.batch,{actor:f.actor});
 const denied=createMeshEnrollmentApprovalAdapter({...f.config,authorize:async()=>false});
 assert.equal((await denied.verifyAndConsumeApproval(approval,f.expected,{batch:f.batch,actor:f.actor})).ok,false);
 const ctrl=new AbortController();ctrl.abort();
 assert.equal((await adapter.verifyAndConsumeApproval(approval,f.expected,{batch:f.batch,actor:f.actor,signal:ctrl.signal})).ok,false);
 assert.equal(fs.readdirSync(f.root).length,0);
});
test('prototype not registered in manifest or existing signer surfaces',()=>{
 const manifest=fs.readFileSync(new URL('../plugin.json',import.meta.url),'utf8');
 assert.ok(!manifest.includes('mesh-enrollment-approval')&&!manifest.includes('mesh:media-enrollment:approve'));
});
test('identical same-millisecond approval retries across 20 independent native stores admit exactly one',async t=>{
 const f=fixture(t),adapter=createMeshEnrollmentApprovalAdapter(f.config),approval=await adapter.signApproval(f.batch,{actor:f.actor});
 // Force identical wall-clock timestamp; without a per-attempt nonce native
 // create-only can treat an identical replay as idempotent success.
 t.mock.timers.enable({apis:['Date'],now:f.now});
 const results=await Promise.all(Array.from({length:20},()=>createMeshEnrollmentApprovalAdapter({
  ...f.config,receiptStore:createMeshEnrollmentReceiptStore({vaultRoot:f.root})
 }).verifyAndConsumeApproval(approval,f.expected,{batch:f.batch,actor:f.actor})));
 assert.equal(results.filter(r=>r.ok).length,1,'exactly one native admission must succeed; observed '+results.filter(r=>r.ok).length);
 const files=fs.readdirSync(path.join(f.root,'system','mesh-media-approvals'));assert.equal(files.length,1);
 const content=fs.readFileSync(path.join(f.root,'system','mesh-media-approvals',files[0]),'utf8');
 assert.match(content,/admission_nonce:/);
 assert.ok(!content.includes('/home/fixture')&&!content.includes(approval.signature));
});
