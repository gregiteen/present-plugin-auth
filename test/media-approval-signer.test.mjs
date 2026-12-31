import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,verify} from 'node:crypto';
import {createMediaApprovalSigner} from '../src/media-approval-signer.mjs';
const fixture=()=>{
 const key=generateKeyPairSync('ml-dsa-87'),publicKeyPin=createHash('sha256').update(key.publicKey.export({type:'spki',format:'der'})).digest('hex'),now=1000;
 const approval={id:'fixture-media-approval',projectId:'fixture-media-project',app:'fixture-app',use:'fixture-use',requestDigest:'a'.repeat(64),storyboardDigest:'b'.repeat(64),issuedAt:now,expiresAt:now+1000,currency:'elevenlabs-credits',maxUnits:160};
 const actor={id:'profile:fixture',type:'dashboard_session',authentication:{provider:'total-recall-auth',assurance:'verified',stepUp:'passkey'},scopes:['media:approve'],requestDigests:[approval.requestDigest],expiresAt:now+5000};
 const args={keyRef:'MEDIA_APPROVAL_FIXTURE_PRIVATE_KEY',publicKeyPin,projectId:approval.projectId,app:approval.app,use:approval.use,currency:approval.currency,clock:()=>now,authorize:async()=>true,readKey:async()=>key.privateKey.export({type:'pkcs8',format:'pem'}).toString()};
 return {key,approval,actor,args};
};
test('purpose-bound media signer signs only a directly authorized non-speech approval with pinned existing key',async()=>{
 const {key,approval,actor,args}=fixture();let checks=0;
 const signer=await createMediaApprovalSigner({...args,authorize:async({approval:a,actor:p})=>{checks++;assert.deepEqual(a,approval);assert.deepEqual(p,actor);return true;}});
 const sig=await signer.signApproval(approval,{actor});
 assert.equal(checks,2);assert.ok(verify(null,Buffer.from(JSON.stringify(approval)),key.publicKey,Buffer.from(sig,'base64')));
 assert.equal(Object.keys(signer).sort().join(','),'publicKey,signApproval');
});
test('speaker key, agent, local, wrong request, expired, extra fields and denied owner decision fail closed',async()=>{
 const {approval,actor,args}=fixture();
 await assert.rejects(createMediaApprovalSigner({...args,keyRef:'MEDIA_SPEECH_FIXTURE_PRIVATE_KEY'}),/denied/);
 await assert.rejects(createMediaApprovalSigner({...args,publicKeyPin:'c'.repeat(64)}),/denied/);
 let read=0,checks=0;const signer=await createMediaApprovalSigner({...args,readKey:async()=>{read++;return args.readKey();},authorize:async()=>{checks++;return false;}});
 for(const p of [{...actor,type:'pat'},{...actor,authentication:{...actor.authentication,stepUp:'password'}},{...actor,scopes:[]},{...actor,requestDigests:[]},{...actor,expiresAt:1000}])await assert.rejects(signer.signApproval(approval,{actor:p}),/denied/);
 for(const a of [{...approval,approved:true},{...approval,projectId:'wrong-id'},{...approval,maxUnits:0},{...approval,expiresAt:1000},{...approval,currency:'usd-micros'}])await assert.rejects(signer.signApproval(a,{actor}),/denied/);
 assert.equal(checks,0);assert.equal(read,1);
 await assert.rejects(signer.signApproval(approval,{actor}),/denied/);assert.equal(checks,1);assert.equal(read,1);
});
test('revocation before signature prevents successful issuance',async()=>{
 const {approval,actor,args}=fixture();let checks=0;
 const signer=await createMediaApprovalSigner({...args,authorize:async()=>++checks===1});
 await assert.rejects(signer.signApproval(approval,{actor}),/denied/);assert.equal(checks,2);
});
