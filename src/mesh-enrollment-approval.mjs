// NON-ACTIVATED trusted host adapter; no CLI, HTTP, enrollment or secret access.
// The deployment host must supply independent configured pin, read-only key
// access through Auth, direct session authorizer and verified node attestations.
import {createHash,createPrivateKey,createPublicKey,sign,verify,randomUUID} from 'node:crypto';
import path from 'node:path';
import {readFileSync} from 'node:fs';
import {serializeDocument,parseDocument} from '@gregiteen/ssss-cli/frontmatter';
import {FileSystemVfs} from '@gregiteen/ssss-cli/vfs';
import {loadDocumentStore} from './ssss-store.mjs';
const registry=JSON.parse(readFileSync(new URL('./mesh-enrollment-approval.registry.json',import.meta.url),'utf8'));
const ACTION='mesh.private-media.enroll-metadata/v1',SCHEMA='present.auth.mesh-media-approval/v1';
const scope=Object.freeze({metadataOnly:true,mediaBytes:false,playback:false,copy:false,export:false});
const ID=/^[A-Za-z0-9_.:-]{1,253}$/,HASH=/^[a-f0-9]{64}$/;
const id=v=>typeof v==='string'&&ID.test(v),hash=v=>typeof v==='string'&&HASH.test(v);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const stable=x=>Array.isArray(x)?'['+x.map(stable).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}':JSON.stringify(x);
const digest=x=>createHash('sha256').update(stable(x)).digest('hex');
const pin=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
const same=(a,b)=>stable(a)===stable(b);
const deny=()=>new Error('Mesh media enrollment approval denied');
const need=x=>{if(!x)throw deny();};
const deepFreeze=x=>{if(x&&typeof x==='object'){for(const v of Object.values(x))deepFreeze(v);Object.freeze(x);}return x;};
const clone=x=>deepFreeze(JSON.parse(JSON.stringify(x)));
const within=(a,b,now,ttl)=>Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&a<=now+30000&&b>now&&b>a&&b-a<=ttl;
function verifyDigest(v){const {digest:d,...body}=v;need(hash(d)&&digest(body)===d);}
function validateBatch(batch,now){
 need(exact(batch,['schema','action','scope','owner','createdAt','expiresAt','nodeCount','rootCount','entries','digest'])&&batch.schema==='mesh.media-enrollment-batch/v1'&&batch.action===ACTION&&same(batch.scope,scope)&&id(batch.owner)&&within(batch.createdAt,batch.expiresAt,now,300000)&&Array.isArray(batch.entries)&&batch.entries.length>0&&batch.entries.length<=8&&batch.nodeCount===batch.entries.length);
 let previous='',count=0;const names=new Set();
 for(const e of batch.entries){
  need(exact(e,['plan','observationRef','observationExpiresAt'])&&id(e.observationRef)&&Number.isSafeInteger(e.observationExpiresAt)&&e.observationExpiresAt>=batch.expiresAt);
  const p=e.plan;
  need(exact(p,['schema','action','scope','meshNodeId','nodeId','nonce','createdAt','expiresAt','roots','digest'])&&p.schema==='mesh.media-enrollment-plan/v1'&&p.action===ACTION&&same(p.scope,scope)&&id(p.meshNodeId)&&p.meshNodeId>previous&&id(p.nodeId)&&!names.has(p.nodeId)&&typeof p.nonce==='string'&&/^[a-f0-9]{32}$/.test(p.nonce)&&within(p.createdAt,p.expiresAt,now,300000)&&p.expiresAt>=batch.expiresAt&&Array.isArray(p.roots)&&p.roots.length>0&&p.roots.length<=16);
  previous=p.meshNodeId;names.add(p.nodeId);count+=p.roots.length;let last='';
  for(const r of p.roots){
   need(exact(r,['target','label','kinds','dev','ino'])&&typeof r.target==='string'&&path.posix.isAbsolute(r.target)&&path.posix.normalize(r.target)===r.target&&r.target!=='/'&&r.target.length<=2048&&r.target>last&&!/[\x00-\x1f\x7f]/.test(r.target)&&typeof r.label==='string'&&r.label.trim()===r.label&&r.label.length>0&&r.label.length<=80&&!/[\x00-\x1f\x7f]/.test(r.label)&&Array.isArray(r.kinds)&&r.kinds.length>0&&r.kinds.length<=3&&r.kinds.every((k,i)=>['audio','video','image'].includes(k)&&(i===0||r.kinds[i-1]<k))&&Number.isSafeInteger(r.dev)&&Number.isSafeInteger(r.ino));
   last=r.target;
  }
  // Local eligible-root policy and observation/mount identities are attested by
  // the authenticated node owner, never inferred from paths supplied by agents.
  verifyDigest(p);
 }
 need(count===batch.rootCount&&count<=40);verifyDigest(batch);return batch;
}
const expected=b=>({owner:b.owner,action:ACTION,batchDigest:b.digest,nodeCount:b.nodeCount,rootCount:b.rootCount,scope,expiresAt:b.expiresAt,nodeObservations:b.entries.map(e=>({meshNodeId:e.plan.meshNodeId,nodeId:e.plan.nodeId,planDigest:e.plan.digest,observationRef:e.observationRef}))});
const fields=['schema','action','workspace','owner','batchDigest','nodeCount','rootCount','scope','id','issuedAt','expiresAt'];
const signatureBytes=a=>Buffer.from(SCHEMA+'\n'+stable(a));
const sigValid=s=>typeof s==='string'&&s.length===6172&&/^[A-Za-z0-9+/]+={0,2}$/.test(s)&&Buffer.from(s,'base64').length===4627;
// Immutable, owner-private canonical SSSS create-only receipt. One target per
// workspace + owner + exact batch, independent of approval ID or retry.
// Distinct per-attempt nonce prevents native create-only idempotency from
// admitting identical same-millisecond replays. Exact readback must match
// this attempt, never the winner of another concurrent operation.
// No read/modify/write JSON cache, no new credential or parallel secret store.
export function createMeshEnrollmentReceiptStore({vaultRoot}={}){
 need(typeof vaultRoot==='string'&&path.isAbsolute(vaultRoot));
 return Object.freeze({async consume(a){
  need(exact(a,fields)&&a.schema===SCHEMA&&a.action===ACTION&&same(a.scope,scope)&&id(a.workspace)&&id(a.owner)&&hash(a.batchDigest)&&id(a.id)&&Number.isSafeInteger(a.issuedAt)&&Number.isSafeInteger(a.expiresAt)&&Number.isSafeInteger(a.nodeCount)&&Number.isSafeInteger(a.rootCount));
  const key=digest({workspace:a.workspace,owner:a.owner,batchDigest:a.batchDigest}),target='system/mesh-media-approvals/'+key+'.md';
  const metadata={type:'mesh-media-approval:consumed',title:'Consumed Mesh enrollment approval',description:'Owner-private one-use metadata enrollment admission',timestamp:new Date().toISOString(),batch_key:key,batch_digest:a.batchDigest,workspace:a.workspace,owner:a.owner,approval_id:a.id,admission_nonce:randomUUID(),expires_at:new Date(a.expiresAt).toISOString(),node_count:a.nodeCount,root_count:a.rootCount};
  const {executePluginDocument,resolvePluginAssetPath}=await loadDocumentStore();
  const options={plugin:registry.registry,vaultRoot,extension:registry};
  await executePluginDocument({...options,envelope:{type:'operation',path:target,expected_before_hash:null,content:serializeDocument(metadata,'')}});
  resolvePluginAssetPath(vaultRoot,target);
  const entry=await new FileSystemVfs(vaultRoot,{createRoot:false}).read(target);
  need(entry&&same(parseDocument(entry.bytes.toString('utf8')).data,metadata));
  return Object.freeze({ok:true,receiptRef:'mesh-media-approval:'+key});
 }});
}
export function createMeshEnrollmentApprovalAdapter({workspace,publicKeyPin,ownerPublicKey,readSigningKey,authorize,verifyNodeObservation,receiptStore,clock=Date.now}={}){
 need(id(workspace)&&hash(publicKeyPin)&&typeof readSigningKey==='function'&&typeof authorize==='function'&&typeof verifyNodeObservation==='function'&&typeof receiptStore?.consume==='function'&&typeof clock==='function');
 const pub=ownerPublicKey?.type==='public'?ownerPublicKey:createPublicKey(ownerPublicKey);
 need(pub.asymmetricKeyType==='ml-dsa-87'&&pin(pub)===publicKeyPin);
 async function checkNodes(b,signal){
  for(const e of b.entries){
   signal?.throwIfAborted();
   const r=await verifyNodeObservation({workspace,owner:b.owner,plan:e.plan,observationRef:e.observationRef,observationExpiresAt:e.observationExpiresAt,signal});
   need(r?.ok===true&&r.signatureVerified===true&&r.eligibleLocalRootsVerified===true&&r.workspace===workspace&&r.owner===b.owner&&r.meshNodeId===e.plan.meshNodeId&&r.nodeId===e.plan.nodeId&&r.planDigest===e.plan.digest&&r.receiptRef===e.observationRef&&Number.isSafeInteger(r.expiresAt)&&r.expiresAt>=b.expiresAt);
   validateBatch(b,clock());
  }
 }
 function actorValid(actor,b,expiresAt){
  return actor?.id===b.owner&&actor.type==='dashboard_session'&&actor.authentication?.provider==='total-recall-auth'&&actor.authentication?.assurance==='verified'&&actor.authentication?.stepUp==='passkey'&&Array.isArray(actor.scopes)&&actor.scopes.includes('mesh:media-enrollment:approve')&&Array.isArray(actor.requestDigests)&&actor.requestDigests.includes(b.digest)&&Array.isArray(actor.workspaceIds)&&actor.workspaceIds.includes(workspace)&&Number.isSafeInteger(actor.expiresAt)&&actor.expiresAt>=expiresAt;
 }
 async function approvalAuthorized({a,b,actor,signal,phase}){
  need(actorValid(actor,b,a.expiresAt)&&a.expiresAt>clock());
  need(await authorize({approval:a,batch:b,actor,workspace,phase,signal})===true);
  signal?.throwIfAborted();need(a.expiresAt>clock());
 }
 return Object.freeze({
  async signApproval(input,{actor,signal}={}){
   signal?.throwIfAborted();const b=clone(input);validateBatch(b,clock());const principal=clone(actor);
   const now=clock(),a=clone({schema:SCHEMA,action:ACTION,workspace,owner:b.owner,batchDigest:b.digest,nodeCount:b.nodeCount,rootCount:b.rootCount,scope,id:randomUUID(),issuedAt:now,expiresAt:Math.min(now+120000,b.expiresAt,principal?.expiresAt??0)});
   await approvalAuthorized({a,b,actor:principal,signal,phase:'sign'});await checkNodes(b,signal);
   // Explicit protected Auth read callback only, invoked after owner consent.
   const privateKey=createPrivateKey(await readSigningKey({purpose:ACTION,workspace,signal}));
   need(privateKey.asymmetricKeyType==='ml-dsa-87'&&pin(createPublicKey(privateKey))===publicKeyPin);
   await approvalAuthorized({a,b,actor:principal,signal,phase:'sign'});
   return clone({approval:a,signature:sign(null,signatureBytes(a),privateKey).toString('base64')});
  },
  async verifyAndConsumeApproval(input,expectedInput,{batch,actor,signal}={}){
   try{
    signal?.throwIfAborted();const b=clone(batch),req=clone(input),principal=clone(actor);validateBatch(b,clock());need(same(expectedInput,expected(b))&&exact(req,['approval','signature'])&&sigValid(req.signature));
    const a=req.approval;
    need(exact(a,fields)&&a.schema===SCHEMA&&a.action===ACTION&&a.workspace===workspace&&a.owner===b.owner&&a.batchDigest===b.digest&&a.nodeCount===b.nodeCount&&a.rootCount===b.rootCount&&same(a.scope,scope)&&id(a.id)&&within(a.issuedAt,a.expiresAt,clock(),120000)&&a.issuedAt<=clock()&&a.expiresAt<=b.expiresAt);
    need(verify(null,signatureBytes(a),pub,Buffer.from(req.signature,'base64')));
    await approvalAuthorized({a,b,actor:principal,signal,phase:'consume'});await checkNodes(b,signal);
    await approvalAuthorized({a,b,actor:principal,signal,phase:'consume'});
    const consumed=await receiptStore.consume(a);need(consumed?.ok===true&&id(consumed.receiptRef)&&a.expiresAt>clock());signal?.throwIfAborted();
    return clone({ok:true,signatureVerified:true,explicitOwnerApproval:true,oneUseConsumed:true,nodeObservationsVerified:true,owner:b.owner,action:ACTION,batchDigest:b.digest,nodeCount:b.nodeCount,rootCount:b.rootCount,scope,receiptRef:consumed.receiptRef,expiresAt:a.expiresAt});
   }catch{return Object.freeze({ok:false,code:'owner-proof-unverified'});}
  }
 });
}
