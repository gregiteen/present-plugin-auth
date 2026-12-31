// Native use-only service. The HTTP surface accepts exactly one typed
// operation; owner enrollment and the independent issuer key are not routes.
import path from 'node:path';
import fs from 'node:fs';
import {createHash,createPublicKey,verify,randomUUID} from 'node:crypto';
import {authState,assertNoSecretValues,appendAuthMetadataAsync} from './metadata-state.mjs';
import {createKeyStore} from './access-keys.mjs';
import {createUseOnlyCustody} from './use-only-custody.mjs';
const OP='github.rate-limit',ORIGIN='https://api.github.com',SCOPE='use-only:run';
const id=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(x);
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const sha=x=>createHash('sha256').update(x).digest('hex');
const fail=code=>Object.assign(new Error(code),{code});
const no=code=>({ok:false,code});
const signatureFields=['kind','digest','approvalId','issuedAt','expiresAt','signature'];
export function useOnlyApprovalBytes(a){
 return Buffer.from('present.auth.use-only.approval.v1\n'+JSON.stringify({kind:a.kind,digest:a.digest,approvalId:a.approvalId,issuedAt:a.issuedAt,expiresAt:a.expiresAt}));
}
export function prepareUseOnlyGrant(input,{clock=Date.now}={}){
 if(!exact(input,['keyId','projectId','credentialRef','operation','expiresAt'])||!id(input.keyId)||!id(input.projectId)||!id(input.credentialRef)||!input.credentialRef.startsWith('uo.')||input.operation!==OP||!Number.isSafeInteger(input.expiresAt)||input.expiresAt<=clock()||input.expiresAt>clock()+900000)throw fail('invalid_grant');
 const plan=Object.freeze({keyId:input.keyId,projectId:input.projectId,credentialRef:input.credentialRef,operation:OP,origin:ORIGIN,expiresAt:input.expiresAt});
 return Object.freeze({plan,digest:sha(JSON.stringify(plan))});
}
// The service host supplies an independent protected key file. No creation,
// key export command, ordinary Auth password, environment value or fallback.
export function createUseOnlyMasterKeyProvider(directory){
 if(typeof directory!=='string'||!path.isAbsolute(directory)||fs.realpathSync(directory)!==directory)throw fail('unsafe_key_directory');
 const file=path.join(directory,'use-only-master.key');
 return async()=>{
  const ds=fs.lstatSync(directory);if(!ds.isDirectory()||ds.isSymbolicLink()||ds.uid!==process.getuid?.()||(ds.mode&0o077)!==0)throw fail('unsafe_key_directory');
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try{const s=fs.fstatSync(fd);if(!s.isFile()||s.uid!==process.getuid?.()||s.nlink!==1||(s.mode&0o077)!==0||s.size!==32)throw fail('unsafe_key_file');return fs.readFileSync(fd);}
  finally{fs.closeSync(fd);}
 };
}
/** Trusted host configuration only. Issuer public key must be independently
 * pinned, never request supplied. Custody key is separate from ordinary Auth. */
export function createNativeUseOnlyService({brainDir,custodyDir,keyProvider,ownerPublicKey,ownerPin,transport,clock=Date.now}={}){
 if(typeof brainDir!=='string'||!path.isAbsolute(brainDir)||typeof keyProvider!=='function'||typeof clock!=='function')throw fail('trusted_host_required');
 const pub=ownerPublicKey?.type==='public'?ownerPublicKey:createPublicKey(ownerPublicKey);
 if(pub.asymmetricKeyType!=='ed25519'||!/^sha256:[a-f0-9]{64}$/.test(ownerPin??'')||ownerPin!=='sha256:'+sha(pub.export({format:'der',type:'spki'})))throw fail('owner_pin_denied');
 const keys=createKeyStore({brainDir}),file=path.join(brainDir,'config','use-only-authority.json');
 const auditFile=path.join(brainDir,'logs','use-only-audit.jsonl');
 function read(){const store=authState(file),data=store.read({version:1,approvals:[],grants:[]});
  if(data?.version!==1||!Array.isArray(data.approvals)||!Array.isArray(data.grants)||data.approvals.length>10000||data.grants.length>10000)throw fail('invalid_authority_state');
  assertNoSecretValues(data);return {store,data};}
 async function mutate(fn){
  const {store,data}=read(),result=fn(data);assertNoSecretValues(data);
  await store.writeAsync(data);return result;
 }
 function approvalValid(a,kind,digest){
  try{return exact(a,signatureFields)&&a.kind===kind&&a.digest===digest&&id(a.approvalId)&&Number.isSafeInteger(a.issuedAt)&&Number.isSafeInteger(a.expiresAt)&&a.issuedAt<=clock()&&a.expiresAt>clock()&&a.expiresAt-a.issuedAt<=120000&&typeof a.signature==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(a.signature)&&verify(null,useOnlyApprovalBytes(a),pub,Buffer.from(a.signature,'base64'));}catch{return false;}
 }
 const used=(d,a)=>d.approvals.some(r=>r.id===a.approvalId);
 const freshKey=keyId=>keys.loadKeys().find(k=>k.id===keyId&&k.kind==='pat'&&!k.device_id&&!k.role&&k.scopes.length===1&&k.scopes[0]===SCOPE&&k.expires_at&&keys.keyHasScope(k,SCOPE));
 async function verifyApproval({commitment,approval,consume}){
  const a=approval;if(!approvalValid(a,'provision',commitment))return {verified:false};
  try{if(consume)await mutate(d=>{if(d.approvals.length>=10000||used(d,a)||!approvalValid(a,'provision',commitment))throw fail('owner_approval_denied');d.approvals.push({id:a.approvalId,kind:'provision',at:clock()});});
   else if(used(read().data,a))return {verified:false};
   return {verified:true,ownerApproved:true,approvalId:a.approvalId,commitment,expiresAt:a.expiresAt,consumed:!!consume};
  }catch{return {verified:false};}
 }
 const audit=async event=>{try{await appendAuthMetadataAsync(auditFile,event);return true;}catch{return false;}};
 const requests=new Map();
 const custody=createUseOnlyCustody({custodyDir,keyProvider,verifyApproval,transport,clock,appendAudit:audit,
  verifyPrincipal:async(session)=>{const g=requests.get(session);if(!g||!freshKey(g.keyId))return {verified:false};return {verified:true,principalId:g.principalId,projectId:g.projectId};},
  readGrant:async context=>{const g=read().data.grants.find(r=>r.grantId===context.grantId);
   if(!g||g.state!=='running'||!freshKey(g.keyId))return null;
   return {...g,active:true,revoked:false,scope:'github:rate-limit'};}
 });
 return Object.freeze({
  prepareCredential:input=>custody.prepare(input),
  provisionCredential:(input,approval)=>custody.provision(input,approval),
  prepareGrant:input=>prepareUseOnlyGrant(input,{clock}),
  async enrollGrant(input,approval){
   const {plan,digest}=prepareUseOnlyGrant(input,{clock});
   if(!approvalValid(approval,'grant',digest)||!freshKey(plan.keyId))throw fail('owner_approval_denied');
   return mutate(d=>{if(d.approvals.length>=10000||d.grants.length>=10000||used(d,approval)||!approvalValid(approval,'grant',digest)||!freshKey(plan.keyId))throw fail('owner_approval_denied');
    const key=freshKey(plan.keyId);
    if(!key||Date.parse(key.expires_at)<plan.expiresAt)throw fail('grant_outlives_key');
    const grant={...plan,grantId:randomUUID(),requestId:randomUUID(),principalId:'pat.'+plan.keyId,issuedAt:clock(),state:'issued'};
    d.approvals.push({id:approval.approvalId,kind:'grant',at:clock()});d.grants.push(grant);
    return {grantId:grant.grantId,requestId:grant.requestId,expiresAt:grant.expiresAt};
   });
  },
  async revokeGrant(grantId,approval){
   const digest=sha(JSON.stringify({grantId,operation:'revoke'}));
   if(!id(grantId)||!approvalValid(approval,'revoke',digest))throw fail('owner_approval_denied');
   return mutate(d=>{const g=d.grants.find(x=>x.grantId===grantId);if(!g||d.approvals.length>=10000||used(d,approval)||!approvalValid(approval,'revoke',digest))throw fail('owner_approval_denied');g.state='revoked';d.approvals.push({id:approval.approvalId,kind:'revoke',at:clock()});return {ok:true};});
  },
  // The only network-facing port. Host supplies authenticated request context,
  // not a caller-selected principal/project. Recheck current PAT itself as well.
  async run(input,{auth,bearer}={}){
   if(!exact(input,['operation','credentialRef','grantId','requestId'])||input.operation!==OP||!id(input.credentialRef)||!id(input.grantId)||!id(input.requestId))return no('invalid_request');
   if(auth?.type!=='pat'||auth.device_id||auth.role||!id(auth.id)||!Array.isArray(auth.scopes)||auth.scopes.length!==1||auth.scopes[0]!==SCOPE||typeof bearer!=='string')return no('caller_denied');
   const match=()=>{const k=keys.findValidKeyByToken(bearer);return k&&k.id===auth.id&&freshKey(k.id);};
   if(!match())return no('caller_denied');
   let g;try{g=await mutate(d=>{const x=d.grants.find(r=>r.grantId===input.grantId);
    if(!x||x.state!=='issued'||x.requestId!==input.requestId||x.keyId!==auth.id||x.credentialRef!==input.credentialRef||x.operation!==OP||x.origin!==ORIGIN||x.expiresAt<=clock()||!match())throw fail('grant_denied');
    x.state='running';x.admittedAt=clock();return {...x};});}catch{return no('grant_denied');}
   const session=Object.freeze({});requests.set(session,g);
   let result;try{result=await custody.run({operation:OP,credentialRef:g.credentialRef,grantId:g.grantId},session);}catch{result=no('operation_failed');}finally{requests.delete(session);}
   try{await mutate(d=>{const x=d.grants.find(r=>r.grantId===g.grantId);if(!x||x.state!=='running')throw fail('grant_denied');x.state='spent';x.completedAt=clock();});}catch{return no('grant_denied');}
   if(!match())return no('caller_denied');
   return result;
  }
 });
}
