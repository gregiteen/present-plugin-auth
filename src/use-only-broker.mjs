// Auth-owner native module, not an agent CLI or route. Trusted host supplies
// verified principal, durable exact grants, dedicated custody and audit sink.
// The legacy exportable vault is expressly not an eligible custody adapter.
import {randomUUID} from 'node:crypto';
const O='https://api.github.com';
const operation='github.rate-limit';
const id=x=>typeof x==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(x);
const fail=code=>Object.assign(new Error(code),{code});
const publicResult=(code,receiptId)=>Object.freeze({ok:false,code,receiptId});
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const validCounter=n=>Number.isSafeInteger(n)&&n>=0&&n<=Number.MAX_SAFE_INTEGER;
export const describeUseOnlyOperations=()=>[{operation,origin:O,method:'GET',path:'/rate_limit',scope:'github:rate-limit',effects:'read-only',qualification:'synthetic-only'}];
async function readCounters(response){
 if(response?.status!==200||!response.body?.getReader){await response?.body?.cancel().catch(()=>{});throw fail('provider_unavailable');}
 const r=response.body.getReader(), chunks=[];let size=0;
 try{for(;;){const {value,done}=await r.read();if(done)break;size+=value.byteLength;if(size>65536)throw fail('provider_response_invalid');chunks.push(value);}}
 finally{await r.cancel().catch(()=>{});}
 let core;try{core=JSON.parse(Buffer.concat(chunks)).resources?.core;}catch{throw fail('provider_response_invalid');}
 if(!core||!['limit','remaining','used','reset'].every(k=>validCounter(core[k]))||core.remaining>core.limit||core.used>core.limit)throw fail('provider_response_invalid');
 return Object.freeze({limit:core.limit,remaining:core.remaining,used:core.used,reset:core.reset});
}
export function createUseOnlyBroker({verifyPrincipal,readGrant,readUseOnlyCredential,appendAudit,transport=fetch,clock=Date.now}={}){
 if([verifyPrincipal,readGrant,readUseOnlyCredential,appendAudit,transport,clock].some(x=>typeof x!=='function'))throw fail('trusted_auth_owner_required');
 // No default native store adapter: host must prove separate custody and durable
 // grants; this contract must not make ordinary get/export/sync paths use-only.
 return Object.freeze({ async run(request,session){
  const receiptId=randomUUID();
  let admitted=false, context;
  async function audit(phase,code){
   const event=Object.freeze({receiptId,phase,code,operation,origin:O,...(context?{principalId:context.principalId,projectId:context.projectId,grantId:context.grantId}:{}),at:clock()});
   try {return (await appendAudit(event))===true;}catch{return false;}
  }
  try{
   if(!exact(request,['operation','credentialRef','grantId'])||request.operation!==operation||!id(request.credentialRef)||!id(request.grantId))return publicResult('invalid_request',receiptId);
   const p=await verifyPrincipal(session);
   if(p?.verified!==true||!id(p.principalId)||!id(p.projectId))return publicResult('principal_denied',receiptId);
   context=Object.freeze({principalId:p.principalId,projectId:p.projectId,grantId:request.grantId,credentialRef:request.credentialRef,operation,origin:O});
   const matches=g=>g?.active===true&&g.revoked!==true&&g.grantId===context.grantId&&g.principalId===context.principalId&&g.projectId===context.projectId&&g.credentialRef===context.credentialRef&&g.operation===operation&&g.scope==='github:rate-limit'&&g.origin===O&&Number.isSafeInteger(g.issuedAt)&&Number.isSafeInteger(g.expiresAt)&&g.issuedAt<=clock()&&g.expiresAt>clock()&&g.expiresAt>g.issuedAt&&g.expiresAt-g.issuedAt<=900000;
   if(!matches(await readGrant(context))) {await audit('denied','grant_denied');return publicResult('grant_denied',receiptId);}
   if(!await audit('admitted','approved'))return publicResult('audit_unavailable',receiptId);
   admitted=true;
   // readUseOnlyCredential is a trusted, separate-custody dependency; there is no
   // generic secret-ref lookup, output, CLI export, route, or caller callback.
   const c=await readUseOnlyCredential(context);
   if(c?.custody!=='use-only'||c.credentialRef!==context.credentialRef||c.origin!==O||c.projectId!==context.projectId||c.provider!=='github'||typeof c.value!=='string'||!c.value||c.value.length>4096||/[^\x21-\x7e]/.test(c.value))throw fail('custody_denied');
   if(!matches(await readGrant(context)))throw fail('grant_denied');
   const response=await transport(O+'/rate_limit',{method:'GET',redirect:'error',signal:AbortSignal.timeout(10000),headers:{Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2026-03-10',Authorization:'Bearer '+c.value}});
   if(response?.redirected||response?.url!==O+'/rate_limit'){await response?.body?.cancel().catch(()=>{});throw fail('provider_unavailable');}
   const result=await readCounters(response);
   if(!matches(await readGrant(context)))throw fail('grant_denied');
   if(!await audit('complete','ok'))return publicResult('audit_unavailable',receiptId);
   return Object.freeze({ok:true,receiptId,operation,result});
  }catch(e){
   const code=['custody_denied','grant_denied','provider_unavailable','provider_response_invalid'].includes(e?.code)?e.code:'operation_failed';
   if(admitted&&!await audit('failed',code))return publicResult('audit_unavailable',receiptId);
   return publicResult(code,receiptId);
  }
 }});
}
