// Trusted, purpose-bound approval signing for non-speech media.
// No CLI, remote generic-sign endpoint, key provisioning or provider execution.
import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {getSecret} from './secrets-store.mjs';
import {hostSecretsBrainDir} from './host-secrets-store.mjs';
const ref=v=>typeof v==='string'&&/^[A-Za-z0-9._:-]{8,128}$/.test(v);
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const pin=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
const deny=()=>new Error('Media approval signing denied');
// Only an independently configured trusted host supplies authorize and pin.
// authorize must re-check a direct verified owner session, step-up and exact
// request, approval scope, current grant and project policy. It cannot be
// a caller-supplied boolean, and is deliberately not an agent-facing route.
export async function createMediaApprovalSigner({keyRef,publicKeyPin,projectId,app,use,currency,authorize,clock=Date.now,readKey}={}){
 if(!/^MEDIA_APPROVAL_[A-Z0-9_]{1,96}_PRIVATE_KEY$/.test(keyRef||'')||!hash(publicKeyPin)||!ref(projectId)||typeof app!=='string'||!app||typeof use!=='string'||!use||!['elevenlabs-credits','suno-credits','usd-micros'].includes(currency)||typeof authorize!=='function'||typeof clock!=='function')throw deny();
 const read=readKey??(async()=>{const r=await getSecret(hostSecretsBrainDir(),keyRef,{requireReady:true,action:'media-approval-sign',actor:'auth-media-signer',project_id:projectId});return r.found?r.value:null});
 async function key(){
  try{const value=await read(keyRef);if(typeof value!=='string')throw deny();
   const privateKey=createPrivateKey(value),publicKey=createPublicKey(privateKey);
   if(privateKey.asymmetricKeyType!=='ml-dsa-87'||pin(publicKey)!==publicKeyPin)throw deny();return {privateKey,publicKey};
  }catch{throw deny()}
 }
 const initial=await key();
 return Object.freeze({publicKey:initial.publicKey,async signApproval(input,{actor,signal}={}){
  signal?.throwIfAborted();
  const approval=Object.freeze(structuredClone(input)),principal=Object.freeze(structuredClone(actor));
  const fields=['id','projectId','app','use','requestDigest','storyboardDigest','issuedAt','expiresAt','currency','maxUnits'];
  if(!approval||Object.keys(approval).length!==fields.length||fields.some(k=>!Object.hasOwn(approval,k))||!ref(approval.id)||approval.projectId!==projectId||approval.app!==app||approval.use!==use||!hash(approval.requestDigest)||!hash(approval.storyboardDigest)||approval.currency!==currency||!Number.isSafeInteger(approval.maxUnits)||approval.maxUnits<1||!Number.isSafeInteger(approval.issuedAt)||!Number.isSafeInteger(approval.expiresAt)||approval.issuedAt>clock()||approval.expiresAt<=clock()||approval.expiresAt-approval.issuedAt>120000||
   !ref(principal?.id)||principal.type!=='dashboard_session'||principal.authentication?.provider!=='total-recall-auth'||principal.authentication?.assurance!=='verified'||principal.authentication?.stepUp!=='passkey'||!Array.isArray(principal.scopes)||!principal.scopes.includes('media:approve')||!Array.isArray(principal.requestDigests)||!principal.requestDigests.includes(approval.requestDigest)||!Number.isSafeInteger(principal.expiresAt)||approval.expiresAt>principal.expiresAt)throw deny();
  if(await authorize({approval,actor:principal,signal})!==true)throw deny();
  signal?.throwIfAborted();
  const current=await key();
  if(approval.expiresAt<=clock()||await authorize({approval,actor:principal,signal})!==true)throw deny();
  signal?.throwIfAborted();
  return sign(null,Buffer.from(JSON.stringify(approval)),current.privateKey).toString('base64');
 }});
}
