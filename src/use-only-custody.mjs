// TRUSTED native owner only. No CLI, HTTP, generic get/export or mesh adapter.
// Key material must come from independently protected host custody, never the
// ordinary Auth master password, argv, browser, agent environment or a caller.
import fs from 'node:fs';
import path from 'node:path';
import {createHmac,randomUUID,timingSafeEqual} from 'node:crypto';
import {encryptSecrets,decryptSecrets} from './crypto.mjs';
import {withStoreCommitLocks} from './secrets-commit-lock.mjs';
import {createUseOnlyBroker} from './use-only-broker.mjs';
const ORIGIN='https://api.github.com', OP='github.rate-limit';
const id=x=>typeof x==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(x);
const fail=code=>Object.assign(new Error(code),{code});
function verifyDir(dir){
 if(typeof dir!=='string'||!path.isAbsolute(dir)||fs.realpathSync(dir)!==dir)throw fail('unsafe_custody');
 const st=fs.lstatSync(dir);
 if(!st.isDirectory()||st.isSymbolicLink()||(st.mode&0o077)!==0||st.uid!==process.getuid?.())throw fail('unsafe_custody');
}
function checkedFile(file){
 const st=fs.lstatSync(file,{throwIfNoEntry:false});
 if(st&&(!st.isFile()||st.nlink!==1||(st.mode&0o077)!==0||st.uid!==process.getuid?.()||st.size>1024*1024))throw fail('unsafe_custody');
 return Boolean(st);
}
function normalize(input){
 if(!input||typeof input!=='object'||Object.keys(input).length!==5||!['credentialRef','projectId','provider','origin','value'].every(k=>Object.hasOwn(input,k))||!id(input.credentialRef)||!input.credentialRef.startsWith('uo.')||!id(input.projectId)||input.origin!==ORIGIN||input.provider!=='github'||typeof input.value!=='string'||!input.value||input.value.length>4096||/[^\x21-\x7e]/.test(input.value))throw fail('invalid_provision');
 return Object.freeze({credentialRef:input.credentialRef,projectId:input.projectId,provider:'github',origin:ORIGIN,operation:OP,value:input.value});
}
function metadata(record){const {value,...plan}=record;return Object.freeze(plan);}
function subKey(key,label){return createHmac('sha256',key).update('present-use-only-v1:'+label).digest();}
function commitment(key,record){return createHmac('sha256',subKey(key,'approval')).update(JSON.stringify(record)).digest('hex');}
/** Caller is trusted administrative native host, NOT a browser or agent.
 * No native production key-provider is wired by this release. */
export function createUseOnlyCustody({custodyDir,keyProvider,verifyApproval,verifyPrincipal,readGrant,appendAudit,transport,clock=Date.now}={}){
 if([keyProvider,verifyApproval,verifyPrincipal,readGrant,appendAudit,clock].some(f=>typeof f!=='function'))throw fail('trusted_auth_owner_required');
 verifyDir(custodyDir);
 // Fixed basename distinct from secrets.enc and inaccessible to ordinary store,
 // environment exports and Mesh grants, which have no reader for this format.
 const file=path.join(custodyDir,'use-only.enc');
 async function key(){const k=await keyProvider();if(!Buffer.isBuffer(k)||k.length!==32)throw fail('custody_locked');return Buffer.from(k);}
 async function read(k){
  verifyDir(custodyDir);
  if(!checkedFile(file))return {version:1,records:[]};
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try{const st=fs.fstatSync(fd);if(!st.isFile()||st.uid!==process.getuid?.()||st.nlink!==1||(st.mode&0o077)!==0||st.size>1048576)throw fail('unsafe_custody');
   const d=await decryptSecrets(fs.readFileSync(fd),subKey(k,'encryption'));
   if(d?.version!==1||!Array.isArray(d.records)||d.records.length>200)throw fail('custody_invalid');
   return d;
  }finally{fs.closeSync(fd);}
 }
 const find=(d,ref)=>d.records.find(r=>r.credentialRef===ref);
 async function publish(d,k){
  const bytes=await encryptSecrets(d,subKey(k,'encryption'));if(bytes.length>1048576)throw fail('custody_full');
  verifyDir(custodyDir);checkedFile(file);
  const tmp=path.join(custodyDir,'.use-only-'+randomUUID()+'.tmp');
  try{const fd=fs.openSync(tmp,'wx',0o600);try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
   fs.renameSync(tmp,file);const dirfd=fs.openSync(custodyDir,'r');try{fs.fsyncSync(dirfd);}finally{fs.closeSync(dirfd);}
  }finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp);}
 }
 async function readUseOnlyCredential(context){
  return withStoreCommitLocks([file],async()=>{const k=await key();try{
   const record=find(await read(k),context.credentialRef);
   if(!record||record.projectId!==context.projectId||record.origin!==context.origin||record.operation!==context.operation)throw fail('custody_denied');
   return {...record,custody:'use-only'};
  }finally{k.fill(0);}});
 }
 const broker=createUseOnlyBroker({verifyPrincipal,readGrant,readUseOnlyCredential,appendAudit,transport,clock});
 return Object.freeze({
  // Only the owner-facing trusted enrollment flow can obtain an opaque keyed
  // commitment. It does not return or hash a low-entropy password in the clear.
  async prepare(input){
   try{const r=normalize(input),k=await key();try{return {plan:metadata(r),commitment:commitment(k,r)};}finally{k.fill(0);}}catch{throw fail('provision_request_invalid');}
  },
  async provision(input,approval){
   try{
    const record=normalize(input);
    return await withStoreCommitLocks([file],async()=>{
     const k=await key();try{
      const plan=metadata(record), digest=commitment(k,record);
      const decision=await verifyApproval({plan,commitment:digest,approval});
      if(decision?.verified!==true||decision.ownerApproved!==true||decision.commitment!==digest||!id(decision.approvalId)||!Number.isSafeInteger(decision.expiresAt)||decision.expiresAt<=clock()||decision.expiresAt>clock()+120000)throw fail('owner_approval_required');
      const d=await read(k);
      if(find(d,record.credentialRef))throw fail('credential_collision');
      if(d.records.length>=200)throw fail('custody_full');
      // Owner approval must also be atomically consumed in the durable owner
      // ledger. An interrupted attempt may consume approval; never retry blindly.
      const final=await verifyApproval({plan,commitment:digest,approval,consume:true});
      if(final?.verified!==true||final.ownerApproved!==true||final.consumed!==true||final.approvalId!==decision.approvalId||final.commitment!==digest||final.expiresAt!==decision.expiresAt||final.expiresAt<=clock())throw fail('owner_approval_required');
      const event={operation:'use-only.provision',credentialRef:record.credentialRef,projectId:record.projectId,origin:record.origin,receiptId:randomUUID()};
      if(await appendAudit(Object.freeze({...event,phase:'admitted',at:clock()}))!==true)throw fail('custody_audit_unavailable');
      await publish({...d,records:[...d.records,record]},k);
      const saved=find(await read(k),record.credentialRef);
      if(!saved||!timingSafeEqual(Buffer.from(commitment(k,saved),'hex'),Buffer.from(digest,'hex')))throw fail('custody_readback_failed');
      try{if(await appendAudit(Object.freeze({...event,phase:'complete',at:clock()}))!==true)throw Error('audit unavailable');}catch{throw fail('custody_recovery_required');}
      return {ok:true,receiptId:event.receiptId,credentialRef:record.credentialRef,projectId:record.projectId,origin:record.origin,operation:OP};
     }finally{k.fill(0);}
    });
   }catch(e){throw fail(['credential_collision','custody_full','owner_approval_required','custody_readback_failed','custody_audit_unavailable','custody_recovery_required'].includes(e?.code)?e.code:'provision_failed');}
  },
  run:broker.run
 });
}
