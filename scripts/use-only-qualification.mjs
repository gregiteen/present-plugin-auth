// Owner CLI synthetic qualification. Runs the real native HTTP route in a
// disposable loopback child, terminates it, restarts from the same encrypted
// custody and SSSS authority, verifies one-shot replay denial. No provider call,
// no persistent listener, no operator credentials or account changes.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';
import {generateKeyPairSync,randomBytes,createHash,randomUUID,sign} from 'node:crypto';
const self=fileURLToPath(import.meta.url), fixtureToken='synthetic-use-only-qualification-not-a-provider-key';
const ORIGIN='https://api.github.com',OP='github.rate-limit';
const stateRoot=root=>path.join(root,'brain');
function checkedRoot(root){
 const r=fs.realpathSync(root),s=fs.lstatSync(r);
 if(!path.basename(r).startsWith('auth-native-qualification-')||r!==root||s.uid!==process.getuid?.()||(s.mode&0o077)!==0||!s.isDirectory()||fs.readFileSync(path.join(r,'synthetic-only.marker'),'utf8')!=='synthetic fixture only')throw Error('fixture_namespace_required');
 return r;
}
async function owners(root){
 checkedRoot(root);
 const {createNativeUseOnlyService,createUseOnlyMasterKeyProvider,useOnlyApprovalBytes}=await import('../src/use-only-service.mjs');
 const pub=fs.readFileSync(path.join(root,'owner-public.pem'));
 const ownerPin=fs.readFileSync(path.join(root,'owner-pin.txt'),'utf8');
 const options={brainDir:stateRoot(root),custodyDir:path.join(root,'custody'),keyProvider:createUseOnlyMasterKeyProvider(path.join(root,'key')),ownerPublicKey:pub,ownerPin,transport:async(url,init)=>{
  // This transport is intentionally only used in the synthetic qualification.
  if(url!==ORIGIN+'/rate_limit'||init.headers.Authorization!=='Bearer '+fixtureToken||init.redirect!=='error')throw Error('synthetic contract denied');
  const r=new Response(JSON.stringify({resources:{core:{limit:11,remaining:9,used:2,reset:100}}}));Object.defineProperty(r,'url',{value:url});return r;
 }};
 return {service:createNativeUseOnlyService(options),useOnlyApprovalBytes};
}
async function serve(root){
 const {service}=await owners(root),{createKeyStore}=await import('../src/access-keys.mjs'),{createServerAuth}=await import('../src/server-auth.mjs'),{createUseOnlyRouter}=await import('../src/routes/use-only.mjs'),{default:express}=await import('express');
 const brainDir=stateRoot(root),keys=createKeyStore({brainDir}),logger={error(){},warn(){},info(){}};
 const auth=createServerAuth({brainDir,nodeEnv:'test',watchdog:{isIpBlocked:()=>false,recordAuthFailure(){}},findValidKeyByToken:keys.findValidKeyByToken,keyHasAnyScope:keys.keyHasAnyScope,recordKeyUsage:keys.recordKeyUsage,recordKeyUsageAsync:keys.recordKeyUsageAsync,logger});
 const app=express();app.use(createUseOnlyRouter({service,requireAuth:auth.requireAuth}));const s=app.listen(0,'127.0.0.1',()=>process.send?.({port:s.address().port}));
 process.on('disconnect',()=>s.close(()=>process.exit(0)));process.on('SIGTERM',()=>s.close(()=>process.exit(0)));
}
async function qualify(){
 const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'auth-native-qualification-')));
 let child;
 const cleanEnv={PATH:process.env.PATH,HOME:path.join(root,'home'),USER:'fixture',LOGNAME:'fixture',TMPDIR:root,TR_SECRETS_NO_KEYCHAIN:'1',TR_ENV_FILE:path.join(root,'absent.env'),TR_SECRETS_BRAIN:stateRoot(root),_TR_TEST_BRAIN_DIR:stateRoot(root),_TR_TEST_AGENT_DIR:path.join(root,'home','.agent'),TR_PACKAGE_ROOT:process.env.TR_PACKAGE_ROOT||path.resolve(path.dirname(self),'../node_modules/total-recall-brain')};
 // Native bootstrap remains in this separate test process, never in the
 // service child. The operator CLI launched us with an already clean env.
 try{
  for(const d of ['home','brain','custody','key'])fs.mkdirSync(path.join(root,d),{mode:0o700});
  fs.mkdirSync(path.join(root,'brain','config'),{mode:0o700});
  fs.writeFileSync(path.join(root,'synthetic-only.marker'),'synthetic fixture only',{mode:0o600});
  fs.writeFileSync(path.join(root,'key','use-only-master.key'),randomBytes(32),{mode:0o600});
  const issuer=generateKeyPairSync('ed25519'),pin='sha256:'+createHash('sha256').update(issuer.publicKey.export({format:'der',type:'spki'})).digest('hex');
  fs.writeFileSync(path.join(root,'owner-public.pem'),issuer.publicKey.export({type:'spki',format:'pem'}),{mode:0o600});
  fs.writeFileSync(path.join(root,'owner-pin.txt'),pin,{mode:0o600});
  for(const name of Object.keys(process.env))if(!Object.hasOwn(cleanEnv,name))delete process.env[name];
  Object.assign(process.env,cleanEnv);
  const {service,useOnlyApprovalBytes}=await owners(root),{createKeyStore}=await import('../src/access-keys.mjs');
  const keys=createKeyStore({brainDir:stateRoot(root)}),expires_at=new Date(Date.now()+120000).toISOString(),pat=keys.issueKey('synthetic qualification runner',{scopes:['use-only:run'],expires_at}),other=keys.issueKey('synthetic second runner',{scopes:['use-only:run'],expires_at}),wild=keys.issueKey('synthetic wildcard',{scopes:['*'],expires_at});
  const approval=(kind,digest)=>{const a={kind,digest,approvalId:randomUUID(),issuedAt:Date.now()-1,expiresAt:Date.now()+30000};return {...a,signature:sign(null,useOnlyApprovalBytes(a),issuer.privateKey).toString('base64')};};
  const record={credentialRef:'uo.github.qualification',projectId:'synthetic-qualification',provider:'github',origin:ORIGIN,value:fixtureToken},prep=await service.prepareCredential(record);
  await service.provisionCredential(record,approval('provision',prep.commitment));
  async function grant(){const plan={keyId:pat.id,projectId:record.projectId,credentialRef:record.credentialRef,operation:OP,expiresAt:Date.now()+60000};const g=service.prepareGrant(plan);return service.enrollGrant(plan,approval('grant',g.digest));}
  async function start(){
   child=spawn(process.execPath,[self,'--serve-fixture',root],{env:cleanEnv,stdio:['ignore','ignore','ignore','ipc']});
   return await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('service_start_timeout')),10000);child.once('message',m=>{clearTimeout(timer);if(Number.isInteger(m.port))resolve({port:m.port,pid:child.pid});else reject(Error('invalid_service_start'));});child.once('exit',()=>{clearTimeout(timer);reject(Error('service_start_failed'));});child.once('error',()=>{clearTimeout(timer);reject(Error('service_start_failed'));});});
  }
  async function stop(){if(!child||child.exitCode!==null)return;const active=child;await new Promise(resolve=>{const timer=setTimeout(()=>active.kill('SIGKILL'),3000);active.once('exit',()=>{clearTimeout(timer);resolve();});active.kill('SIGTERM');});child=null;}
  const g=await grant(),request={operation:OP,credentialRef:record.credentialRef,...g};delete request.expiresAt;
  async function post(port,body,token,route='/api/plugins/auth/use-only/run'){const r=await fetch('http://127.0.0.1:'+port+route,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(body),signal:AbortSignal.timeout(8000)});return {status:r.status,text:await r.text()};}
  const first=await start(),checks={};
  checks.unauthenticated=(await post(first.port,request,null)).status>=400;
  checks.alternatePat=(await post(first.port,request,other.token)).status===403;
  checks.wildcard=(await post(first.port,request,wild.token)).status===403;
  checks.originOverride=(await post(first.port,{...request,origin:'https://example.invalid'},pat.token)).status===400;
  checks.rawRouteAbsent=(await post(first.port,request,pat.token,'/api/plugins/auth/use-only/get')).status===404;
  const accepted=await post(first.port,request,pat.token);
  checks.exactRequest=accepted.status===200&&JSON.parse(accepted.text).result.remaining===9;
  checks.redacted=!accepted.text.includes(fixtureToken)&&!accepted.text.includes(pat.token);
  await stop();const second=await start();checks.distinctProcess=first.pid!==second.pid;
  checks.replayDeniedAfterRestart=(await post(second.port,request,pat.token)).status===403;
  const later=await grant(),next={operation:OP,credentialRef:record.credentialRef,grantId:later.grantId,requestId:later.requestId};
  checks.durableCustodyAfterRestart=(await post(second.port,next,pat.token)).status===200;
  await stop();
  return {ok:Object.values(checks).every(Boolean),mode:'synthetic-native-http',liveProviderExecuted:false,liveCredentialEnrollment:false,checks};
 }finally{if(child&&child.exitCode===null){const active=child;await new Promise(resolve=>{const timer=setTimeout(()=>active.kill('SIGKILL'),3000);active.once('exit',()=>{clearTimeout(timer);resolve();});active.kill('SIGTERM');});}fs.rmSync(root,{recursive:true,force:true});}
}
try{
 if(process.argv[2]==='--serve-fixture'&&process.send)await serve(process.argv[3]);
 else if(process.argv.length===2){const r=await qualify();console.log(JSON.stringify(r));if(!r.ok)process.exitCode=1;}
 else throw Error('invalid_fixture_mode');
}catch{if(!process.send)console.log(JSON.stringify({ok:false,code:'synthetic_qualification_failed'}));process.exitCode=1;}
