// Trusted host-only fixed action; no endpoint registration, credential retrieval or provider calls.
import {createHash,createPrivateKey,createPublicKey,sign,verify,randomUUID,randomBytes} from 'node:crypto';
import path from 'node:path';
import {serializeDocument,parseDocument} from '@gregiteen/ssss-cli/frontmatter';
import {FileSystemVfs} from '@gregiteen/ssss-cli/vfs';
import {loadDocumentStore} from './ssss-store.mjs';
import {beginRealtimeConfigPasskey,finishRealtimeConfigPasskey} from './webauthn-store.mjs';
import {createSessionCredentials} from './session-credentials.mjs';
const ACTION='elevenlabs.private-realtime.configure/v1',PURPOSE='create-one-private-realtime-agent';
const OPERATIONS=Object.freeze(['GET /v1/convai/agents','POST /v1/convai/agents/create','PATCH /v1/convai/agents/{created_id}','GET /v1/convai/agents/{created_id}']);
const exact=(o,ks)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
const ref=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const stable=x=>Array.isArray(x)?'['+x.map(stable).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}':JSON.stringify(x);
const digest=x=>createHash('sha256').update(stable(x)).digest('hex');
const same=(a,b)=>stable(a)===stable(b);
const pin=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
const deny=()=>Object.assign(Error('Owner realtime configuration approval denied'),{code:'owner_realtime_config_denied'});
const need=x=>{if(!x)throw deny()};
const freeze=x=>Object.freeze(structuredClone(x));
const registry={registry:'realtime-config-approval',extends:'ssss',version:'0.1.0',description:'Private one-use fixed configuration admission',document_primitives:{consumed:{family:'identity',append_only:true,portability:'tenant_private',filename_convention:'system/realtime-config-approvals/<configuration-key>.md',required_fields:['type','title','description','timestamp','configuration_key','plan_digest','account_digest','owner_digest','approval_id','admission_nonce','expires_at'],immutable_fields:['configuration_key','plan_digest','account_digest','owner_digest','approval_id','admission_nonce','expires_at'],patterns:{configuration_key:'^[a-f0-9]{64}$',plan_digest:'^[a-f0-9]{64}$',account_digest:'^[a-f0-9]{64}$',owner_digest:'^[a-f0-9]{64}$'}}}};
const fields=['action','purpose','id','owner','sessionDigest','workspace','accountRef','configurationRef','app','use','personaRef','planDigest','operations','maximumOperationMicros','allowScheduledDeletion','liveSessionAllowed','issuedAt','expiresAt'];
function validateApproval(a){need(exact(a,fields)&&a.action===ACTION&&a.purpose===PURPOSE&&['id','owner','workspace','accountRef','configurationRef','app','use','personaRef'].every(k=>ref(a[k]))&&hash(a.sessionDigest)&&hash(a.planDigest)&&same(a.operations,OPERATIONS)&&a.maximumOperationMicros===0&&a.allowScheduledDeletion===true&&a.liveSessionAllowed===false&&Number.isSafeInteger(a.issuedAt)&&Number.isSafeInteger(a.expiresAt)&&a.expiresAt>a.issuedAt&&a.expiresAt-a.issuedAt<=120000)}
function signatureBytes(a){return Buffer.from(ACTION+'\n'+stable(a))}
export function openRealtimeReservationStore({vaultRoot}={}){
 need(typeof vaultRoot==='string'&&path.isAbsolute(vaultRoot));
 return Object.freeze({async reserve(a){validateApproval(a);const key=digest({workspace:a.workspace,owner:a.owner,accountRef:a.accountRef,configurationRef:a.configurationRef});
 const target='system/realtime-config-approvals/'+key+'.md', metadata={type:'realtime-config-approval:consumed',title:'Consumed owner realtime configuration approval',description:'Immutable private configuration admission; never retry an uncertain provider write',timestamp:new Date().toISOString(),configuration_key:key,plan_digest:a.planDigest,account_digest:digest(a.accountRef),owner_digest:digest(a.owner),approval_id:a.id,admission_nonce:randomUUID(),expires_at:new Date(a.expiresAt).toISOString()};
 const {executePluginDocument,resolvePluginAssetPath}=await loadDocumentStore();
 await executePluginDocument({plugin:registry.registry,vaultRoot,extension:registry,envelope:{type:'operation',path:target,expected_before_hash:null,content:serializeDocument(metadata,'')}});
 resolvePluginAssetPath(vaultRoot,target);const row=await new FileSystemVfs(vaultRoot,{createRoot:false}).read(target);need(row&&same(parseDocument(row.bytes.toString('utf8')).data,metadata));
 return {fresh:true,reservationRef:key,planDigest:a.planDigest};
 }});
}
// All dependencies are configured by the actual Auth owner. Direct session
// resolver must verify the signed cookie, not a caller-selected profile/header.
export function createRealtimeConfigCeremony({workspace,pinnedOrigin,rpId,publicKeyPin,ownerPublicKey,verifyDirectOwner,checkGrant,resolveExactPlan,beginPasskey,finishPasskey,readSigningKey,reservationStore,clock=Date.now}={}){
 need(workspace==='global'&&typeof pinnedOrigin==='string'&&new URL(pinnedOrigin).origin===pinnedOrigin&&new URL(pinnedOrigin).protocol==='https:'&&new URL(pinnedOrigin).hostname===rpId&&hash(publicKeyPin)&&[verifyDirectOwner,checkGrant,resolveExactPlan,beginPasskey,finishPasskey,readSigningKey,reservationStore?.reserve,clock].every(f=>typeof f==='function'));
 const pub=ownerPublicKey?.type==='public'?ownerPublicKey:createPublicKey(ownerPublicKey);need(pub.asymmetricKeyType==='ml-dsa-87'&&pin(pub)===publicKeyPin);
 const pending=new Map();
 async function principal(request){const p=await verifyDirectOwner(request);need(p?.verified===true&&p?.direct===true&&p?.type==='dashboard_session'&&p?.workspace===workspace&&ref(p.id)&&hash(p.sessionDigest)&&Number.isSafeInteger(p.expiresAt)&&p.expiresAt>clock()&&await checkGrant(p,'elevenlabs-realtime:configure')===true);return p;}
 async function planFor(input,p){need(exact(input,['app','use','personaRef','configurationRef'])&&Object.values(input).every(ref));
 const r=await resolveExactPlan({input,principal:p});need(r?.accountRef&&ref(r.accountRef)&&hash(r.planDigest)&&r.configurationRef===input.configurationRef&&r.app===input.app&&r.use===input.use&&r.personaRef===input.personaRef&&r.maximumOperationMicros===0&&r.allowScheduledDeletion===true&&r.liveSessionAllowed===false);
 return freeze({...input,accountRef:r.accountRef,planDigest:r.planDigest});}
 async function current(request,p,plan){const n=await principal(request);need(n.id===p.id&&n.sessionDigest===p.sessionDigest&&n.expiresAt>=clock());const {accountRef,planDigest,...input}=plan;need(same(await planFor(input,n),plan));return n;}
 function validateGrant(a,p,plan){validateApproval(a);need(a.owner===p.id&&a.sessionDigest===p.sessionDigest&&a.workspace===workspace&&a.expiresAt<=p.expiresAt&&a.issuedAt<=clock()&&a.expiresAt>clock()&&['accountRef','configurationRef','app','use','personaRef','planDigest'].every(k=>a[k]===plan[k]));}
 async function verifiedGrant(request,proof,input){const a=freeze(proof?.approval),signature=proof?.signature,p=await principal(request),plan=await planFor(input,p);validateGrant(a,p,plan);need(typeof signature==='string'&&/^[A-Za-z0-9+/]+={0,2}$/.test(signature)&&Buffer.from(signature,'base64').length===4627&&verify(null,signatureBytes(a),pub,Buffer.from(signature,'base64')));await current(request,p,plan);need(a.expiresAt>clock());return {a,p,plan,grant:freeze({verified:true,purpose:PURPOSE,planDigest:a.planDigest,allowScheduledDeletion:true,maximumOperationMicros:0,liveSessionAllowed:false,expiresAt:a.expiresAt,accountRef:a.accountRef})};}
 return Object.freeze({async begin(request,input){const now=clock(),p=await principal(request),plan=await planFor(input,p);await current(request,p,plan);
 for(const [k,v] of pending)if(v.expiresAt<=now)pending.delete(k);need(pending.size<64);
 const id=randomUUID(),expiresAt=Math.min(now+120000,p.expiresAt),challenge=createHash('sha256').update(stable({action:ACTION,id,owner:p.id,sessionDigest:p.sessionDigest,workspace,...plan,expiresAt,nonce:randomBytes(32).toString('hex')})).digest('base64url');
 const options=await beginPasskey({challenge,pinnedOrigin,rpId,requireUserVerification:true});need(options?.challenge===challenge&&options.userVerification==='required'&&options.rpId===rpId);
 need(pending.size<64&&expiresAt>clock());pending.set(id,{p:freeze(p),plan,id,expiresAt,challenge});return {id,expiresAt,planDigest:plan.planDigest,options,review:{action:PURPOSE,recording:false,scheduledDeletion:true,liveSessionAllowed:false,maximumOperationMicros:0}};
 },async approve(request,{id,response}={}){need(ref(id));const entry=pending.get(id);need(entry);const p=await current(request,entry.p,entry.plan);need(entry.expiresAt>clock()&&pending.get(id)===entry);pending.delete(id);
 const proof=await finishPasskey({response,challenge:entry.challenge,pinnedOrigin,rpId,requireUserVerification:true,principal:p});need(proof?.verified===true&&proof.userVerified===true&&proof.challenge===entry.challenge);
 await current(request,p,entry.plan);const issuedAt=clock();const a=freeze({action:ACTION,purpose:PURPOSE,id,owner:p.id,sessionDigest:p.sessionDigest,workspace,...entry.plan,operations:[...OPERATIONS],maximumOperationMicros:0,allowScheduledDeletion:true,liveSessionAllowed:false,issuedAt,expiresAt:Math.min(entry.expiresAt,p.expiresAt,issuedAt+120000)});validateGrant(a,p,entry.plan);
 const key=createPrivateKey(await readSigningKey({action:ACTION,workspace}));need(key.asymmetricKeyType==='ml-dsa-87'&&pin(createPublicKey(key))===publicKeyPin);await current(request,p,entry.plan);need(a.expiresAt>clock());return {approval:a,signature:sign(null,signatureBytes(a),key).toString('base64')};
 },async verifyGrant(request,proof,input){return (await verifiedGrant(request,proof,input)).grant;
 },async consume(request,proof,input){const {a,p,plan,grant}=await verifiedGrant(request,proof,input);const reservation=await reservationStore.reserve(a);need(reservation?.fresh===true&&reservation.planDigest===a.planDigest&&ref(reservation.reservationRef));await current(request,p,plan);need(a.expiresAt>clock());return freeze({grant,reservation});}
 });
}
// Native Auth signed-cookie checker. This is not a general sign/verify endpoint.
// Production wiring must supply the configured canonical brain and independent
// strict signing custody. A forwarded identity or mesh auto-session is not approval.
export function createRealtimeOwnerSessionVerifier({brainDir,credentials=createSessionCredentials({brainDir}),clock=Date.now}={}){
 need(typeof brainDir==='string'&&path.isAbsolute(brainDir)&&typeof credentials?.verifyToken==='function');
 return request=>{
  const auth=request?.auth,session=request?.cookies?.session;
  need(auth?.type==='dashboard_session'&&auth.profile_principal==='local:dashboard'&&auth.local!==true&&auth.method!=='mesh'&&typeof session==='string'&&session.length<=16384);
  const claims=credentials.verifyToken('dashboard',session);
  need(claims?.user==='admin'&&(!claims.auth_type||['passkey','passwordless','gateway'].includes(claims.auth_type))&&Number.isSafeInteger(claims.exp)&&claims.exp*1000>clock());
  return freeze({verified:true,direct:true,type:'dashboard_session',workspace:'global',id:'local:dashboard',sessionDigest:createHash('sha256').update(session).digest('hex'),expiresAt:claims.exp*1000});
 };
}
export function createNativeRealtimeConfigCeremony({brainDir,authBrainDir=brainDir,...config}={}){
 need(typeof brainDir==='string'&&path.isAbsolute(brainDir)&&typeof authBrainDir==='string'&&path.isAbsolute(authBrainDir));
 return createRealtimeConfigCeremony({...config,verifyDirectOwner:createRealtimeOwnerSessionVerifier({brainDir:authBrainDir,clock:config.clock}),beginPasskey:input=>beginRealtimeConfigPasskey(brainDir,input),finishPasskey:input=>finishRealtimeConfigPasskey(brainDir,input)});
}
