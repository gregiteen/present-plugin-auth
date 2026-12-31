import test from 'node:test';
import assert from 'node:assert/strict';
import {createUseOnlyBroker,describeUseOnlyOperations} from '../src/use-only-broker.mjs';
import {previewPasswordCsv} from '../src/password-import-preview.mjs';
const origin='https://api.github.com', operation='github.rate-limit', fixture='synthetic-not-a-provider-token';
const now=123456789;
const req={operation,credentialRef:'fixture-ref',grantId:'fixture-grant'};
const grant={grantId:req.grantId,credentialRef:req.credentialRef,principalId:'fixture-user',projectId:'fixture-project',operation,origin,scope:'github:rate-limit',active:true,issuedAt:now-1000,expiresAt:now+1000};
function setup(overrides={}){
 let calls=0,reads=0;const events=[];
 const deps={verifyPrincipal:async()=>({verified:true,principalId:grant.principalId,projectId:grant.projectId}),readGrant:async()=>grant,
 readUseOnlyCredential:async()=>{reads++;return {custody:'use-only',credentialRef:req.credentialRef,origin,projectId:grant.projectId,provider:'github',value:fixture};},
 appendAudit:async e=>{events.push(e);return true;},
 transport:async (url,opts)=>{calls++;assert.equal(url,origin+'/rate_limit');assert.equal(opts.redirect,'error');assert.equal(opts.method,'GET');assert.equal(opts.headers.Authorization,'Bearer '+fixture);
 const response=new Response(JSON.stringify({resources:{core:{limit:100,remaining:90,used:10,reset:now,extra:fixture}},ignored:fixture}));Object.defineProperty(response,'url',{value:url});return response;},clock:()=>now,...overrides};
 return {broker:createUseOnlyBroker(deps),events,counts:()=>({calls,reads})};
}
test('fixed operation; only numeric projection; receipt contains no credential or provider body',async()=>{
 const s=setup(), result=await s.broker.run(req,{});
 assert.equal(result.ok,true);assert.deepEqual(result.result,{limit:100,remaining:90,used:10,reset:now});
 assert.deepEqual(s.counts(),{calls:1,reads:1});assert.equal(s.events.length,2);
 assert.ok(!JSON.stringify([result,s.events]).includes(fixture));assert.equal(describeUseOnlyOperations()[0].qualification,'synthetic-only');
});
test('arbitrary URL, command, headers, secret ref and operation injection fail closed',async()=>{
 const s=setup();for(const r of [{...req,url:'https://example.invalid'},{...req,operation:'arbitrary'},{...req,credentialRef:'../secret'},{...req,headers:{}},{...req,command:'curl'}])assert.equal((await s.broker.run(r,{})).code,'invalid_request');
 assert.deepEqual(s.counts(),{calls:0,reads:0});
});
test('unverified principal and wrong, expired, revoked or broad grants prevent credential read',async()=>{
 for(const patch of [{principalId:'other'},{projectId:'other'},{origin:'https://example.invalid'},{scope:'*'},{expiresAt:now},{revoked:true},{expiresAt:now+900001},{credentialRef:'other'}]){
  const s=setup({readGrant:async()=>({...grant,...patch})});assert.equal((await s.broker.run(req,{})).code,'grant_denied');assert.deepEqual(s.counts(),{calls:0,reads:0});
 }
 const s=setup({verifyPrincipal:async()=>({verified:false})});assert.equal((await s.broker.run(req,{})).code,'principal_denied');assert.deepEqual(s.counts(),{calls:0,reads:0});
});
test('ordinary vault and wrong-origin values denied, no network',async()=>{
 for(const p of [{custody:'legacy'},{origin:'https://example.invalid'},{projectId:'other'},{provider:'other'},{value:'bad\r\nheader'}]){
  const s=setup({readUseOnlyCredential:async()=>({custody:'use-only',credentialRef:req.credentialRef,origin,projectId:grant.projectId,provider:'github',value:fixture,...p})});
  assert.equal((await s.broker.run(req,{})).code,'custody_denied');assert.equal(s.counts().calls,0);
 }
});
test('revocation rechecked immediately before dispatch and before response release',async()=>{
 let n=0;const a=setup({readGrant:async()=>++n===1?grant:{...grant,revoked:true}});
 assert.equal((await a.broker.run(req,{})).code,'grant_denied');assert.equal(a.counts().calls,0);
 n=0;const b=setup({readGrant:async()=>++n<3?grant:{...grant,revoked:true}});
 assert.equal((await b.broker.run(req,{})).code,'grant_denied');assert.equal(b.counts().calls,1);
});
test('audit unavailable prevents dispatch; failures never echo provider errors',async()=>{
 const a=setup({appendAudit:async()=>false});assert.equal((await a.broker.run(req,{})).code,'audit_unavailable');assert.deepEqual(a.counts(),{calls:0,reads:0});
 const b=setup({transport:async()=>{throw Error(fixture);}});const result=await b.broker.run(req,{});assert.equal(result.code,'operation_failed');assert.ok(!JSON.stringify([result,b.events]).includes(fixture));
});
test('redirect or unexpected URL fails closed',async()=>{
 const a=setup({transport:async()=>new Response(fixture)});assert.equal((await a.broker.run(req,{})).code,'provider_unavailable');
});
test('oversized and malformed provider data denied',async()=>{
 for(const body of ['x'.repeat(65537),JSON.stringify({resources:{core:{limit:1,remaining:2,used:0,reset:1}}})]){
  const s=setup({transport:async()=>{const r=new Response(body);Object.defineProperty(r,'url',{value:origin+'/rate_limit'});return r;}});
  assert.equal((await s.broker.run(req,{})).code,'provider_response_invalid');
 }
});
test('CSV preview is redacted, handles quoted commas and lines, collision and duplicate counts',()=>{
 const csv='name,url,username,password,note\r\n"Example, Inc",https://example.invalid/path,alice,"first\nsecond","private note"\r\nX,https://example.invalid/other,alice,different,\r\nY,https://other.invalid,bob,'+fixture+',\r\nZ,http://unsafe.invalid,carl,x,';
 const r=previewPasswordCsv(csv,{existing:[{origin:'https://other.invalid',username:'bob'}]});
 assert.deepEqual(r,{ok:true,mode:'preview-only',importEnabled:false,accepted:1,invalid:1,duplicates:1,collisions:1,rows:4});
 for(const v of ['example.invalid','alice','first','bob',fixture,'private note'])assert.ok(!JSON.stringify(r).includes(v));
});
test('CSV malformed, extraneous columns, duplicate header, embedded NUL and insecure URL fail without data output',()=>{
 for(const csv of ['url,username,password\nhttps://example.invalid,u,p','name,url,username,password,password\nx,https://example.invalid,u,p,p','name,url,username,password,unknown\nx,https://example.invalid,u,p,x','name,url,username,password\nx,https://example.invalid,u,"unfinished']){
  const r=previewPasswordCsv(csv);assert.equal(r.ok,false);assert.equal(r.importEnabled,false);
 }
 for(const url of ['https://u:p@example.invalid','https://evil%40example.invalid','file:///tmp/a','https://example.invalid\\evil']){
  const r=previewPasswordCsv('name,url,username,password\nx,'+url+',u,p');assert.equal(r.invalid,1);
 }
 assert.equal(previewPasswordCsv('x'.repeat(1048577)).ok,false);
});
