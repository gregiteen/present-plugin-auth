// Isolate every Auth test from the operator's keys and browser/home files.
// Test subprocesses must never inherit provider credentials, native keychain
// fallback, or the operator's secrets master/password carrier.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
const root=fs.mkdtempSync(path.join(os.tmpdir(),'auth-isolated-suite-'));
try{
 const home=path.join(root,'home'),tmp=path.join(root,'tmp'),brain=path.join(home,'.agent','skills','total-recall');
 fs.mkdirSync(home,{mode:0o700});fs.mkdirSync(tmp,{mode:0o700});fs.mkdirSync(brain,{recursive:true,mode:0o700});
 const env={PATH:process.env.PATH,HOME:home,USER:'fixture',LOGNAME:'fixture',TMPDIR:tmp,CI:'1',TR_SECRETS_NO_KEYCHAIN:'1',TR_ENV_FILE:path.join(root,'nonexistent.env'),TR_SECRETS_BRAIN:brain,_TR_TEST_BRAIN_DIR:brain,_TR_TEST_AGENT_DIR:path.join(home,'.agent'),CODEX_HOME:path.join(home,'.codex'),TR_PACKAGE_ROOT:path.resolve('node_modules/total-recall-brain')};
 const nodeTests=fs.readdirSync('test').filter(n=>n.endsWith('.test.mjs')).map(n=>path.join('test',n));
 for(const args of [['--test',...nodeTests],[path.resolve('node_modules/vitest/vitest.mjs'),'run','test']]){
  const r=spawnSync(process.execPath,args,{env,stdio:'inherit'});
  if(r.status!==0){process.exitCode=r.status??1;break;}
 }
}finally{fs.rmSync(root,{recursive:true,force:true});}
