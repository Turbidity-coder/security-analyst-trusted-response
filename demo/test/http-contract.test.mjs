import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawn} from 'node:child_process';
import {demoCase} from '../backend/core.mjs';

const VALID_LOG='2026-11-07T10:05:31Z source_ip=203.0.113.77 method=GET path="/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users" status=403 user_agent="Mozilla/5.0" source=WAF';
const note='测试表明包含SQL注入特征，但没有确认攻击成功，只做模拟处置。';
const password='local-only-super-secret-passphrase';
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function unusedPort(){
  return new Promise((resolve,reject)=>{
    const server=net.createServer();server.once('error',reject);
    server.listen(0,'127.0.0.1',()=>{const port=server.address().port;server.close(()=>resolve(port))});
  });
}
async function start(initialCredentials=[]){
  const port=await unusedPort(),origin='http://localhost:'+port;
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'sa-trust-test-'));
  if(initialCredentials.length){
    const domain={version:1,cases:[structuredClone(demoCase)],actions:[],audit:[],sandboxBlocks:[]};
    fs.writeFileSync(path.join(tmp,'trust.json'),JSON.stringify({domain,credentials:initialCredentials}));
  }
  const proc=spawn(process.execPath,['backend/server.mjs'],{
    cwd:path.resolve(import.meta.dirname,'..'),
    env:{...process.env,TRUST_ORIGIN:origin,TRUST_RP_ID:'localhost',TRUST_PORT:String(port),
      TRUST_HOST:'127.0.0.1',TRUST_DEMO_PASSWORD:password,TRUST_DATA_DIR:tmp},
    stdio:'ignore'
  });
  let started=false;
  for(let i=0;i<50;i++){
    if(proc.exitCode!==null)break;
    try{const response=await fetch(origin+'/api/trust/health');if(response.ok){started=true;break}}catch{}
    await delay(50);
  }
  if(!started){proc.kill();throw Error('Failed to boot local sandbox server for API tests')}
  return {origin,proc,tmp};
}
async function call(origin,route,method='GET',body,headers={}){
  const response=await fetch(origin+route,{
    method,headers:{...(method==='POST'?{'Content-Type':'application/json','Origin':origin}:{}),...headers},
    body:body?JSON.stringify(body):undefined
  });
  return {status:response.status,data:await response.json(),headers:response.headers};
}
test('real local HTTP workflow: no bypass of workbench or key gate, reset requires new intake',async()=>{
  const {origin,proc,tmp}=await start();
  try{
    let response=await fetch(origin+'/trust.html');
    assert.equal(response.status,200);assert.match(await response.text(),/intake-state/);
    assert.match(response.headers.get('content-security-policy')||'',/script-src 'self'/);
    assert.doesNotMatch(response.headers.get('content-security-policy')||'',/unsafe-inline/);
    response=await fetch(origin+'/index.html');
    assert.equal(response.status,200);
    const workbenchHtml=await response.text();
    assert.match(workbenchHtml,/trusted-response-from-alert/);assert.match(workbenchHtml,/data-sample=\"sqli\"/);
    const workbenchCsp=response.headers.get('content-security-policy')||'';
    assert.match(workbenchCsp,/script-src 'self' 'sha256-B5gqh2LazLVI65f5Tzqk0uIGYDQi1PgYgUWGSmyN9l8='/);
    assert.doesNotMatch(workbenchCsp,/script-src[^;]*unsafe-inline/);
    assert.match(workbenchCsp,/style-src 'self' 'unsafe-inline'/);
    response=await fetch(origin+'/index.html.br.00.b64');assert.equal(response.status,404);
    response=await fetch(origin+'/backend/server.mjs');assert.equal(response.status,404);
    let result=await call(origin,'/api/trust/state');assert.equal(result.status,401);
    response=await fetch(origin+'/api/trust/login',{
      method:'POST',headers:{Origin:origin},body:JSON.stringify({password})
    });
    assert.equal(response.status,415);assert.equal((await response.json()).error,'JSON_REQUIRED');
    result=await call(origin,'/api/trust/login','POST',{password},{Origin:'http://wrong.example'});
    assert.equal(result.status,403);
    result=await call(origin,'/api/trust/login','POST',{password});
    assert.equal(result.status,200);
    const cookie=result.headers.get('set-cookie').split(';')[0],csrf=result.data.csrf;
    const auth={'Cookie':cookie,'X-CSRF-Token':csrf};
    result=await call(origin,'/api/trust/demo/reset','POST',{password},{Cookie:cookie});
    assert.equal(result.status,403);assert.equal(result.data.error,'CSRF_CHECK_FAILED');
    result=await call(origin,'/api/trust/register/options','POST',{},auth);
    if(result.status===503)assert.equal(result.data.error,'WEBAUTHN_LIBRARY_NOT_INSTALLED');
    else {assert.equal(result.status,200);assert.ok(result.data.options.challenge)}
    const reviewPath='/api/trust/cases/SA-DEMO-SQLI-001/review';
    result=await call(origin,'/api/trust/state','GET',undefined,auth);
    assert.equal(result.status,200);assert.equal(result.data.cases[0].intake,null);
    result=await call(origin,reviewPath,'POST',{decision:'confirmed',note},auth);
    assert.equal(result.status,409);assert.equal(result.data.error,'WORKBENCH_INTAKE_REQUIRED');
    result=await call(origin,'/api/trust/cases/from-log','POST',{
      log:'2026-11-07T10:05:31Z source_ip=198.51.100.1 type=FAKE unapproved log test'
    },auth);
    assert.equal(result.status,403);
    result=await call(origin,'/api/trust/cases/from-log','POST',{log:VALID_LOG},auth);
    assert.equal(result.status,200);
    result=await call(origin,reviewPath,'POST',{decision:'confirmed',note},auth);
    assert.equal(result.status,200);
    const actionPath='/api/trust/cases/SA-DEMO-SQLI-001/actions';
    result=await call(origin,actionPath,'POST',{type:'SIMULATE_BLOCK_IP'},auth);
    assert.equal(result.status,201);const actionId=result.data.action.id;
    result=await call(origin,'/api/trust/actions/'+actionId+'/auth-options','POST',{},auth);
    assert.equal(result.status,409);assert.equal(result.data.error,'NO_REGISTERED_SECURITY_KEY');
    result=await call(origin,'/api/trust/actions/'+actionId+'/authorize','POST',{assertion:{id:'fake'}},auth);
    assert.equal(result.status,409);
    result=await call(origin,'/api/trust/state','GET',undefined,auth);
    assert.equal(result.data.actions[0].status,'pending');assert.equal(result.data.sandboxBlocks.length,0);
    assert.equal(result.data.auditChainValid,true);
    result=await call(origin,'/api/trust/demo/reset','POST',{password:'not-the-password'},auth);
    assert.equal(result.status,403);
    result=await call(origin,'/api/trust/demo/reset','POST',{password},auth);
    assert.equal(result.status,200);
    result=await call(origin,'/api/trust/state','GET',undefined,auth);
    assert.equal(result.data.actions.length,0);assert.equal(result.data.sandboxBlocks.length,0);
    assert.equal(result.data.cases[0].intake,null);assert.equal(result.data.auditChainValid,true);
    result=await call(origin,reviewPath,'POST',{decision:'confirmed',note},auth);
    assert.equal(result.status,409);assert.equal(result.data.error,'WORKBENCH_INTAKE_REQUIRED');
  }finally{
    proc.kill('SIGTERM');fs.rmSync(tmp,{recursive:true,force:true});
  }
});

test('revoked FIDO2 credential is retained for audit but cannot authorize new actions',async()=>{
  const credential={id:'Y3JlZGVudGlhbC0x',ref:'credential-ref-1',owner:'demo-responder',publicKey:'ZmFrZQ==',
    counter:0,transports:[],deviceType:'singleDevice',backedUp:false};
  const {origin,proc,tmp}=await start([credential]);
  try{
    let result=await call(origin,'/api/trust/login','POST',{password});
    assert.equal(result.status,200);
    const auth={'Cookie':result.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':result.data.csrf};
    result=await call(origin,'/api/trust/state','GET',undefined,auth);
    assert.equal(result.data.credentials.length,1);assert.equal(result.data.credentials[0].revoked,false);
    result=await call(origin,'/api/trust/credentials/credential-ref-1/revoke','POST',{},auth);
    assert.equal(result.status,200);assert.equal(result.data.credential.revoked,true);
    result=await call(origin,'/api/trust/credentials/credential-ref-1/revoke','POST',{},auth);
    assert.equal(result.status,404);
    result=await call(origin,'/api/trust/cases/from-log','POST',{log:VALID_LOG},auth);
    assert.equal(result.status,200);
    result=await call(origin,'/api/trust/cases/SA-DEMO-SQLI-001/review','POST',{decision:'confirmed',note},auth);
    assert.equal(result.status,200);
    result=await call(origin,'/api/trust/cases/SA-DEMO-SQLI-001/actions','POST',{type:'SIMULATE_BLOCK_IP'},auth);
    assert.equal(result.status,201);
    result=await call(origin,'/api/trust/actions/'+result.data.action.id+'/auth-options','POST',{},auth);
    assert.equal(result.status,409);assert.equal(result.data.error,'NO_REGISTERED_SECURITY_KEY');
  }finally{proc.kill('SIGTERM');fs.rmSync(tmp,{recursive:true,force:true});}
});

test('server refuses the example password placeholder and non-loopback binding',async()=>{
  const run=env=>new Promise(resolve=>{
    const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'sa-config-test-'));
    const proc=spawn(process.execPath,['backend/server.mjs'],{
      cwd:path.resolve(import.meta.dirname,'..'),
      env:{...process.env,TRUST_ORIGIN:'http://localhost:18766',TRUST_RP_ID:'localhost',TRUST_PORT:'18766',
        TRUST_HOST:'127.0.0.1',TRUST_DEMO_PASSWORD:password,TRUST_DATA_DIR:tmp,...env},
      stdio:'ignore'
    });
    proc.once('exit',code=>{fs.rmSync(tmp,{recursive:true,force:true});resolve(code)});
  });
  const placeholder=await run({TRUST_DEMO_PASSWORD:'CHANGE_ME_REPLACE_WITH_A_UNIQUE_12_CHAR_PASSWORD'});
  assert.notEqual(placeholder,0);
  const publicBind=await run({TRUST_HOST:'0.0.0.0'});
  assert.notEqual(publicBind,0);
});
