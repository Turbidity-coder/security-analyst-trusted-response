import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawn} from 'node:child_process';
import {chromium} from 'playwright';

const password='e2e-local-only-secret-password';
const reviewNote='经人工核验，请求存在 SQL 注入尝试特征，但 403 不能证明攻击成功；本次仅验证沙盒授权流程。';
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function unusedPort(){
  return new Promise((resolve,reject)=>{
    const server=net.createServer();server.once('error',reject);
    server.listen(0,'127.0.0.1',()=>{const port=server.address().port;server.close(()=>resolve(port))});
  });
}
async function startServer(){
  const port=await unusedPort(),origin='http://localhost:'+port;
  const dataDir=fs.mkdtempSync(path.join(os.tmpdir(),'sa-trust-e2e-'));
  const proc=spawn(process.execPath,['backend/server.mjs'],{
    cwd:path.resolve(import.meta.dirname,'..'),
    env:{...process.env,TRUST_ORIGIN:origin,TRUST_RP_ID:'localhost',TRUST_PORT:String(port),
      TRUST_HOST:'127.0.0.1',TRUST_DEMO_PASSWORD:password,TRUST_DATA_DIR:dataDir},
    stdio:'ignore'
  });
  let ready=false;
  for(let i=0;i<80;i++){
    if(proc.exitCode!==null)break;
    try{const response=await fetch(origin+'/api/trust/health');if(response.ok){ready=true;break}}catch{}
    await wait(100);
  }
  if(!ready){proc.kill();fs.rmSync(dataDir,{recursive:true,force:true});throw new Error('Sandbox server did not become ready')}
  return {origin,proc,dataDir};
}

const {origin,proc,dataDir}=await startServer();
let browser;
try{
  browser=await chromium.launch({headless:true});
  const context=await browser.newContext();
  const page=await context.newPage();
  page.on('dialog',dialog=>dialog.accept());
  const cdp=await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
    protocol:'ctap2',transport:'usb',hasResidentKey:true,hasUserVerification:true,
    isUserVerified:true,automaticPresenceSimulation:true
  }});

  await page.goto(origin+'/trust.html');
  await page.locator('#dev-password').fill(password);
  await page.locator('#login-btn').click();
  await page.waitForFunction(()=>document.querySelector('#login-badge')?.textContent.includes('已登录'));

  await page.locator('#register-btn').click();
  await page.waitForFunction(()=>document.querySelector('#credential-count')?.textContent.includes('1'),{timeout:30000});

  await page.goto(origin+'/');
  await page.locator('[data-sample="sqli"]').click();
  await page.locator('#run-local').click();
  await page.locator('[data-review="有效告警"]').click();
  await page.locator('#trusted-response-from-alert').click();
  await page.waitForURL('**/trust.html?case=*');
  await page.locator('#review-note').fill(reviewNote);
  await page.locator('#review-btn').click();
  await page.waitForFunction(()=>document.querySelector('#review-state')?.textContent.includes('confirmed'));

  await page.locator('#apply-btn').click();
  await page.waitForFunction(()=>document.querySelector('#action-badge')?.textContent==='pending');
  await page.locator('#authorize-btn').click();
  await page.waitForFunction(()=>document.querySelector('#execution-result')?.textContent.includes('沙盒模拟封禁记录'),{timeout:30000});

  const state=await page.evaluate(async()=>{
    const response=await fetch('/api/trust/state',{credentials:'same-origin',cache:'no-store'});
    return response.json();
  });
  assert.equal(state.auditChainValid,true);
  assert.equal(state.actions.length,1);
  assert.equal(state.actions[0].status,'executed');
  assert.equal(state.actions[0].execution.mode,'SANDBOX_ONLY');
  assert.equal(state.sandboxBlocks.length,1);
  assert.ok(state.audit.some(row=>row.type==='ACTION_EXECUTED_SANDBOX'));
  assert.equal(state.credentials.length,1);
  console.log('PASS: browser workbench → server intake → human review → FIDO2 UV → sandbox execution → audit');
  await cdp.send('WebAuthn.removeVirtualAuthenticator',{authenticatorId});
  await context.close();
}finally{
  if(browser)await browser.close();
  proc.kill('SIGTERM');
  fs.rmSync(dataDir,{recursive:true,force:true});
}
