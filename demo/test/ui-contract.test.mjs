import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import zlib from 'node:zlib';
import {createHash} from 'node:crypto';

const root=new URL('../public/',import.meta.url);
const read=name=>fs.readFileSync(new URL(name,root),'utf8');
const manifest=JSON.parse(fs.readFileSync(new URL('../ui-assets/workbench.manifest.json',import.meta.url),'utf8'));
const readWorkbench=()=>{
  const packed=Array.from({length:manifest.chunks},(_,i)=>read('index.html.br.'+String(i).padStart(2,'0')+'.b64').trim()).join('');
  return zlib.brotliDecompressSync(Buffer.from(packed,'base64')).toString('utf8');
};

test('original full workbench keeps the human-reviewed handoff and local analysis flow',()=>{
 const html=readWorkbench();
 assert.match(html,/id="trusted-response-from-alert"/);
 assert.match(html,/data-sample="sqli"/);
 assert.match(html,/id="run-local"/);
 assert.match(html,/data-review="有效告警"/);
 assert.match(html,/api\/trust\/cases\/from-log/);
 const markupOnly=html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi,'');
 assert.doesNotMatch(markupOnly,/<[a-z][^>]*\son[a-z]+\s*=/i);
 const inline=html.match(/<script[^>]*>([\s\S]*?)<\/script>/i);
 assert.ok(inline,'original workbench inline script must remain present');
 const hash=createHash('sha256').update(inline[1]).digest('base64');
 assert.equal(hash,manifest.scriptHash);
 const server=fs.readFileSync(new URL('../backend/server.mjs',import.meta.url),'utf8');
 assert.match(server,/workbenchManifest\.scriptHash/,'server CSP must use the workbench manifest script hash');
});

test('trust UI shows mandatory workbench intake status and safe demo reset',()=>{
 const html=read('trust.html'),js=read('trust.js');
 assert.match(html,/id="intake-state"/);assert.match(html,/id="reset-btn"/);
 assert.match(js,/state\.caseRecord\?\.intake\?\.verified===true/);
 assert.match(js,/\/api\/trust\/demo\/reset/);
});

test('workbench styles are the only inline allowance; trust UI stays fully external',()=>{
 const trust=read('trust.html'),js=read('trust.js');
 const server=fs.readFileSync(new URL('../backend/server.mjs',import.meta.url),'utf8');
 assert.match(trust,/<link rel="stylesheet" href="trust.css">/);
 assert.match(trust,/<script src="trust.js" type="module" defer><\/script>/);
 assert.doesNotMatch(trust,/<script>[^<]/i);
 assert.match(server,/script-src 'self' 'sha256-/);
 assert.doesNotMatch(server,/script-src[^;]*unsafe-inline/);
});

test('trust center exposes credential inventory and explicit revocation control',()=>{
 const html=read('trust.html'),js=read('trust.js');
 assert.match(html,/id="credential-list"/);
 assert.match(js,/credentials\/.+\/revoke/);
 assert.match(js,/credential\.revoked/);
 assert.match(js,/state\.credentials\.some\(c=>!c\.revoked\)/);
});
