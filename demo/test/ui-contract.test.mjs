import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const root=new URL('../public/',import.meta.url);
const read=name=>fs.readFileSync(new URL(name,root),'utf8');
test('workbench contains a deliberate human-reviewed handoff into trust workflow',()=>{
 const html=read('index.html'),js=read('workbench.js');
 assert.match(html,/id="trusted-response-from-alert"/);
 assert.match(js,/runLocal\(/);
 assert.match(js,/reviewStatus !== '有效告警'/);
 assert.match(js,/samples\.sqli/);
 assert.match(js,/api\/trust\/cases\/from-log/);
});
test('trust UI shows mandatory workbench intake status and safe demo reset',()=>{
 const html=read('trust.html'),js=read('trust.js');
 assert.match(html,/id="intake-state"/);assert.match(html,/id="reset-btn"/);
 assert.match(js,/state\.caseRecord\?\.intake\?\.verified===true/);
 assert.match(js,/\/api\/trust\/demo\/reset/);
});
test('both pages use external scripts and same-origin assets',()=>{
 const workbench=read('index.html'),trust=read('trust.html');
 assert.match(workbench,/<script src="workbench.js" defer><\/script>/);
 assert.match(trust,/<script src="trust.js" type="module" defer><\/script>/);
 assert.doesNotMatch(workbench,/<script>[^<]/i);
 assert.doesNotMatch(trust,/<script>[^<]/i);
});

test('trust center exposes credential inventory and explicit revocation control',()=>{
 const html=read('trust.html'),js=read('trust.js');
 assert.match(html,/id="credential-list"/);
 assert.match(js,/credentials\/.+\/revoke/);
 assert.match(js,/credential\.revoked/);
 assert.match(js,/state\.credentials\.some\(c=>!c\.revoked\)/);
});
