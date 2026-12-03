// Safe offline preflight. Does not read or print credentials, tokens, or passwords.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const require=createRequire(import.meta.url);
const project=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const major=Number(process.versions.node.split('.')[0]);
console.log('Security Analyst · Trusted Response V2 environment preflight');
console.log('Node:',process.version);
if(major<22){console.error('ERROR: Node.js 22 or newer is required.');process.exitCode=1;}
try{require.resolve('@simplewebauthn/server');console.log('WebAuthn library: available')}catch{
 console.log('WebAuthn library: MISSING — registration and key authorization fail closed with 503.');
 console.log('Action: npm install --no-audit --fund=false in a networked, trusted development environment.');
}
console.log('Env file:',fs.existsSync(path.join(project,'.env'))?'present (contents not shown)':'missing; copy .env.example and set a new local password');
console.log('Site files:',fs.existsSync(path.join(project,'public/index.html')) && fs.existsSync(path.join(project,'public/trust.html'))?'present':'missing');
console.log('Production warning: loopback sandbox only; do not expose this server or demo login/reset routes.');
