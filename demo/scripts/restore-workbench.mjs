import fs from 'node:fs';
import path from 'node:path';
import {brotliDecompressSync} from 'node:zlib';

const root=path.resolve(import.meta.dirname,'..');
const publicDir=path.join(root,'public');
const manifest=JSON.parse(fs.readFileSync(path.join(root,'ui-assets','workbench.manifest.json'),'utf8'));
const packed=Array.from({length:manifest.chunks},(_,i)=>
  fs.readFileSync(path.join(publicDir,'index.html.br.'+String(i).padStart(2,'0')+'.b64'),'utf8').trim()
).join('');
const html=brotliDecompressSync(Buffer.from(packed,'base64'));
fs.writeFileSync(path.join(publicDir,'index.html'),html);
console.log('Restored original workbench to public/index.html');
console.log('Pinned inline script hash:',manifest.scriptHash);
