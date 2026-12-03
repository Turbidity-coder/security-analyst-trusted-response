import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {brotliCompressSync,constants} from 'node:zlib';

const root=path.resolve(import.meta.dirname,'..');
const publicDir=path.join(root,'public');
const manifestDir=path.join(root,'ui-assets');
const html=fs.readFileSync(path.join(publicDir,'index.html'));
const source=html.toString('utf8');
const script=source.match(/<script[^>]*>([\\s\\S]*?)<\\/script>/i);
if(!script||!script[1].trim())throw new Error('Expected the original inline workbench script');
const scriptHash=createHash('sha256').update(script[1]).digest('base64');
const compressed=brotliCompressSync(html,{params:{[constants.BROTLI_PARAM_QUALITY]:11}});
const encoded=compressed.toString('base64');
const chunks=[];
for(let i=0;i<encoded.length;i+=5000)chunks.push(encoded.slice(i,i+5000));
for(const file of fs.readdirSync(publicDir)){
  const match=file.match(/^index\\.html\\.br\\.(\\d+)\\.b64$/);
  if(match&&Number(match[1])>=chunks.length)fs.unlinkSync(path.join(publicDir,file));
}
chunks.forEach((chunk,i)=>fs.writeFileSync(path.join(publicDir,'index.html.br.'+String(i).padStart(2,'0')+'.b64'),chunk));
fs.mkdirSync(manifestDir,{recursive:true});
fs.writeFileSync(path.join(manifestDir,'workbench.manifest.json'),JSON.stringify({
  format:'brotli-base64-chunks',chunks:chunks.length,scriptHash
},null,2)+'\\n');
console.log('Packed original workbench:',html.length,'bytes →',compressed.length,'Brotli bytes →',chunks.length,'chunks');
console.log('Update verified script hash in the manifest; the server reads it at runtime:',scriptHash);
