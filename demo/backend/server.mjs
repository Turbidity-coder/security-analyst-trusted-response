import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes,timingSafeEqual} from 'node:crypto';
import {TrustDomain,DomainError,sha256} from './core.mjs';
import {ChallengeLedger} from './challenge.mjs';

// The WebAuthn library is loaded only by credential routes. Missing dependency fails closed.
async function webauthnProvider(){
  try{return await import('./webauthn.mjs')}
  catch(e){
    if(e.code==='ERR_MODULE_NOT_FOUND'||e.code==='MODULE_NOT_FOUND')throw new DomainError('WEBAUTHN_LIBRARY_NOT_INSTALLED',503);
    throw e;
  }
}

const here=path.dirname(fileURLToPath(import.meta.url));
const root=path.resolve(here,'..');
const publicDir=path.resolve(root,'public');
const dataDir=path.resolve(root,process.env.TRUST_DATA_DIR||'data');
const trustOrigin=process.env.TRUST_ORIGIN||'http://localhost:8765';
const originUrl=new URL(trustOrigin);
const host=process.env.TRUST_HOST||'127.0.0.1';
const port=Number(process.env.TRUST_PORT||8765);
const rpID=process.env.TRUST_RP_ID||originUrl.hostname;
const password=process.env.TRUST_DEMO_PASSWORD;

if(!['127.0.0.1','::1','localhost'].includes(host))throw new Error('DEMO_SERVER_LOOPBACK_ONLY: integrate behind your existing production auth backend');
if(!['http:','https:'].includes(originUrl.protocol)||originUrl.origin!==trustOrigin||originUrl.pathname!=='/'||originUrl.search||originUrl.hash)throw new Error('TRUST_ORIGIN must be an exact HTTP(S) origin without path, query or fragment');
if(!password||password.length<12||/CHANGE_ME|[<>]/.test(password))throw new Error('Please set TRUST_DEMO_PASSWORD to a new 12+ character local development password. No default password exists.');
if(originUrl.hostname!==rpID)throw new Error('TRUST_RP_ID must match TRUST_ORIGIN hostname for this demo');
if(!Number.isInteger(port)||port<1||port>65535)throw new Error('TRUST_PORT must be a valid TCP port');

fs.mkdirSync(dataDir,{recursive:true,mode:0o700});
const dbFile=path.join(dataDir,'trust.json');
let data;
try{data=JSON.parse(fs.readFileSync(dbFile,'utf8'))}
catch(e){
  if(e.code==='ENOENT')data={};
  else throw new Error('TRUST_DATA_CORRUPTED: refusing to start with unreadable or invalid persisted state',{cause:e});
}
const domain=new TrustDomain(data.domain?.version===1?data.domain:undefined);
const credentials=data.credentials===undefined?[]:data.credentials;
if(!Array.isArray(credentials)||credentials.some(c=>!c||typeof c.id!=='string'||typeof c.publicKey!=='string'||typeof c.owner!=='string'))throw new Error('TRUST_CREDENTIAL_STORE_INVALID: refusing to start with malformed credential records');
for(const credential of credentials)if(!credential.ref)credential.ref=randomBytes(18).toString('base64url');
if(!domain.verifyAudit())throw new Error('AUDIT_CHAIN_INVALID: refusing to start a sandbox with corrupted audit history');

const persist=()=>{
  const target=dbFile+'.tmp';
  fs.writeFileSync(target,JSON.stringify({domain:domain.db,credentials},null,2),{mode:0o600});
  fs.renameSync(target,dbFile);
};
const sessions=new Map();
const enrollmentChallenges=new Map();
const actionChallenges=new ChallengeLedger();
const attemptCounters=new Map();
const actor={id:'demo-responder',role:'responder'};
const rand=()=>randomBytes(32).toString('base64url');
const fail=(code,status=400)=>{throw new DomainError(code,status)};
const must=(condition,code,status=400)=>{if(!condition)fail(code,status)};
const COOKIE='sa_trust_sid';

function session(req){
  const raw=String(req.headers.cookie||'');
  const sid=raw.split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1);
  const s=sid?sessions.get(sid):null;
  if(s&&s.expires>Date.now())return s;
  if(sid){sessions.delete(sid);enrollmentChallenges.delete(sid);actionChallenges.clearSession(sid)}
  return null;
}
function verifyCsrf(req,s){
  must(s,'AUTH_REQUIRED',401);
  must(req.headers.origin===trustOrigin,'ORIGIN_CHECK_FAILED',403);
  const v=String(req.headers['x-csrf-token']||'');
  must(v.length===s.csrf.length&&timingSafeEqual(Buffer.from(v),Buffer.from(s.csrf)),'CSRF_CHECK_FAILED',403);
}
function write(res,status,obj,extra={}){
  const body=JSON.stringify(obj);
  res.writeHead(status,{
    'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',
    'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
    'X-Frame-Options':'DENY','Cross-Origin-Resource-Policy':'same-origin',...extra
  });
  res.end(body);
}
function bodyJson(req){
  return new Promise((resolve,reject)=>{
    const contentType=String(req.headers['content-type']||'').split(';')[0].trim().toLowerCase();
    if(contentType!=='application/json')return reject(new DomainError('JSON_REQUIRED',415));
    let size=0,parts=[],tooLarge=false,settled=false;
    req.on('data',chunk=>{
      if(tooLarge)return;
      size+=chunk.length;
      if(size>32000){
        tooLarge=true;parts=[];
        if(!settled){settled=true;reject(new DomainError('BODY_TOO_LARGE',413))}
        return;
      }
      parts.push(chunk);
    });
    req.on('end',()=>{
      if(tooLarge)return;
      try{
        const value=JSON.parse(Buffer.concat(parts).toString('utf8')||'{}');
        if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('JSON_OBJECT_REQUIRED');
        if(!settled){settled=true;resolve(value)}
      }catch{
        if(!settled){settled=true;reject(new DomainError('INVALID_JSON',400))}
      }
    });
    req.on('error',error=>{if(!settled){settled=true;reject(error)}});
  });
}
function publicCredential(c){return {ref:c.ref,id:c.id.slice(0,14)+'…',deviceType:c.deviceType,backedUp:c.backedUp,revoked:!!c.revokedAt}}
function sanitizeAction(a){
  return {...a,authorization:a.authorization?{
    method:a.authorization.method,actor:a.authorization.actor,at:a.authorization.at,
    credentialId:String(a.authorization.credentialId||'').slice(0,14)+'…'
  }:null};
}
function sanitizeState(){
  return {
    cases:domain.db.cases.map(c=>structuredClone(c)),
    actions:domain.db.actions.map(sanitizeAction),
    sandboxBlocks:domain.db.sandboxBlocks.map(x=>({...x})),
    audit:domain.db.audit.map(x=>{
      const details={...x.details};
      if(details.credentialId)details.credentialId=String(details.credentialId).slice(0,14)+'…';
      return {seq:x.seq,id:x.id,at:x.at,type:x.type,actor:x.actor,details,prev:x.prev,hash:x.hash};
    }),
    auditChainValid:domain.verifyAudit(),
    credentials:credentials.map(publicCredential)
  };
}
const ensureActor=req=>{
  const s=session(req);
  must(s,'AUTH_REQUIRED',401);
  return s;
};
function actionSpec(a){
  return {id:a.id,caseId:a.caseId,type:a.type,target:a.target,status:a.status,
    notice:'SANDBOX ONLY — no firewall or network policy is changed',boundDigest:a.boundDigest};
}

async function handleApi(req,res,url){
  const p=url.pathname,method=req.method;
  if(p==='/api/trust/health'&&method==='GET')return write(res,200,{status:'ok',mode:'SANDBOX_ONLY',rpID,origin:trustOrigin});
  if(p==='/api/trust/session'&&method==='GET'){
    const s=session(req);
    return write(res,200,{authenticated:!!s,actor:s?actor:null,csrf:s?.csrf||null,mode:'SANDBOX_ONLY'});
  }
  if(p==='/api/trust/login'&&method==='POST'){
    const source=req.socket.remoteAddress;
    must(['127.0.0.1','::1','::ffff:127.0.0.1'].includes(source),'LOGIN_ONLY_LOCALHOST',403);
    must(req.headers.origin===trustOrigin,'ORIGIN_CHECK_FAILED',403);
    const key=source;
    const attempt=attemptCounters.get(key)||{n:0,ts:Date.now()};
    if(Date.now()-attempt.ts>60000){attempt.n=0;attempt.ts=Date.now()}
    must(attempt.n<5,'LOGIN_RATE_LIMITED',429);
    const body=await bodyJson(req);
    const guess=Buffer.from(String(body.password||'')),secret=Buffer.from(password);
    const match=guess.length===secret.length&&timingSafeEqual(guess,secret);
    if(!match){attempt.n++;attemptCounters.set(key,attempt);return write(res,403,{error:'INVALID_LOGIN'})}
    attemptCounters.delete(key);
    const sid=rand(),csrf=rand();
    const current={sid,actor,csrf,expires:Date.now()+1800000};
    sessions.set(sid,current);
    domain.log('LOGIN',actor,{mode:'local_demo'});persist();
    const secure=originUrl.protocol==='https:'?'; Secure':'';
    return write(res,200,{authenticated:true,actor,csrf},{
      'Set-Cookie':COOKIE+'='+sid+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=1800'+secure
    });
  }

  const current=ensureActor(req);
  if(method!=='GET')verifyCsrf(req,current);
  if(p==='/api/trust/logout'&&method==='POST'){
    sessions.delete(current.sid);
    enrollmentChallenges.delete(current.sid);
    actionChallenges.clearSession(current.sid);
    domain.log('LOGOUT',actor);persist();
    const secure=originUrl.protocol==='https:'?'; Secure':'';
    return write(res,200,{ok:true},{'Set-Cookie':COOKIE+'=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'+secure});
  }
  if(p==='/api/trust/state'&&method==='GET')return write(res,200,sanitizeState());
  if(p==='/api/trust/cases/from-log'&&method==='POST'){
    const body=await bodyJson(req),raw=String(body.log||'');
    must(raw.length>30&&raw.length<=12000,'INVALID_LOG_SAMPLE',400);
    const expected='2026-11-07T10:05:31Z source_ip=203.0.113.77 method=GET path="/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users" status=403 user_agent="Mozilla/5.0" source=WAF';
    must(raw===expected,'ONLY_APPROVED_SYNTHETIC_SAMPLE_ALLOWED',403);
    const c=domain.activateFromWorkbench(actor,'SA-DEMO-SQLI-001',sha256(raw));
    persist();
    return write(res,200,{caseId:c.id,caseRevision:c.revision,source:'SERVER_VERIFIED_SAMPLE',sandboxOnly:true});
  }
  if(p==='/api/trust/demo/reset'&&method==='POST'){
    must(['127.0.0.1','::1','::ffff:127.0.0.1'].includes(req.socket.remoteAddress),'RESET_ONLY_LOCALHOST',403);
    const body=await bodyJson(req);
    const guess=Buffer.from(String(body.password||'')),secret=Buffer.from(password);
    must(guess.length===secret.length&&timingSafeEqual(guess,secret),'RESET_PASSWORD_INVALID',403);
    const c=domain.resetSandbox(actor,'SA-DEMO-SQLI-001');
    actionChallenges.rows.clear();persist();
    return write(res,200,{ok:true,caseId:c.id,notice:'SANDBOX_RESET_ONLY; workbench re-intake required'});
  }
  if(p==='/api/trust/register/options'&&method==='POST'){
    const {registrationOptions}=await webauthnProvider();
    const options=await registrationOptions({rpID,user:actor,credentials});
    enrollmentChallenges.set(current.sid,{value:options.challenge,expires:Date.now()+120000});
    return write(res,200,{options});
  }
  if(p==='/api/trust/register/verify'&&method==='POST'){
    const challenge=enrollmentChallenges.get(current.sid);
    enrollmentChallenges.delete(current.sid);
    must(challenge&&challenge.expires>Date.now(),'REGISTRATION_CHALLENGE_EXPIRED',409);
    const body=await bodyJson(req);
    const {registrationVerify}=await webauthnProvider();
    const credential=await registrationVerify({
      attestation:body.attestation,expectedChallenge:challenge.value,
      expectedOrigin:trustOrigin,rpID
    });
    must(!credentials.some(item=>item.id===credential.id),'ALREADY_REGISTERED',409);
    credential.owner=actor.id;credential.ref=rand();
    credentials.push(credential);
    domain.log('CREDENTIAL_REGISTERED',actor,{
      credentialId:credential.id.slice(0,14)+'…',deviceType:credential.deviceType
    });
    persist();
    return write(res,200,{ok:true,registered:publicCredential(credential)});
  }
  const credentialRevokeMatch=p.match(/^\/api\/trust\/credentials\/([\w-]+)\/revoke$/);
  if(credentialRevokeMatch&&method==='POST'){
    const credential=credentials.find(item=>item.ref===credentialRevokeMatch[1]&&item.owner===actor.id&&!item.revokedAt);
    must(credential,'CREDENTIAL_NOT_FOUND_OR_REVOKED',404);
    credential.revokedAt=new Date().toISOString();
    domain.log('CREDENTIAL_REVOKED',actor,{credentialRef:credential.ref,credentialId:credential.id.slice(0,14)+'…'});
    persist();return write(res,200,{ok:true,credential:publicCredential(credential)});
  }
  const reviewMatch=p.match(/^\/api\/trust\/cases\/([\w-]+)\/review$/);
  if(reviewMatch&&method==='POST'){
    const body=await bodyJson(req);
    const c=domain.review(actor,reviewMatch[1],body.decision,body.note);
    persist();return write(res,200,{case:c});
  }
  const applyMatch=p.match(/^\/api\/trust\/cases\/([\w-]+)\/actions$/);
  if(applyMatch&&method==='POST'){
    const body=await bodyJson(req);
    const action=domain.apply(actor,applyMatch[1],body.type);
    persist();return write(res,201,{action:actionSpec(action)});
  }
  const optionMatch=p.match(/^\/api\/trust\/actions\/([\w-]+)\/auth-options$/);
  if(optionMatch&&method==='POST'){
    const action=domain.ensureAuthorizable(actor,optionMatch[1]);
    const mine=credentials.filter(item=>item.owner===actor.id&&!item.revokedAt);
    must(mine.length>0,'NO_REGISTERED_SECURITY_KEY',409);
    const {authOptions}=await webauthnProvider();
    const options=await authOptions({rpID,credentials:mine});
    actionChallenges.issue(action.id,{
      challenge:options.challenge,actorId:actor.id,sessionId:current.sid,digest:action.boundDigest
    });
    domain.log('ACTION_CHALLENGE_ISSUED',actor,{actionId:action.id,digest:action.boundDigest});
    persist();
    return write(res,200,{options,action:actionSpec(action)});
  }
  const authorizeMatch=p.match(/^\/api\/trust\/actions\/([\w-]+)\/authorize$/);
  if(authorizeMatch&&method==='POST'){
    const actionId=authorizeMatch[1];
    const action=domain.ensureAuthorizable(actor,actionId);
    const challenge=actionChallenges.consume(actionId,{
      actorId:actor.id,sessionId:current.sid,digest:action.boundDigest
    });
    const body=await bodyJson(req);
    const credential=credentials.find(item=>item.id===body.assertion?.id&&item.owner===actor.id&&!item.revokedAt);
    must(credential,'UNKNOWN_CREDENTIAL',403);
    const {authVerify}=await webauthnProvider();
    const verified=await authVerify({
      assertion:body.assertion,expectedChallenge:challenge,
      expectedOrigin:trustOrigin,rpID,credential
    });
    credential.counter=verified.newCounter;
    const finalAction=domain.executeVerified(actor,actionId,verified);
    persist();
    return write(res,200,{
      ok:true,action:actionSpec(finalAction),auditEvent:domain.db.audit.at(-1),
      sandboxBlocks:domain.db.sandboxBlocks
    });
  }
  const cancelMatch=p.match(/^\/api\/trust\/actions\/([\w-]+)\/cancel$/);
  if(cancelMatch&&method==='POST'){
    const action=domain.reject(actor,cancelMatch[1],'operator_cancelled');
    persist();return write(res,200,{action:actionSpec(action)});
  }
  fail('NOT_FOUND',404);
}

function staticServe(req,res,url){
  if(req.method!=='GET'&&req.method!=='HEAD')return write(res,405,{error:'METHOD_NOT_ALLOWED'});
  let requested;
  try{requested=decodeURIComponent(url.pathname==='/'?'/index.html':url.pathname)}
  catch{return write(res,400,{error:'BAD_PATH_ENCODING'})}
  if(/^\/index\.html\.br\.\d+\.b64$/.test(requested))return write(res,404,{error:'NOT_FOUND'});
  if(requested==='/index.html'){
    const workbenchManifest=JSON.parse(fs.readFileSync(path.join(root,'ui-assets','workbench.manifest.json'),'utf8'));
    if(!Number.isInteger(workbenchManifest.chunks)||workbenchManifest.chunks<1||workbenchManifest.chunks>100||
       !/^[A-Za-z0-9+/=]+$/.test(workbenchManifest.scriptHash||''))return write(res,500,{error:'WORKBENCH_ASSET_INVALID'});
    const packed=Array.from({length:workbenchManifest.chunks},(_,i)=>fs.readFileSync(
      path.join(publicDir,'index.html.br.'+String(i).padStart(2,'0')+'.b64'),'utf8'
    ).trim()).join('');
    const body=Buffer.from(packed,'base64');
    res.writeHead(200,{
      'Content-Type':'text/html; charset=utf-8','Content-Encoding':'br','Content-Length':body.length,
      'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
      'X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=()',
      'Cross-Origin-Resource-Policy':'same-origin',
      'Content-Security-Policy':`default-src 'self'; script-src 'self' 'sha256-${workbenchManifest.scriptHash}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://localhost:* http://127.0.0.1:* https:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
    });
    if(req.method==='HEAD')return res.end();
    return res.end(body);
  }
  const full=path.resolve(publicDir,'.'+requested);
  if(full!==publicDir&&!full.startsWith(publicDir+path.sep))return write(res,403,{error:'BAD_PATH'});
  let stat;
  try{stat=fs.statSync(full)}catch{return write(res,404,{error:'NOT_FOUND'})}
  if(!stat.isFile())return write(res,404,{error:'NOT_FOUND'});
  const ext=path.extname(full).toLowerCase();
  const mime={
    '.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8',
    '.css':'text/css; charset=utf-8','.png':'image/png','.jpg':'image/jpeg',
    '.svg':'image/svg+xml'
  }[ext]||'application/octet-stream';
  res.writeHead(200,{
    'Content-Type':mime,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
    'Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
    'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Resource-Policy':'same-origin',
    'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  });
  if(req.method==='HEAD')return res.end();
  fs.createReadStream(full).pipe(res);
}

const server=http.createServer({headersTimeout:10000,requestTimeout:15000,keepAliveTimeout:5000},async(req,res)=>{
  try{
    const url=new URL(req.url,trustOrigin);
    if(url.pathname.startsWith('/api/trust/'))await handleApi(req,res,url);
    else staticServe(req,res,url);
  }catch(error){
    if(req.url?.startsWith('/api/trust/actions/')&&req.url?.includes('/authorize')){
      const actorForAudit=session(req)?.actor;
      domain.log('AUTHORIZATION_REJECTED',actorForAudit||null,{
        actionId:req.url.split('/')[4]||null,
        reason:error instanceof DomainError?error.code:'WEBAUTHN_FAILED'
      });
      persist();
    }
    const status=error instanceof DomainError?error.status:500;
    const code=error instanceof DomainError?error.code:'UNEXPECTED_ERROR';
    if(status>=500)console.error('[internal]',error.message);
    write(res,status,{error:code});
  }
});
server.maxHeadersCount=50;
server.listen(port,host,()=>console.log('Security Analyst trusted response demo: '+trustOrigin+' (bind '+host+':'+port+')'));
