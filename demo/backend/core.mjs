import {createHash, randomUUID} from 'node:crypto';

export class DomainError extends Error {
  constructor(code, status=409, message=code) {super(message);this.name='DomainError';this.code=code;this.status=status;}
}
export const sha256 = x => createHash('sha256').update(typeof x==='string'?x:JSON.stringify(x)).digest('hex');
export const demoCase = Object.freeze({
  id:'SA-DEMO-SQLI-001', source:'SERVER_SEEDED_SANDBOX',
  origin:'WAF / test environment', title:'SQL 注入攻击特征（隔离演示样本）',
  ip:'203.0.113.77', risk:'high', category:'SQL_INJECTION_ATTEMPT',
  status:'review_required', revision:1,
  evidence:[
    'HTTP URL 存在 UNION SELECT 相关注入特征',
    'WAF 返回 403；不能据此直接断定攻击已被成功拦截',
    '缺少后端应用和数据库审计，因此不能判定攻击已成功'
  ],
  notes:'测试用 TEST-NET-3 文档地址，绝不执行真实封禁。',
  review:null,
  intake:null
});
const ALLOWED_TYPES = new Set(['SIMULATE_BLOCK_IP']);
const RESPONDER_ROLES = new Set(['responder','admin']);
function must(cond,code,status=409){if(!cond)throw new DomainError(code,status)}
export function assertResponder(actor) {must(actor && RESPONDER_ROLES.has(actor.role),'INSUFFICIENT_ROLE',403)}
export function operationDigest(action,caseRecord){
  return sha256({v:2,actionId:action.id,caseId:action.caseId,type:action.type,target:action.target,
    initiator:action.initiator,caseRevision:action.caseRevision,caseSource:caseRecord.source,
    caseIp:caseRecord.ip,risk:caseRecord.risk,evidenceHash:sha256(caseRecord.evidence),
    intakeHash:caseRecord.intake?.logHash||null,reviewHash:caseRecord.review?sha256(caseRecord.review):null,
    createdAt:action.createdAt});
}
function makeBase(){return {version:1,cases:[structuredClone(demoCase)],actions:[],audit:[],sandboxBlocks:[]}}
export class TrustDomain {
  constructor(data){this.db=data?structuredClone(data):makeBase();}
  case(id){const c=this.db.cases.find(x=>x.id===id);must(c,'CASE_NOT_FOUND',404);return c}
  action(id){const a=this.db.actions.find(x=>x.id===id);must(a,'ACTION_NOT_FOUND',404);return a}
  log(type,actor,details={}) {
    const prev=this.db.audit.at(-1)?.hash||'GENESIS';
    const row={seq:this.db.audit.length+1,id:randomUUID(),at:new Date().toISOString(),type,actor:actor?.id||'system',details,prev};
    row.hash=sha256(row);this.db.audit.push(row);return row;
  }
  list(actor){must(actor,'UNAUTHENTICATED',401);return {cases:this.db.cases,actions:this.db.actions,sandboxBlocks:this.db.sandboxBlocks,audit:this.db.audit.slice(-30)};}
  activateFromWorkbench(actor,caseId,logHash){
    assertResponder(actor);const c=this.case(caseId);
    must(c.source==='SERVER_SEEDED_SANDBOX','UNTRUSTED_CASE_SOURCE',403);
    must(typeof logHash==='string' && /^[0-9a-f]{64}$/.test(logHash),'INVALID_INTAKE_HASH',400);
    must(!this.db.actions.some(a=>a.caseId===caseId && ['pending','executed'].includes(a.status)),'CASE_ACTION_ALREADY_EXISTS',409);
    c.intake={verified:true,from:'workbench',logHash,actor:actor.id,at:new Date().toISOString()};
    c.review=null;c.revision++;
    this.log('WORKBENCH_CASE_VERIFIED',actor,{caseId,caseRevision:c.revision,logHash});
    return c;
  }
  resetSandbox(actor,caseId){
    assertResponder(actor);const c=this.case(caseId);
    must(c.source==='SERVER_SEEDED_SANDBOX','UNTRUSTED_CASE_SOURCE',403);
    const ids=new Set(this.db.actions.filter(a=>a.caseId===caseId).map(a=>a.id));
    this.db.actions=this.db.actions.filter(a=>a.caseId!==caseId);
    this.db.sandboxBlocks=this.db.sandboxBlocks.filter(x=>!ids.has(x.actionId));
    c.review=null;c.intake=null;c.revision++;
    this.log('DEMO_SANDBOX_RESET',actor,{caseId,caseRevision:c.revision,removedActionCount:ids.size});
    return c;
  }
  review(actor,caseId,decision,note){
    assertResponder(actor);const c=this.case(caseId);
    must(c.intake?.verified===true && c.intake.from==='workbench','WORKBENCH_INTAKE_REQUIRED',409);
    must(['confirmed','false_positive','needs_evidence'].includes(decision),'INVALID_REVIEW',400);
    must(typeof note==='string'&&note.trim().length>=12,'REVIEW_NOTE_TOO_SHORT',400);
    must(!this.db.actions.some(a=>a.caseId===c.id&&a.status==='pending'),'PENDING_ACTION_REQUIRES_CANCEL',409);
    c.review={decision,note:note.trim().slice(0,2000),actor:actor.id,at:new Date().toISOString()};
    c.revision++;this.log('CASE_REVIEWED',actor,{caseId,decision,caseRevision:c.revision});return c;
  }
  apply(actor,caseId,type){
    assertResponder(actor);const c=this.case(caseId);
    must(c.intake?.verified===true && c.intake.from==='workbench','WORKBENCH_INTAKE_REQUIRED',409);
    must(ALLOWED_TYPES.has(type),'UNSUPPORTED_ACTION',400);
    must(c.review?.decision==='confirmed','CASE_NOT_CONFIRMED',409);
    must(c.risk==='high','CASE_NOT_HIGH_RISK',409);
    must(c.source==='SERVER_SEEDED_SANDBOX','UNTRUSTED_CASE_SOURCE',403);
    must(c.ip==='203.0.113.77','OUT_OF_SANDBOX_TARGET',403);
    must(!this.db.actions.some(a=>a.caseId===caseId&&['pending','executed'].includes(a.status)),'ALREADY_REQUESTED',409);
    const a={id:randomUUID(),caseId,type,target:c.ip,initiator:actor.id,caseRevision:c.revision,
      createdAt:new Date().toISOString(),status:'pending',authorization:null,execution:null};
    a.boundDigest=operationDigest(a,c);
    this.db.actions.push(a);
    this.log('ACTION_CREATED',actor,{actionId:a.id,caseId:a.caseId,type,target:a.target,digest:a.boundDigest});
    return a;
  }
  ensureAuthorizable(actor,actionId){
    assertResponder(actor);const a=this.action(actionId);const c=this.case(a.caseId);
    must(a.status==='pending','ACTION_NOT_PENDING',409);
    must(a.initiator===actor.id,'WRONG_OPERATOR',403);
    must(c.intake?.verified===true && c.intake.from==='workbench','WORKBENCH_INTAKE_REQUIRED',409);
    must(c.review?.decision==='confirmed','CASE_NOT_CONFIRMED',409);
    must(c.source==='SERVER_SEEDED_SANDBOX','UNTRUSTED_CASE_SOURCE',403);
    must(c.risk==='high','CASE_NOT_HIGH_RISK',409);
    must(c.ip==='203.0.113.77' && a.target===c.ip,'OUT_OF_SANDBOX_TARGET',403);
    must(c.revision===a.caseRevision && operationDigest(a,c)===a.boundDigest,'ACTION_BINDING_CHANGED',409);
    return a;
  }
  executeVerified(actor,actionId,verification){
    const a=this.ensureAuthorizable(actor,actionId);
    must(verification?.verified===true&&verification?.userVerified===true,'WEBAUTHN_VERIFICATION_REQUIRED',403);
    must(typeof verification.credentialId==='string'&&verification.credentialId.length>0,'CREDENTIAL_REQUIRED',403);
    a.status='executed';a.authorization={method:'WebAuthn/FIDO2',actor:actor.id,credentialId:verification.credentialId,at:new Date().toISOString()};
    a.execution={mode:'SANDBOX_ONLY',result:'SIMULATED_BLOCK',at:new Date().toISOString()};
    this.db.sandboxBlocks.push({actionId:a.id,caseId:a.caseId,target:a.target,mode:'SIMULATED_BLOCK'});
    this.log('ACTION_EXECUTED_SANDBOX',actor,{actionId:a.id,caseId:a.caseId,target:a.target,credentialId:verification.credentialId,mode:'SANDBOX_ONLY'});
    return a;
  }
  reject(actor,actionId,reason){
    const a=this.ensureAuthorizable(actor,actionId);a.status='cancelled';
    this.log('ACTION_CANCELLED',actor,{actionId,reason:String(reason||'').slice(0,120)});return a;
  }
  verifyAudit(){
    let prev='GENESIS';for(const row of this.db.audit){const {hash,...r}=row;if(r.prev!==prev||hash!==sha256(r))return false;prev=hash;}return true;
  }
}
