import test from 'node:test';
import assert from 'node:assert/strict';
import {TrustDomain,DomainError,sha256,operationDigest} from '../backend/core.mjs';
const alice={id:'demo-responder',role:'responder'};
const bob={id:'another-responder',role:'responder'};
const viewer={id:'read-only',role:'viewer'};
const CASE='SA-DEMO-SQLI-001';
const note='经人工核对，这是固定的 SQL 注入攻击尝试样本，并非成功入侵证明。';
const raises=(fn,code)=>assert.throws(fn,e=>e instanceof DomainError&&e.code===code);
const activate=domain=>domain.activateFromWorkbench(alice,CASE,sha256('approved synthetic sample'));
const ready=()=>{
 const domain=new TrustDomain();activate(domain);domain.review(alice,CASE,'confirmed',note);
 const action=domain.apply(alice,CASE,'SIMULATE_BLOCK_IP');return {d:domain,a:action};
};
test('requires human review before high-risk action',()=>{
 const d=new TrustDomain();activate(d);raises(()=>d.apply(alice,CASE,'SIMULATE_BLOCK_IP'),'CASE_NOT_CONFIRMED');
 assert.equal(d.db.sandboxBlocks.length,0);
});
test('rejects false positive and needs-evidence cases',()=>{
 for(const decision of ['false_positive','needs_evidence']){
   const d=new TrustDomain();activate(d);d.review(alice,CASE,decision,note);
   raises(()=>d.apply(alice,CASE,'SIMULATE_BLOCK_IP'),'CASE_NOT_CONFIRMED');
 }
});
test('only privileged operator can submit or execute',()=>{
 const d=new TrustDomain();raises(()=>d.review(viewer,CASE,'confirmed',note),'INSUFFICIENT_ROLE');
 const {d:d2,a}=ready();
 raises(()=>d2.executeVerified(viewer,a.id,{verified:true,userVerified:true,credentialId:'key'}),'INSUFFICIENT_ROLE');
 raises(()=>d2.executeVerified(bob,a.id,{verified:true,userVerified:true,credentialId:'key'}),'WRONG_OPERATOR');
});
test('WebAuthn verification is mandatory for execution',()=>{
 const {d,a}=ready();
 raises(()=>d.executeVerified(alice,a.id,{verified:false,userVerified:true,credentialId:'key'}),'WEBAUTHN_VERIFICATION_REQUIRED');
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:false,credentialId:'key'}),'WEBAUTHN_VERIFICATION_REQUIRED');
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:true}),'CREDENTIAL_REQUIRED');
 assert.equal(d.db.sandboxBlocks.length,0);
});
test('target tampering is rejected at authorization',()=>{
 const {d,a}=ready();a.target='198.51.100.50';
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'key'}),'OUT_OF_SANDBOX_TARGET');
 assert.equal(d.db.sandboxBlocks.length,0);
});
test('review mutation invalidates pending action; cannot silently overwrite review',()=>{
 const {d,a}=ready();raises(()=>d.review(alice,CASE,'false_positive',note),'PENDING_ACTION_REQUIRES_CANCEL');
 assert.equal(d.action(a.id).status,'pending');
});
test('verified operation executes once only and leaves audited sandbox trace',()=>{
 const {d,a}=ready();const output=d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'test-key'});
 assert.equal(output.status,'executed');assert.equal(output.execution.mode,'SANDBOX_ONLY');
 assert.equal(d.db.sandboxBlocks.length,1);assert.ok(d.verifyAudit());
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'test-key'}),'ACTION_NOT_PENDING');
 assert.equal(d.db.sandboxBlocks.length,1);
});
test('audit chain detects unauthorized modification of stored entries',()=>{
 const {d,a}=ready();d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'test-key'});
 assert.ok(d.verifyAudit());d.db.audit[0].details.caseId='TAMPERED';assert.equal(d.verifyAudit(),false);
});
test('rejects unsupported action and short review notes',()=>{
 const d=new TrustDomain();activate(d);raises(()=>d.review(alice,CASE,'confirmed','太短'),'REVIEW_NOTE_TOO_SHORT');
 d.review(alice,CASE,'confirmed',note);raises(()=>d.apply(alice,CASE,'ACTUAL_FIREWALL_BLOCK'),'UNSUPPORTED_ACTION');
});
test('case action binds immutable evidence hash and revision',()=>{
 const {d,a}=ready();assert.equal(a.boundDigest,operationDigest(a,d.case(CASE)));
 d.case(CASE).evidence.push('FAKE EXTRA EVIDENCE');
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'test-key'}),'ACTION_BINDING_CHANGED');
});
test('only sandbox allowlist target is accepted',()=>{
 const d=new TrustDomain();activate(d);d.review(alice,CASE,'confirmed',note);d.case(CASE).ip='8.8.8.8';
 raises(()=>d.apply(alice,CASE,'SIMULATE_BLOCK_IP'),'OUT_OF_SANDBOX_TARGET');
});
test('cancelled action never executes',()=>{
 const {d,a}=ready();d.reject(alice,a.id,'cancelled');
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'test-key'}),'ACTION_NOT_PENDING');
});
test('a case cannot be reviewed until the workbench has submitted the verified sample',()=>{
 const d=new TrustDomain();
 raises(()=>d.review(alice,CASE,'confirmed',note),'WORKBENCH_INTAKE_REQUIRED');
 raises(()=>d.apply(alice,CASE,'SIMULATE_BLOCK_IP'),'WORKBENCH_INTAKE_REQUIRED');
 assert.equal(d.db.actions.length,0);
});
test('verified workbench intake unlocks review and binds the source log digest',()=>{
 const d=new TrustDomain();const hash=sha256('approved synthetic sample');
 d.activateFromWorkbench(alice,CASE,hash);d.review(alice,CASE,'confirmed',note);
 const a=d.apply(alice,CASE,'SIMULATE_BLOCK_IP');
 assert.equal(d.case(CASE).intake.logHash,hash);
 d.case(CASE).intake.logHash=sha256('tampered log');
 raises(()=>d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'key'}),'ACTION_BINDING_CHANGED');
});
test('sandbox reset retains audit, removes actions, and forces new intake before another run',()=>{
 const {d,a}=ready();d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'key'});
 const count=d.db.audit.length;d.resetSandbox(alice,CASE);
 assert.equal(d.db.actions.length,0);assert.equal(d.db.sandboxBlocks.length,0);
 assert.ok(d.db.audit.length>count);assert.ok(d.verifyAudit());
 raises(()=>d.review(alice,CASE,'confirmed',note),'WORKBENCH_INTAKE_REQUIRED');
 activate(d);d.review(alice,CASE,'confirmed',note);assert.ok(d.apply(alice,CASE,'SIMULATE_BLOCK_IP'));
});
test('a new workbench submission cannot silently overwrite a pending or executed action',()=>{
 const {d,a}=ready();raises(()=>activate(d),'CASE_ACTION_ALREADY_EXISTS');
 d.executeVerified(alice,a.id,{verified:true,userVerified:true,credentialId:'key'});
 raises(()=>activate(d),'CASE_ACTION_ALREADY_EXISTS');
});
test('only responder role may activate and reset sandbox',()=>{
 const d=new TrustDomain();
 raises(()=>d.activateFromWorkbench(viewer,CASE,sha256('approved synthetic sample')),'INSUFFICIENT_ROLE');
 raises(()=>d.resetSandbox(viewer,CASE),'INSUFFICIENT_ROLE');
});
test('changing the reviewed decision details after action creation invalidates the binding',()=>{
 const {d,a}=ready();d.case(CASE).review.note='A different review rationale';
 raises(()=>d.ensureAuthorizable(alice,a.id),'ACTION_BINDING_CHANGED');
});
test('changing the case target after action creation is rejected at authorization',()=>{
 const {d,a}=ready();d.case(CASE).ip='198.51.100.99';
 raises(()=>d.ensureAuthorizable(alice,a.id),'OUT_OF_SANDBOX_TARGET');
});
