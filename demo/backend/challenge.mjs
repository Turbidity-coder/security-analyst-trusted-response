import {DomainError} from './core.mjs';

/** One-time per-operation WebAuthn challenge state. In-memory by design for the local single-process demo. */
export class ChallengeLedger {
  constructor(now=()=>Date.now()){this.now=now;this.rows=new Map()}
  issue(key,{challenge,actorId,sessionId,digest,ttlMs=120000}){
    if(typeof challenge!=='string'||!challenge)throw new DomainError('INVALID_CHALLENGE',400);
    if(!Number.isFinite(ttlMs)||ttlMs<=0||ttlMs>120000)throw new DomainError('INVALID_CHALLENGE_TTL',400);
    this.rows.set(key,{challenge,actorId,sessionId,digest,expires:this.now()+ttlMs});
  }
  clearSession(sessionId){
    for(const [key,row] of this.rows)if(row.sessionId===sessionId)this.rows.delete(key);
  }
  consume(key,{actorId,sessionId,digest}){
    const row=this.rows.get(key);this.rows.delete(key);
    if(!row)throw new DomainError('CHALLENGE_EXPIRED_OR_USED',409);
    if(row.expires<=this.now())throw new DomainError('CHALLENGE_EXPIRED_OR_USED',409);
    if(row.actorId!==actorId || row.sessionId!==sessionId || row.digest!==digest)throw new DomainError('ACTION_BINDING_MISMATCH',403);
    return row.challenge;
  }
  clearSession(sessionId){
    for(const [key,row] of this.rows)if(row.sessionId===sessionId)this.rows.delete(key);
  }
}
