import test from 'node:test';
import assert from 'node:assert/strict';
import {ChallengeLedger} from '../backend/challenge.mjs';
import {DomainError} from '../backend/core.mjs';
const errorIs=code=>e=>e instanceof DomainError&&e.code===code;
test('challenge is bound to operator and action digest',()=>{
  const ledger=new ChallengeLedger(()=>1000);
  ledger.issue('action-1',{challenge:'signed-random-challenge',actorId:'alice',digest:'sha256-operation'});
  assert.throws(()=>ledger.consume('action-1',{actorId:'bob',digest:'sha256-operation'}),errorIs('ACTION_BINDING_MISMATCH'));
  assert.throws(()=>ledger.consume('action-1',{actorId:'alice',digest:'sha256-operation'}),errorIs('CHALLENGE_EXPIRED_OR_USED'));
});
test('challenge expiry is enforced',()=>{
  let clock=1000;const ledger=new ChallengeLedger(()=>clock);
  ledger.issue('a',{challenge:'abc',actorId:'alice',digest:'d',ttlMs:100});
  clock=1100;assert.throws(()=>ledger.consume('a',{actorId:'alice',digest:'d'}),errorIs('CHALLENGE_EXPIRED_OR_USED'));
});
test('one successful consumption cannot be replayed',()=>{
  const ledger=new ChallengeLedger(()=>1000);ledger.issue('a',{challenge:'abc',actorId:'alice',digest:'d'});
  assert.equal(ledger.consume('a',{actorId:'alice',digest:'d'}),'abc');
  assert.throws(()=>ledger.consume('a',{actorId:'alice',digest:'d'}),errorIs('CHALLENGE_EXPIRED_OR_USED'));
});
test('altered digest consumes and invalidates challenge',()=>{
  const ledger=new ChallengeLedger(()=>1000);ledger.issue('a',{challenge:'abc',actorId:'alice',digest:'original'});
  assert.throws(()=>ledger.consume('a',{actorId:'alice',digest:'new-value'}),errorIs('ACTION_BINDING_MISMATCH'));
  assert.throws(()=>ledger.consume('a',{actorId:'alice',digest:'original'}),errorIs('CHALLENGE_EXPIRED_OR_USED'));
});
test('same operator in a second browser session cannot consume the first session challenge',()=>{
  const ledger=new ChallengeLedger();
  ledger.issue('action-one',{challenge:'a-valid-challenge',actorId:'op',sessionId:'session-one',digest:'hash'});
  assert.throws(()=>ledger.consume('action-one',{actorId:'op',sessionId:'session-two',digest:'hash'}),
    e=>e instanceof DomainError&&e.code==='ACTION_BINDING_MISMATCH');
  assert.throws(()=>ledger.consume('action-one',{actorId:'op',sessionId:'session-one',digest:'hash'}),
    e=>e instanceof DomainError&&e.code==='CHALLENGE_EXPIRED_OR_USED');
});
test('logout clears all challenges bound to that browser session',()=>{
  const ledger=new ChallengeLedger();
  ledger.issue('a',{challenge:'challenge-a',actorId:'op',sessionId:'session-one',digest:'hash'});
  ledger.issue('b',{challenge:'challenge-b',actorId:'op',sessionId:'session-two',digest:'hash'});
  ledger.clearSession('session-one');
  assert.throws(()=>ledger.consume('a',{actorId:'op',sessionId:'session-one',digest:'hash'}),errorIs('CHALLENGE_EXPIRED_OR_USED'));
  assert.equal(ledger.consume('b',{actorId:'op',sessionId:'session-two',digest:'hash'}),'challenge-b');
});

test('logout clears all challenges bound to that browser session',()=>{
  const ledger=new ChallengeLedger();
  ledger.issue('a',{challenge:'challenge-a',actorId:'op',sessionId:'session-one',digest:'hash'});
  ledger.issue('b',{challenge:'challenge-b',actorId:'op',sessionId:'session-two',digest:'hash'});
  ledger.clearSession('session-one');
  assert.throws(()=>ledger.consume('a',{actorId:'op',sessionId:'session-one',digest:'hash'}),errorIs('CHALLENGE_EXPIRED_OR_USED'));
  assert.equal(ledger.consume('b',{actorId:'op',sessionId:'session-two',digest:'hash'}),'challenge-b');
});
