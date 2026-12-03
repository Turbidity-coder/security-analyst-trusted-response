'use strict';
const $=id=>document.getElementById(id);
const value=id=>$(id).value;
const state={csrf:null,caseRecord:null,action:null,credentials:[],loggedIn:false};
const b64ToBytes=s=>{
  let t=s.replace(/-/g,'+').replace(/_/g,'/');t+='='.repeat((4-t.length%4)%4);
  const raw=atob(t);return Uint8Array.from(raw,c=>c.charCodeAt(0));
};
const bytesToB64=b=>{
  let s='';for(const x of new Uint8Array(b))s+=String.fromCharCode(x);
  return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
};
const toRegistrationRequest=o=>{
  if(window.PublicKeyCredential?.parseCreationOptionsFromJSON)return window.PublicKeyCredential.parseCreationOptionsFromJSON(o);
  return {...o,challenge:b64ToBytes(o.challenge),user:{...o.user,id:b64ToBytes(o.user.id)},
    excludeCredentials:(o.excludeCredentials||[]).map(x=>({...x,id:b64ToBytes(x.id)}))};
};
const toAuthRequest=o=>{
  if(window.PublicKeyCredential?.parseRequestOptionsFromJSON)return window.PublicKeyCredential.parseRequestOptionsFromJSON(o);
  return {...o,challenge:b64ToBytes(o.challenge),allowCredentials:(o.allowCredentials||[]).map(x=>({...x,id:b64ToBytes(x.id)}))};
};
const serializeCred=cred=>{
  if(cred.toJSON)return cred.toJSON();
  const base={id:cred.id,rawId:bytesToB64(cred.rawId),type:cred.type,authenticatorAttachment:cred.authenticatorAttachment,
    clientExtensionResults:cred.getClientExtensionResults?.()||{}};
  const r=cred.response;
  if(r.attestationObject)return {...base,response:{clientDataJSON:bytesToB64(r.clientDataJSON),attestationObject:bytesToB64(r.attestationObject),transports:r.getTransports?.()||[]}};
  return {...base,response:{clientDataJSON:bytesToB64(r.clientDataJSON),authenticatorData:bytesToB64(r.authenticatorData),signature:bytesToB64(r.signature),userHandle:r.userHandle?bytesToB64(r.userHandle):null}};
};
async function api(path,opts={}){
  const method=opts.method||'GET';const headers={'Accept':'application/json'};
  if(method!=='GET')headers['Content-Type']='application/json';
  if(method!=='GET'&&path!=='/api/trust/login')headers['X-CSRF-Token']=state.csrf||'';
  const res=await fetch(path,{method,headers,credentials:'same-origin',cache:'no-store',body:opts.body?JSON.stringify(opts.body):undefined});
  let body;try{body=await res.json()}catch{body={error:'BAD_SERVER_RESPONSE'}}
  if(!res.ok)throw Error(body.error||'HTTP_'+res.status);
  return body;
}
function post(path,body={}){return api(path,{method:'POST',body})}
function toast(message){const box=$('toast');box.textContent=message;box.classList.add('show');clearTimeout(toast.timer);toast.timer=setTimeout(()=>box.classList.remove('show'),4300)}
function text(id,txt){$(id).textContent=txt??'—'}
function enabled(id,condition){$(id).disabled=!condition}
function showError(error){toast('未执行：'+error.message);text('execution-result','安全操作未执行：'+error.message);$('execution-result').className='result error'}
function render(){
  enabled('logout-btn',state.loggedIn);enabled('login-btn',!state.loggedIn);
  enabled('register-btn',state.loggedIn);enabled('review-btn',state.loggedIn&&state.caseRecord?.intake?.verified===true);
  enabled('reset-btn',state.loggedIn);
  text('login-badge',state.loggedIn?'已登录 · responder':'未登录');
  text('credential-count',state.credentials.filter(c=>!c.revoked).length+' 把有效密钥');
  const keyList=$('credential-list');keyList.replaceChildren();
  if(!state.credentials.length){const empty=document.createElement('div');empty.className='empty';empty.textContent='尚未注册安全密钥';keyList.append(empty)}
  for(const credential of state.credentials){
    const row=document.createElement('div');row.className='credential-row';
    const label=document.createElement('span');label.textContent=credential.id+' · '+(credential.deviceType||'authenticator')+(credential.revoked?' · 已撤销':' · 有效');row.append(label);
    if(!credential.revoked){const revoke=document.createElement('button');revoke.type='button';revoke.className='btn';revoke.textContent='撤销';
      revoke.addEventListener('click',async()=>{try{if(!confirm('撤销此安全密钥？撤销后它不能再授权新的处置操作。'))return;await post('/api/trust/credentials/'+encodeURIComponent(credential.ref)+'/revoke');await refresh();toast('安全密钥已撤销')}catch(error){showError(error)}});row.append(revoke)}
    keyList.append(row);
  }
  text('register-hint',state.loggedIn?'高风险操作需要一把支持用户验证的 FIDO2 安全密钥':'请先登录');
  const c=state.caseRecord;
  if(c){
    text('case-id',c.id);text('case-risk',c.risk==='high'?'高风险 · 待人工复核':c.risk);text('case-ip',c.ip);text('case-title',c.title);
    const list=$('evidence-list');list.replaceChildren();
    for(const item of c.evidence||[]){const li=document.createElement('li');li.textContent=item;list.append(li)}
    text('intake-state',c.intake?.verified?'已从工作台验证并接入（'+new Date(c.intake.at).toLocaleString('zh-CN')+'）｜日志 SHA-256：'+c.intake.logHash.slice(0,16)+'…':'尚未从告警工作台提交验证样本。请返回首页运行规则、人工标记并提交固定样本。');
    text('review-state',c.review?'已复核：'+c.review.decision+' · '+c.review.actor:'尚未人工复核');
    text('action-target',c.ip);
  }else{
    text('case-id','—');text('case-risk','—');text('case-ip','—');text('case-title','请先登录并从工作台接入样本');
    text('intake-state','尚未登录或尚未接入告警。');text('review-state','尚未人工复核');text('action-target','—');$('evidence-list').replaceChildren();
  }
  const a=state.action;
  text('action-badge',a?.status||'未创建');
  text('action-digest',a?.boundDigest||'等待创建处置申请');
  enabled('apply-btn',state.loggedIn&&!!c&&c.intake?.verified===true&&c.review?.decision==='confirmed'&&!a);
  enabled('authorize-btn',state.loggedIn&&!!a&&a.status==='pending'&&state.credentials.some(c=>!c.revoked));
  enabled('cancel-btn',state.loggedIn&&!!a&&a.status==='pending');
  if(!a){text('execution-result','尚未执行任何操作');$('execution-result').className='result'}
  if(a?.status==='executed'){
    text('execution-result','WebAuthn 用户验证 + 服务端授权已通过。已创建沙盒模拟封禁记录；真实防火墙未发生任何变更。');
    $('execution-result').className='result ok';
  }
}
function renderAudit(db){
  const audit=$('audit-list');audit.replaceChildren();
  const rows=[...(db.audit||[])].reverse().slice(0,15);
  if(!rows.length){const item=document.createElement('div');item.className='empty';item.textContent='暂无审计记录';audit.append(item)}
  for(const row of rows){
    const item=document.createElement('div');item.className='audit-item';
    const title=document.createElement('strong');title.textContent='#'+row.seq+' · '+row.type;
    const meta=document.createElement('small');meta.textContent=new Date(row.at).toLocaleString('zh-CN')+' · '+row.actor+' · '+(row.details.actionId||row.details.caseId||'');
    item.append(title,meta);audit.append(item);
  }
  const sandbox=$('sandbox-list');sandbox.replaceChildren();
  if(!db.sandboxBlocks?.length){const item=document.createElement('div');item.className='empty';item.textContent='暂无沙盒处置';sandbox.append(item)}
  else for(const entry of db.sandboxBlocks){const item=document.createElement('div');item.className='audit-item';item.textContent='✓ '+entry.target+' · '+entry.mode+' · '+entry.actionId.slice(0,8);sandbox.append(item)}
  if(!db.auditChainValid)toast('警告：审计链完整性校验未通过，请停止演示并排查本地数据');
}
async function refresh(){
  const session=await api('/api/trust/session');
  state.loggedIn=!!session.authenticated;state.csrf=session.csrf;
  if(!state.loggedIn){state.caseRecord=null;state.action=null;state.credentials=[];render();renderAudit({audit:[],sandboxBlocks:[],auditChainValid:true});return}
  const db=await api('/api/trust/state');state.credentials=db.credentials||[];
  state.caseRecord=(db.cases||[]).find(c=>c.id==='SA-DEMO-SQLI-001');
  state.action=(db.actions||[]).find(a=>a.caseId===state.caseRecord?.id&&['pending','executed'].includes(a.status))||null;
  render();renderAudit(db);
}
$('login-btn').addEventListener('click',async()=>{
  try{const password=value('dev-password');const result=await post('/api/trust/login',{password});
    $('dev-password').value='';state.csrf=result.csrf;await refresh();toast('演示操作员已登录');}
  catch(error){showError(error)}
});
$('logout-btn').addEventListener('click',async()=>{try{await post('/api/trust/logout');await refresh();toast('已退出')}catch(error){showError(error)}});
$('register-btn').addEventListener('click',async()=>{
  try{
    if(!window.isSecureContext||!navigator.credentials?.create)throw Error('需要 localhost 或 HTTPS 安全上下文及支持 WebAuthn 的浏览器');
    const result=await post('/api/trust/register/options');
    const credential=await navigator.credentials.create({publicKey:toRegistrationRequest(result.options)});
    if(!credential)throw Error('已取消密钥注册');
    await post('/api/trust/register/verify',{attestation:serializeCred(credential)});
    await refresh();toast('安全密钥已注册');
  }catch(error){showError(error)}
});
$('review-btn').addEventListener('click',async()=>{
  try{await post('/api/trust/cases/'+state.caseRecord.id+'/review',{decision:value('review-decision'),note:value('review-note')});
    await refresh();toast('人工复核已保存到服务端，绑定到此告警版本');}
  catch(error){showError(error)}
});
$('apply-btn').addEventListener('click',async()=>{
  try{const c=state.caseRecord;if(!confirm('创建模拟处置申请？\n告警：'+c.id+'\n目标：'+c.ip+'\n不会修改真实防火墙。'))return;
    await post('/api/trust/cases/'+c.id+'/actions',{type:'SIMULATE_BLOCK_IP'});await refresh();toast('已创建与告警绑定的操作申请');}
  catch(error){showError(error)}
});
$('authorize-btn').addEventListener('click',async()=>{
  try{
    const action=state.action;if(!action||action.status!=='pending')throw Error('没有待授权操作');
    if(!window.isSecureContext||!navigator.credentials?.get)throw Error('需要 HTTPS/localhost 和支持 WebAuthn 的浏览器');
    if(!confirm('请用已注册的安全密钥确认此高风险操作：\n'+action.type+'\n目标 '+action.target+'\n操作摘要 '+action.boundDigest+'\n仅模拟处置。'))return;
    const result=await post('/api/trust/actions/'+action.id+'/auth-options');
    if(result.action.boundDigest!==action.boundDigest||result.action.target!==action.target)throw Error('操作内容已发生变化，拒绝继续');
    const credential=await navigator.credentials.get({publicKey:toAuthRequest(result.options)});
    if(!credential)throw Error('用户已取消密钥验证');
    await post('/api/trust/actions/'+action.id+'/authorize',{assertion:serializeCred(credential)});
    await refresh();toast('已完成安全密钥验证、权限校验和沙盒处置');
  }catch(error){showError(error)}
});
$('cancel-btn').addEventListener('click',async()=>{try{await post('/api/trust/actions/'+state.action.id+'/cancel');await refresh();toast('已取消操作申请')}catch(error){showError(error)}});
$('refresh-btn').addEventListener('click',async()=>{try{await refresh()}catch(error){showError(error)}});
$('reset-btn').addEventListener('click',async()=>{
  try{
    if(!confirm('重置隔离沙盒？所有处置申请与模拟封禁将被清除，审计历史会保留。下一轮必须重新从工作台导入测试样本。'))return;
    await post('/api/trust/demo/reset',{password:value('reset-password')});
    $('reset-password').value='';await refresh();toast('沙盒已重置：请回到告警工作台，重新启动完整处置流程');
  }catch(error){$('reset-password').value='';showError(error)}
});
function theme(light){
  document.body.classList.toggle('light',light);
  const logo=document.querySelector('.brand img');
  if(logo)logo.src=light?'assets/iris-mark-light.svg':'assets/iris-mark-dark.svg';
  try{localStorage.setItem('sa-theme',light?'light':'dark')}catch{}
}
$('theme-toggle').addEventListener('click',()=>theme(!document.body.classList.contains('light')));
let savedTheme='dark';try{savedTheme=localStorage.getItem('sa-theme')||'dark'}catch{}
theme(savedTheme==='light');refresh().catch(showError);
