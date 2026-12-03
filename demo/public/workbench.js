'use strict';
const samples = {
  sqli: '2026-11-07T10:05:31Z source_ip=203.0.113.77 method=GET path="/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users" status=403 user_agent="Mozilla/5.0" source=WAF'
};
let analysisReady = false;
let reviewStatus = '待复核';
const $ = id => document.getElementById(id);
const show = (message, kind = '') => {
  const box = $('analysis-result');
  box.textContent = message;
  box.className = 'result ' + kind;
};
function runLocal() {
  const raw = samples.sqli;
  analysisReady = true;
  reviewStatus = '待复核';
  $('manual-review').value = '待复核';
  $('submit-alert').disabled = true;
  const suspicious = /UNION%20SELECT|UNION SELECT/i.test(raw);
  show(suspicious
    ? '规则观察：请求路径包含 UNION SELECT 类 SQL 注入特征；WAF 返回 403。当前只能判断为疑似攻击尝试，不能据此确认利用成功。请操作员检查证据并作出人工标记。'
    : '未发现本演示规则关注的特征。', 'info');
}
$('run-analysis').addEventListener('click', runLocal);
$('manual-review').addEventListener('change', () => {
  reviewStatus = $('manual-review').value;
  $('submit-alert').disabled = !(analysisReady && reviewStatus === '有效告警');
  if (reviewStatus === '误报') show('人工标记为误报：不会允许提交处置。', 'warn');
  else if (reviewStatus === '有效告警' && analysisReady) show('已人工标记为有效告警尝试（不代表攻击成功）。可以提交固定样本进入服务端验证。', 'info');
  else show('等待人工复核；尚不能提交处置。');
});
$('submit-alert').addEventListener('click', async () => {
  if (!analysisReady || reviewStatus !== '有效告警') {
    show('必须先完成规则分析并由操作员标记为有效告警。', 'error');
    return;
  }
  try {
    const sessionResponse = await fetch('/api/trust/session', {credentials: 'same-origin', cache: 'no-store'});
    const session = await sessionResponse.json();
    if (!session.authenticated) {
      show('请先登录演示操作员会话，再返回本页提交。', 'warn');
      $('trusted-response-from-alert').scrollIntoView({behavior: 'smooth'});
      return;
    }
    const response = await fetch('/api/trust/cases/from-log', {
      method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf},
      body: JSON.stringify({log: samples.sqli})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'HTTP_' + response.status);
    show('服务端已验证固定合成样本，事件编号 ' + result.caseId + '。现在进入可信处置中心进行人工复核。', 'success');
    window.location.href = '/trust.html';
  } catch (error) {
    show('提交未完成：' + error.message, 'error');
  }
});
