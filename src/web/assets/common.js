let STATE = {
  nodes: [],
  outbound_groups: [],
  subscriptions: [],
  groups: [],
  active_node_tag: '',
  tproxy_enabled: false
};
let POLL_TIMER = null;
const VALID_POLL_MS = [1000, 2000, 5000, 10000];
let POLL_MS = 5000;
let APP_BOOTED = false;
let ON_STATUS_UPDATE = null;
let CAN_POLL_FN = null;

function fmtTs(d = new Date()) {
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}_${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function fmtUnix(u) {
  if (!u) return '从未';
  return fmtTs(new Date(u * 1000));
}
function fmtBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}
function fmtSpeed(bps) {
  const v = Math.max(0, Math.round(bps || 0));
  return fmtBytes(v) + '/s';
}
function fmtDur(s) {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + '天' : '') + (h ? h + '小时' : '') + m + '分';
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function subNameById(id) {
  const found = (STATE.subscriptions || []).find(x => x.id === id);
  return found ? found.name : id;
}

function toast(msg, type = 'ok') {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'toast show ' + type;
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove('show'), 3200);
}

function redirectToLogin() {
  if (window.location.pathname === '/login') return;
  const next = window.location.pathname + window.location.search;
  window.location.replace('/login?next=' + encodeURIComponent(next));
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: {'Content-Type': 'application/json', ...(opts.headers || {})},
    ...opts
  });
  if (res.status === 401) {
    redirectToLogin();
    throw new Error('登录已失效');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('请求失败: ' + res.status));
  return data;
}

function getTheme() {
  try { return localStorage.getItem('zxproxy_theme') === 'dark' ? 'dark' : 'light'; }
  catch { return 'light'; }
}
function applyTheme(t) {
  const isDark = t === 'dark';
  if (isDark) document.documentElement.setAttribute('data-theme', 'dark');
  else document.documentElement.removeAttribute('data-theme');
  try { localStorage.setItem('zxproxy_theme', isDark ? 'dark' : 'light'); } catch {}
  document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
    btn.textContent = isDark ? '☀️ 亮色' : '🌙 暗色';
  });
}
function toggleTheme() {
  applyTheme(getTheme() === 'dark' ? 'light' : 'dark');
}

function isInteractingInside(el) {
  if (!el) return false;
  const active = document.activeElement;
  if (!active || !el.contains(active)) return false;
  const tag = active.tagName;
  return tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA';
}

function openModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.add('show');
}
function closeModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.remove('show');
}
document.addEventListener('click', e => {
  if (e.target && e.target.classList && e.target.classList.contains('modal-mask')) {
    e.target.classList.remove('show');
  }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    const open = document.querySelectorAll('.modal-mask.show');
    if (open.length) open[open.length - 1].classList.remove('show');
  }
});

function getPollMs() {
  try {
    const v = parseInt(localStorage.getItem('zxproxy_poll_ms') || '5000', 10);
    return VALID_POLL_MS.includes(v) ? v : 5000;
  } catch { return 5000; }
}
function syncPollSelect() {
  const sel = document.getElementById('poll-interval-sel');
  if (sel) sel.value = String(POLL_MS);
}
function onPollIntervalChange(val) {
  const v = parseInt(val, 10);
  POLL_MS = VALID_POLL_MS.includes(v) ? v : 5000;
  try { localStorage.setItem('zxproxy_poll_ms', String(POLL_MS)); } catch {}
  scheduleNextPoll();
}
function stopPolling() {
  if (POLL_TIMER) { clearTimeout(POLL_TIMER); POLL_TIMER = null; }
}
function scheduleNextPoll() {
  stopPolling();
  if (!APP_BOOTED || document.hidden) return;
  POLL_TIMER = setTimeout(async () => {
    const canPoll = !CAN_POLL_FN || CAN_POLL_FN();
    if (canPoll && !document.hidden) {
      await refreshStatus();
    }
    scheduleNextPoll();
  }, POLL_MS);
}
document.addEventListener('visibilitychange', () => {
  if (!APP_BOOTED) return;
  if (document.hidden) {
    stopPolling();
  } else {
    const canPoll = !CAN_POLL_FN || CAN_POLL_FN();
    if (canPoll) refreshStatus();
    scheduleNextPoll();
  }
});
window.addEventListener('pagehide', () => {
  APP_BOOTED = false;
  stopPolling();
});

function renderHeader(s) {
  const host = window.location.hostname || '192.168.0.1';
  const mixedEl = document.getElementById('mixed-entry');
  if (mixedEl) mixedEl.textContent = host + ':' + (s.mixed_port || 2334);
  const pwWarn = document.getElementById('pw-warn');
  if (pwWarn) pwWarn.style.display = s.is_default_password ? 'flex' : 'none';
  const dot = document.getElementById('tp-dot');
  const lbl = document.getElementById('tp-label');
  const btn = document.getElementById('tp-btn');
  if (!dot || !lbl || !btn) return;
  if (s.tproxy_enabled) {
    dot.className = 'dot on';
    lbl.textContent = '透明代理: 已开启';
    btn.textContent = '关闭透明代理';
    btn.className = 'sm danger';
  } else {
    dot.className = 'dot off';
    lbl.textContent = '透明代理: 已关闭';
    btn.textContent = '开启透明代理';
    btn.className = 'sm ok';
  }
}

async function refreshStatus() {
  try {
    const s = await api('/api/status');
    STATE = s;
    renderHeader(s);
    if (typeof ON_STATUS_UPDATE === 'function') {
      ON_STATUS_UPDATE(s);
    }
  } catch (e) {
    // handled by api()
  }
}

async function toggleTproxy() {
  try {
    const next = !STATE.tproxy_enabled;
    await api('/api/tproxy', {method:'POST', body: JSON.stringify({enabled: next})});
    toast(next ? '透明代理已开启' : '透明代理已关闭');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

async function doLogout() {
  await fetch('/api/auth/logout', {method:'POST'}).catch(() => {});
  window.location.replace('/login');
}

function openPwModal() {
  document.getElementById('pw-old').value = '';
  document.getElementById('pw-new').value = '';
  openModal('modal-pw');
}
async function submitPwChange() {
  try {
    await api('/api/auth/password', {
      method:'POST',
      body: JSON.stringify({
        old_password: document.getElementById('pw-old').value,
        new_password: document.getElementById('pw-new').value
      })
    });
    closeModal('modal-pw');
    toast('密码修改成功');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

function handleLegacyHashRedirect() {
  if (window.location.pathname !== '/' && window.location.pathname !== '/index.html') return false;
  const raw = (window.location.hash || '').replace(/^#\/?/, '').split('?')[0].trim();
  const routes = {
    'subscriptions': '/subscriptions',
    'nodes': '/nodes',
    'outbound-groups': '/outbound-groups',
    'domain-groups': '/domain-groups',
    'ip-groups': '/ip-groups'
  };
  if (routes[raw]) {
    window.location.replace(routes[raw]);
    return true;
  }
  return false;
}

function bootPage(onStatusUpdate, canPollFn = null) {
  if (handleLegacyHashRedirect()) return;
  APP_BOOTED = true;
  ON_STATUS_UPDATE = onStatusUpdate;
  CAN_POLL_FN = canPollFn;
  POLL_MS = getPollMs();
  syncPollSelect();
  const host = window.location.hostname || '192.168.0.1';
  const mixedEl = document.getElementById('mixed-entry');
  if (mixedEl) mixedEl.textContent = host + ':2334';
  refreshStatus().finally(scheduleNextPoll);
}

applyTheme(getTheme());
