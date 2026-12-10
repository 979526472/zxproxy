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
let STATUS_URL_FN = null;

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
  if (b < 1099511627776) return (b / 1073741824).toFixed(2) + ' GB';
  return (b / 1099511627776).toFixed(2) + ' TB';
}
function fmtSpeed(bps) {
  const v = Math.max(0, Math.round(bps || 0));
  return fmtBytes(v) + '/s';
}
function fmtDur(s) {
  if (s == null || !Number.isFinite(Number(s))) return '-';
  const total = Math.max(0, Math.floor(Number(s)));
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const sec = total % 60;
  if (total < 60) return `${sec}秒`;
  if (total < 3600) return `${m}分钟${sec}秒`;
  if (total < 86400) return `${h}小时${m}分钟${sec}秒`;
  return `${d}天${h}小时${m}分${sec}秒`;
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function subNameById(id) {
  const found = (STATE.subscriptions || []).find(x => x.id === id);
  return found ? found.name : id;
}

async function copyText(text, label = '') {
  const val = String(text ?? '');
  if (!val) return;
  let ok = false;
  if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(val);
      ok = true;
    } catch {}
  }
  if (!ok) {
    const ta = document.createElement('textarea');
    ta.value = val;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;left:-9999px;top:-9999px;opacity:0;';
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, val.length);
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    document.body.removeChild(ta);
  }
  if (ok) {
    const shortVal = val.length > 48 ? val.slice(0, 48) + '…' : val;
    toast(`已复制${label ? label + ': ' : ': '}${shortVal}`);
  } else {
    toast('复制失败，请手动选中后按 Ctrl+C', 'err');
  }
}

function getViewMode(storageKey, defaultMode = 'card') {
  try {
    const v = localStorage.getItem(storageKey);
    return (v === 'list' || v === 'card') ? v : defaultMode;
  } catch { return defaultMode; }
}
function saveViewMode(storageKey, mode) {
  const norm = mode === 'list' ? 'list' : 'card';
  try { localStorage.setItem(storageKey, norm); } catch {}
  return norm;
}
function syncViewModeBtns(cardBtnId, listBtnId, mode) {
  const cBtn = document.getElementById(cardBtnId);
  const lBtn = document.getElementById(listBtnId);
  if (cBtn) cBtn.classList.toggle('active', mode === 'card');
  if (lBtn) lBtn.classList.toggle('active', mode === 'list');
}

const VALID_PAGE_SIZES = [10, 20, 50, 100];
let PAGER_FORCE_UPDATE = false;
function getPageSize(storageKey, defaultSize = 20) {
  try {
    const v = Number(localStorage.getItem(storageKey));
    return VALID_PAGE_SIZES.includes(v) ? v : defaultSize;
  } catch { return defaultSize; }
}
function savePageSize(storageKey, val, defaultSize = 20) {
  const v = Number(val);
  const norm = VALID_PAGE_SIZES.includes(v) ? v : defaultSize;
  try { localStorage.setItem(storageKey, String(norm)); } catch {}
  PAGER_FORCE_UPDATE = true;
  return norm;
}
function paginateItems(items, page, pageSize) {
  const total = Array.isArray(items) ? items.length : 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const curPage = Math.max(1, Math.min(totalPages, Number(page) || 1));
  const start = (curPage - 1) * pageSize;
  return {
    total,
    totalPages,
    page: curPage,
    pageSize,
    start,
    slice: (items || []).slice(start, start + pageSize)
  };
}
function buildPageNumbers(cur, total) {
  if (total <= 7) {
    return Array.from({length: total}, (_, i) => i + 1);
  }
  const pages = [1];
  let s = Math.max(2, cur - 1);
  let e = Math.min(total - 1, cur + 1);
  if (cur <= 3) e = Math.min(total - 1, 4);
  if (cur >= total - 2) s = Math.max(2, total - 3);
  if (s > 2) pages.push('...');
  for (let i = s; i <= e; i++) pages.push(i);
  if (e < total - 1) pages.push('...');
  pages.push(total);
  return pages;
}
function renderPagerBar(containerId, meta, onPageFn, onSizeFn) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const force = PAGER_FORCE_UPDATE;
  PAGER_FORCE_UPDATE = false;
  if (!meta || meta.total === 0) {
    el.dataset.pagerSig = '';
    el.style.display = 'none';
    el.innerHTML = '';
    return;
  }
  const {total, totalPages, page, pageSize} = meta;
  const sig = `${total}|${totalPages}|${page}|${pageSize}|${onPageFn}|${onSizeFn}`;
  if (el.dataset.pagerSig === sig) {
    return;
  }
  if (!force && isInteractingInside(el)) {
    return;
  }
  el.dataset.pagerSig = sig;
  el.style.display = 'flex';
  const nums = buildPageNumbers(page, totalPages);
  const pageBtns = nums.map(n => n === '...'
    ? '<span class="pager-ellipsis">…</span>'
    : `<button type="button" class="sm ${n === page ? 'pri' : 'sec'}" onclick="${onPageFn}(${n})" ${n === page ? 'aria-current="page"' : ''}>${n}</button>`
  ).join('');
  const sizeOpts = VALID_PAGE_SIZES.map(sz =>
    `<option value="${sz}" ${sz === pageSize ? 'selected' : ''}>${sz} 条/页</option>`
  ).join('');
  el.innerHTML = `
    <div class="pager-info muted">共 <b>${total}</b> 条 · 第 <b>${page}</b> / ${totalPages} 页</div>
    <div class="pager-controls">
      <select class="pager-size-sel" onchange="${onSizeFn}(this.value)" title="每页显示条数">${sizeOpts}</select>
      <button type="button" class="sm sec" onclick="${onPageFn}(1)" ${page <= 1 ? 'disabled' : ''} title="首页">«</button>
      <button type="button" class="sm sec" onclick="${onPageFn}(${page - 1})" ${page <= 1 ? 'disabled' : ''} title="上一页">‹</button>
      <div class="pager-nums">${pageBtns}</div>
      <button type="button" class="sm sec" onclick="${onPageFn}(${page + 1})" ${page >= totalPages ? 'disabled' : ''} title="下一页">›</button>
      <button type="button" class="sm sec" onclick="${onPageFn}(${totalPages})" ${page >= totalPages ? 'disabled' : ''} title="末页">»</button>
    </div>
  `;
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
let LAST_IMMEDIATE_REFRESH_AT = 0;
function triggerImmediateRefresh() {
  if (!APP_BOOTED || document.hidden) return;
  const now = Date.now();
  if (now - LAST_IMMEDIATE_REFRESH_AT < 300) return;
  LAST_IMMEDIATE_REFRESH_AT = now;
  const canPoll = !CAN_POLL_FN || CAN_POLL_FN();
  if (canPoll) refreshStatus().finally(scheduleNextPoll);
  else scheduleNextPoll();
}
document.addEventListener('visibilitychange', () => {
  if (!APP_BOOTED) return;
  if (document.hidden) {
    stopPolling();
  } else {
    triggerImmediateRefresh();
  }
});
window.addEventListener('focus', () => {
  triggerImmediateRefresh();
});
window.addEventListener('pagehide', () => {
  APP_BOOTED = false;
  stopPolling();
});

function renderHeader(s) {
  const host = window.location.hostname || '192.168.0.1';
  const port = s.mixed_port || 2334;
  const listenIp = s.mixed_listen_ip || '0.0.0.0';
  const isWildcard = listenIp === '0.0.0.0' || listenIp === '::';
  const isLoopbackHost = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  const mixedEl = document.getElementById('mixed-entry');
  const mixedBtn = document.getElementById('mixed-btn');
  if (mixedEl) {
    if (s.mixed_enabled) {
      const displayHost = (isWildcard && isLoopbackHost) ? listenIp : host;
      const scopeTag = isWildcard ? ' (内网可用)' : ' (仅本机)';
      mixedEl.textContent = displayHost + ':' + port + scopeTag;
      mixedEl.title = isWildcard
        ? ('已监听 ' + listenIp + ':' + port + '，内网所有设备可填写路由器/主机局域网 IP:' + port + ' 使用')
        : ('仅监听 ' + listenIp + ':' + port);
    } else {
      mixedEl.textContent = listenIp + ':' + port + ' 已关闭';
      mixedEl.title = isWildcard
        ? ('开启后将监听 ' + listenIp + ':' + port + '（内网所有设备可用）')
        : ('开启后将监听 ' + listenIp + ':' + port);
    }
  }
  if (mixedBtn) {
    mixedBtn.textContent = s.mixed_enabled ? '关闭' : '开启';
    mixedBtn.className = s.mixed_enabled ? 'sm danger' : 'sm sec';
  }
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
    const url = typeof STATUS_URL_FN === 'function' ? STATUS_URL_FN() : '/api/status';
    const s = await api(url);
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
    await refreshStatus();
    if (next) scheduleBurstStatusRefresh();
  } catch (e) { toast(e.message, 'err'); }
}

function scheduleBurstStatusRefresh() {
  [1000, 2500].forEach(delay => {
    setTimeout(() => {
      if (!APP_BOOTED || document.hidden) return;
      const canPoll = !CAN_POLL_FN || CAN_POLL_FN();
      if (canPoll) refreshStatus();
    }, delay);
  });
}

async function toggleMixed() {
  try {
    const next = !STATE.mixed_enabled;
    await api('/api/mixed', {method:'POST', body: JSON.stringify({enabled: next})});
    toast(next ? '混合代理已开启' : '混合代理已关闭');
    await refreshStatus();
    if (next) scheduleBurstStatusRefresh();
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

const GITHUB_REPO = 'geekdex/zxproxy';

function openVersionModal() {
  openModal('modal-version');
}

function fmtIsoLocal(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

async function fetchGithubJson(url) {
  const res = await fetch(url, {
    headers: { 'Accept': 'application/vnd.github+json' }
  });
  if (!res.ok) {
    if (res.status === 403 || res.status === 429) {
      throw new Error('GitHub API 请求频率受限，请稍后再试');
    }
    throw new Error('GitHub 请求失败 (' + res.status + ')');
  }
  return res.json();
}

function extractCommitEntries(commits) {
  if (!Array.isArray(commits)) return [];
  return commits
    .map(c => {
      const title = c && c.commit && c.commit.message ? c.commit.message.split('\n')[0].trim() : '';
      if (!title) return null;
      const sha = c && c.sha ? String(c.sha).slice(0, 7) : '';
      return { sha, title };
    })
    .filter(Boolean);
}

async function loadCompareChanges(currentVersion, latestTag) {
  const apiBase = `https://api.github.com/repos/${GITHUB_REPO}`;
  const webBase = `https://github.com/${GITHUB_REPO}`;

  if (currentVersion && currentVersion !== 'dev' && currentVersion !== latestTag) {
    try {
      const cmp = await fetchGithubJson(
        `${apiBase}/compare/${encodeURIComponent(currentVersion)}...${encodeURIComponent(latestTag)}`
      );
      const entries = extractCommitEntries(cmp.commits);
      if (entries.length) {
        return {
          entries,
          compareUrl: cmp.html_url || `${webBase}/compare/${encodeURIComponent(currentVersion)}...${encodeURIComponent(latestTag)}`
        };
      }
    } catch {}
  }

  try {
    const releases = await fetchGithubJson(`${apiBase}/releases?per_page=5`);
    const prev = Array.isArray(releases)
      ? releases.find(r => r && !r.draft && r.tag_name && r.tag_name !== latestTag)
      : null;
    if (prev) {
      const cmp = await fetchGithubJson(
        `${apiBase}/compare/${encodeURIComponent(prev.tag_name)}...${encodeURIComponent(latestTag)}`
      );
      const entries = extractCommitEntries(cmp.commits);
      if (entries.length) {
        return {
          entries,
          compareUrl: cmp.html_url || `${webBase}/compare/${encodeURIComponent(prev.tag_name)}...${encodeURIComponent(latestTag)}`
        };
      }
    }
  } catch {}

  try {
    const commits = await fetchGithubJson(
      `${apiBase}/commits?sha=${encodeURIComponent(latestTag)}&per_page=15`
    );
    return {
      entries: extractCommitEntries(commits),
      compareUrl: `${webBase}/commits/${encodeURIComponent(latestTag)}`
    };
  } catch {
    return { entries: [], compareUrl: null };
  }
}

async function checkForUpdates() {
  const btn = document.getElementById('ver-check-btn');
  const statusBox = document.getElementById('ver-status-box');
  const logWrap = document.getElementById('ver-changelog-wrap');
  const logList = document.getElementById('ver-changelog-list');
  const cmpLink = document.getElementById('ver-compare-link');
  const openBtn = document.getElementById('ver-open-release');
  const currentVersion = (document.getElementById('ver-current')?.textContent || '').trim();
  const localReleaseTime = (document.getElementById('ver-build-time')?.dataset.releaseTime || '').trim();

  if (!btn || !statusBox) return;
  btn.disabled = true;
  btn.textContent = '检查中...';
  statusBox.className = 'ver-status muted';
  statusBox.textContent = '正在从 GitHub 获取最新版本信息...';
  if (logWrap) logWrap.style.display = 'none';
  if (openBtn) openBtn.style.display = 'none';

  try {
    const latest = await fetchGithubJson(`https://api.github.com/repos/${GITHUB_REPO}/releases/latest`);
    const latestTag = latest.tag_name || latest.name || '';
    const onlineIso = latest.published_at || latest.created_at || '';
    const releaseUrl = latest.html_url || `https://github.com/${GITHUB_REPO}/releases/tag/${encodeURIComponent(latestTag)}`;

    const onlineMs = Date.parse(onlineIso);
    const localMs = Date.parse(localReleaseTime);
    const hasUpdate = !Number.isNaN(onlineMs) && !Number.isNaN(localMs)
      ? (onlineMs > localMs && latestTag !== currentVersion)
      : (Boolean(latestTag) && latestTag !== currentVersion && currentVersion !== 'dev');

    if (hasUpdate) {
      statusBox.className = 'ver-status ok';
      statusBox.textContent = `发现新版本 ${latestTag}（发布时间: ${fmtIsoLocal(onlineIso)}）`;
    } else {
      statusBox.className = 'ver-status latest';
      statusBox.textContent = `已是最新版本（线上最新: ${latestTag || '-'}，发布时间: ${fmtIsoLocal(onlineIso)}）`;
    }

    if (openBtn) {
      openBtn.href = releaseUrl;
      openBtn.textContent = hasUpdate ? `前往 ${latestTag} 下载更新 ↗` : `打开 ${latestTag || 'Release'} 页面 ↗`;
      openBtn.style.display = 'inline-flex';
    }

    const { entries, compareUrl } = await loadCompareChanges(currentVersion, latestTag);
    if (logWrap && logList) {
      if (entries.length) {
        logList.innerHTML = entries
          .map(e => `<div class="ver-log-line">${e.sha ? `<span class="ver-log-sha">${esc(e.sha)}</span>` : ''}<span class="ver-log-msg">${esc(e.title)}</span></div>`)
          .join('');
      } else {
        logList.innerHTML = '<div class="ver-log-empty">暂无可用的提交对比记录</div>';
      }
      if (cmpLink) {
        if (compareUrl) {
          cmpLink.href = compareUrl;
          cmpLink.style.display = 'inline';
        } else {
          cmpLink.style.display = 'none';
        }
      }
      logWrap.style.display = 'flex';
    }
  } catch (e) {
    statusBox.className = 'ver-status err';
    statusBox.textContent = '检查更新失败: ' + (e && e.message ? e.message : '网络异常');
  } finally {
    btn.disabled = false;
    btn.textContent = '检查更新';
  }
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

function bootPage(onStatusUpdate, canPollFn = null, statusUrlFn = null) {
  if (handleLegacyHashRedirect()) return;
  APP_BOOTED = true;
  ON_STATUS_UPDATE = onStatusUpdate;
  CAN_POLL_FN = canPollFn;
  STATUS_URL_FN = statusUrlFn;
  POLL_MS = getPollMs();
  syncPollSelect();
  const mixedEl = document.getElementById('mixed-entry');
  if (mixedEl) mixedEl.textContent = '0.0.0.0:2334';
  refreshStatus().finally(scheduleNextPoll);
}

applyTheme(getTheme());

const NODE_PICKER_STATE = {
  selected: new Set(),
  onConfirm: null
};

function openNodePicker({ targetDesc = '', initialTags = null, onConfirm = null } = {}) {
  const modal = document.getElementById('modal-node-picker');
  if (!modal) return;
  NODE_PICKER_STATE.onConfirm = onConfirm;
  if (Array.isArray(initialTags)) {
    const valid = new Set((STATE.nodes || []).filter(n => n.supported).map(n => n.tag));
    NODE_PICKER_STATE.selected = new Set(initialTags.filter(t => valid.has(t)));
  }
  const descEl = document.getElementById('np-target-desc');
  if (descEl) descEl.innerHTML = targetDesc || '';

  const subSel = document.getElementById('np-sub-filter');
  if (subSel) {
    const prev = subSel.value || '';
    let html = '<option value="">全部订阅（含手动导入）</option>';
    for (const s of (STATE.subscriptions || [])) {
      html += `<option value="${esc(s.id)}">${esc(s.name)}</option>`;
    }
    html += '<option value="__manual__">手动导入 / 无订阅</option>';
    subSel.innerHTML = html;
    if ([...subSel.options].some(o => o.value === prev)) subSel.value = prev;
  }
  renderNodePickerList();
  openModal('modal-node-picker');
}

function getFilteredPickerNodes() {
  const subVal = document.getElementById('np-sub-filter')?.value || '';
  const kw = (document.getElementById('np-kw-filter')?.value || '').trim().toLowerCase();
  return (STATE.nodes || []).filter(n => {
    if (!n.supported) return false;
    if (subVal === '__manual__') {
      if (n.source_sub) return false;
    } else if (subVal) {
      if (n.source_sub !== subVal) return false;
    }
    if (kw) {
      const hay = `${n.tag || ''} ${n.server || ''} ${n.protocol || ''}`.toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    return true;
  });
}

function updateNodePickerCounts(matchedCount, totalSupported) {
  const cnt = NODE_PICKER_STATE.selected.size;
  const badge = document.getElementById('np-selected-badge');
  if (badge) badge.textContent = `已选 ${cnt} 个`;
  const btn = document.getElementById('np-confirm-btn');
  if (btn) {
    btn.textContent = `⚡ 开始测速 (${cnt})`;
    btn.disabled = cnt === 0;
  }
  const info = document.getElementById('np-match-info');
  if (info) info.textContent = `匹配 ${matchedCount} / 共 ${totalSupported} 个可用节点`;
}

function renderNodePickerList() {
  const listEl = document.getElementById('np-list');
  if (!listEl) return;
  const allSupported = (STATE.nodes || []).filter(n => n.supported);
  const filtered = getFilteredPickerNodes();
  updateNodePickerCounts(filtered.length, allSupported.length);

  if (!allSupported.length) {
    listEl.innerHTML = '<div class="muted" style="padding:8px;">当前暂无可用节点，请先导入节点或订阅。</div>';
    return;
  }
  if (!filtered.length) {
    listEl.innerHTML = '<div class="muted" style="padding:8px;">没有符合当前筛选条件的节点。</div>';
    return;
  }
  const latMap = STATE.latencies_ms || {};
  listEl.innerHTML = filtered.map(n => {
    const checked = NODE_PICKER_STATE.selected.has(n.tag) ? 'checked' : '';
    const subLabel = n.source_sub ? subNameById(n.source_sub) : '手动';
    const lat = latMap[n.tag];
    const latHtml = typeof lat === 'number'
      ? (lat >= 0 ? `<span class="badge ok">${lat}ms</span>` : '<span class="badge err">超时</span>')
      : '';
    return `
      <label class="check-item" style="display:flex;align-items:center;justify-content:space-between;gap:8px;cursor:pointer;padding:4px 6px;border-radius:6px;">
        <span style="display:flex;align-items:center;gap:8px;min-width:0;flex:1;">
          <input type="checkbox" value="${esc(n.tag)}" ${checked} onchange="nodePickerToggleTag(this.value, this.checked)" style="width:auto;flex-shrink:0;">
          <span class="td-ellipsis" title="${esc(n.tag)}" style="font-weight:500;">${esc(n.tag)}</span>
        </span>
        <span style="display:flex;align-items:center;gap:4px;flex-shrink:0;font-size:11px;">
          <span class="badge">${esc(n.protocol)}</span>
          <span class="badge">${esc(subLabel)}</span>
          ${latHtml}
        </span>
      </label>`;
  }).join('');
}

function nodePickerToggleTag(tag, checked) {
  if (checked) NODE_PICKER_STATE.selected.add(tag);
  else NODE_PICKER_STATE.selected.delete(tag);
  const allSupported = (STATE.nodes || []).filter(n => n.supported).length;
  const filtered = getFilteredPickerNodes().length;
  updateNodePickerCounts(filtered, allSupported);
}

function nodePickerSelectFiltered(select) {
  for (const n of getFilteredPickerNodes()) {
    if (select) NODE_PICKER_STATE.selected.add(n.tag);
    else NODE_PICKER_STATE.selected.delete(n.tag);
  }
  renderNodePickerList();
}

function nodePickerClearAll() {
  NODE_PICKER_STATE.selected.clear();
  renderNodePickerList();
}

function confirmNodePicker() {
  const tags = [...NODE_PICKER_STATE.selected];
  if (!tags.length) return toast('请至少选择一个节点', 'err');
  const cb = NODE_PICKER_STATE.onConfirm;
  closeModal('modal-node-picker');
  if (typeof cb === 'function') cb(tags);
}

function resolveEffectiveOutboundInfo(outboundVal) {
  if (!outboundVal || outboundVal === '__direct__') {
    return { kind: 'direct', label: '直连 DIRECT', effectiveNode: null };
  }
  if (outboundVal === '__default__') {
    return {
      kind: 'default',
      label: '跟随默认节点',
      effectiveNode: STATE.active_node_tag || null
    };
  }
  if (outboundVal.startsWith('group:')) {
    const gName = outboundVal.slice(6);
    const og = (STATE.outbound_groups || []).find(g => g.name === gName);
    const eff = (og && og.selected) ? og.selected : (STATE.active_node_tag || null);
    return {
      kind: 'group',
      groupName: gName,
      label: `组合「${gName}」`,
      effectiveNode: eff,
      groupSelected: og ? (og.selected || null) : null
    };
  }
  const exists = (STATE.nodes || []).some(n => n.tag === outboundVal && n.supported);
  return {
    kind: 'node',
    label: `指定节点「${outboundVal}」`,
    effectiveNode: exists ? outboundVal : (STATE.active_node_tag || null)
  };
}

function openRouteConflictModal({ summaryHtml, detailHtml = '', moveLabel = '移出原分组并新建置顶', updateLabel = '更新原分组出口', onMove, onUpdate }) {
  const sumEl = document.getElementById('rc-summary');
  const detEl = document.getElementById('rc-detail');
  const btnMove = document.getElementById('rc-btn-move');
  const btnUpdate = document.getElementById('rc-btn-update');
  if (sumEl) sumEl.innerHTML = summaryHtml || '';
  if (detEl) detEl.innerHTML = detailHtml || '';
  if (btnMove) {
    btnMove.textContent = moveLabel;
    btnMove.onclick = async () => {
      closeModal('modal-route-conflict');
      if (typeof onMove === 'function') await onMove();
    };
  }
  if (btnUpdate) {
    btnUpdate.textContent = updateLabel;
    btnUpdate.onclick = async () => {
      closeModal('modal-route-conflict');
      if (typeof onUpdate === 'function') await onUpdate();
    };
  }
  openModal('modal-route-conflict');
}

function runBatchedTargetSpeedtest({ apiPath, payloadBase, tags, batchSize = 12, onBatch, onDone, onError }) {
  let cancelled = false;
  let activeController = null;
  const testId = `t_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

  const run = (async () => {
    const allResults = [];
    for (let i = 0; i < tags.length; i += batchSize) {
      if (cancelled) break;
      const chunk = tags.slice(i, i + batchSize);
      activeController = new AbortController();
      try {
        const res = await api(apiPath, {
          method: 'POST',
          signal: activeController.signal,
          body: JSON.stringify({ ...payloadBase, test_id: testId, tags: chunk })
        });
        if (cancelled || res.cancelled) break;
        const items = Array.isArray(res.results) ? res.results : [];
        allResults.push(...items);
        if (typeof onBatch === 'function') {
          onBatch(allResults, Math.min(i + chunk.length, tags.length), tags.length, res);
        }
      } catch (e) {
        if (cancelled || (e && e.name === 'AbortError')) break;
        if (typeof onError === 'function') onError(e);
        return;
      } finally {
        activeController = null;
      }
    }
    if (typeof onDone === 'function') onDone(allResults, cancelled);
  })();
  return {
    cancel: () => {
      if (cancelled) return;
      cancelled = true;
      if (activeController) {
        try { activeController.abort(); } catch {}
      }
      fetch('/api/test-target/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ test_id: testId }),
        keepalive: true
      }).catch(() => {});
    },
    promise: run
  };
}
