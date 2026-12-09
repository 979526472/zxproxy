let DOMAIN_GROUPS_DIRTY = false;
let DG_VIEW_MODE = getViewMode('zxproxy_dg_view');
let DG_PAGE = 1;
let DG_PAGE_SIZE = getPageSize('zxproxy_dg_page_size', 20);

function setDgViewMode(mode) {
  DG_VIEW_MODE = saveViewMode('zxproxy_dg_view', mode);
  renderDomainGroups(STATE);
}
function setDgPage(p) {
  DG_PAGE = Math.max(1, Number(p) || 1);
  renderDomainGroups(STATE);
}
function setDgPageSize(sz) {
  DG_PAGE_SIZE = savePageSize('zxproxy_dg_page_size', sz, 20);
  DG_PAGE = 1;
  renderDomainGroups(STATE);
}

const DOMAIN_PRESETS = {
  google: {
    name: 'Google全家桶',
    outbound: '__default__',
    domains: ['google.com', 'google.com.hk', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'googlevideo.com', 'gvt1.com', 'gvt2.com', 'gvt3.com', 'xn--ngstr-lra8j.com', 'pki.goog', 'recaptcha.net', 'g.co', 'goo.gl', 'googlemail.com', 'appspot.com', 'youtube.com', 'youtu.be', 'ytimg.com', 'youtube-nocookie.com', 'ggpht.com', 'gmail.com', 'android.com']
  },
  openai: {
    name: 'Openai',
    outbound: '__default__',
    domains: [
      'openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com',
      'sora.com', 'auth0.com', 'arkoselabs.com', 'livekit.cloud',
      'challenges.cloudflare.com', 'statsigapi.net', 'featuregates.org',
      'intercom.io', 'intercomcdn.com', 'sentry.io', 'identrust.com', 'stripe.com'
    ]
  },
  meta: {
    name: 'Meta',
    outbound: '__default__',
    domains: ['facebook.com', 'fb.com', 'fb.me', 'fbcdn.net', 'fbsbx.com', 'instagram.com', 'cdninstagram.com', 'messenger.com', 'm.me', 'whatsapp.com', 'whatsapp.net', 'wa.me', 'threads.net', 'threads.com', 'meta.com', 'meta.ai', 'muse.ai']
  },
  x: {
    name: 'X',
    outbound: '__default__',
    domains: ['x.com', 'twitter.com', 'twimg.com', 't.co', 'x.ai', 'grok.com', 'pscp.tv']
  },
  tiktok: {
    name: 'TikTok',
    outbound: '__default__',
    domains: ['tiktok.com', 'tiktokv.com', 'tiktokv.us', 'tiktokv.eu', 'tiktokcdn.com', 'tiktokcdn-us.com', 'tiktokcdn-eu.com', 'ttwstatic.com', 'ttlivecdn.com', 'byteoversea.com', 'ibytedtos.com', 'ibyteimg.com', 'muscdn.com', 'musical.ly', 'tik-tokapi.com']
  },
  spotify: {
    name: 'Spotify',
    outbound: '__default__',
    domains: ['spotify.com', 'scdn.co', 'spotifycdn.com', 'pscdn.co', 'spoti.fi', 'spotify.link', 'byspotify.com', 'spotilocal.com', 'tospotify.com', 'spotifycharts.com', 'spotify.design', 'spotifyjobs.com']
  },
  wikipedia: {
    name: '维基百科',
    outbound: '__default__',
    domains: [
      'wikipedia.org', 'wikipedia.com', 'w.wiki',
      'wikimedia.org', 'wikimediafoundation.org', 'wikimedia.net',
      'mediawiki.org', 'wikidata.org', 'wiktionary.org',
      'wikisource.org', 'wikibooks.org', 'wikiquote.org',
      'wikinews.org', 'wikiversity.org', 'wikivoyage.org',
      'wikifunctions.org', 'toolforge.org', 'wmcloud.org', 'wmflabs.org'
    ]
  }
};

async function checkDomain() {
  const raw = document.getElementById('chk-domain').value.trim();
  if (!raw) return toast('请输入要诊断的域名或 URL', 'err');
  const box = document.getElementById('chk-result');
  const cleaned = raw.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split(':')[0].trim();
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(cleaned) || (/^[0-9a-fA-F:]+$/.test(cleaned) && cleaned.includes(':'));
  if (isIp) {
    box.className = 'banner warn';
    box.style.display = 'block';
    box.innerHTML = `<div><b>${esc(cleaned)}</b> · 检测到纯 IP 地址</div><div style="margin-top:4px;">当前版本仅做<b>域名分流</b>（暂不支持 IP/CIDR 规则），纯 IP 请求将直接走原厂硬件直连通道。</div>`;
    return;
  }
  try {
    const r = await api('/api/check-domain', {method:'POST', body: JSON.stringify({domain: raw})});
    const notices = [];
    if (!STATE.tproxy_enabled) {
      notices.push('⚠️ 当前全局透明代理<b>未开启</b>：以下为规则预演，当前仅手动代理 (:2334) 生效；开启顶部「透明代理」后局域网设备才会自动按此分流。');
    }
    if (DOMAIN_GROUPS_DIRTY) {
      notices.push('💡 检测到未保存的域名规则修改，当前诊断基于已保存规则，请先点击下方「💾 保存域名规则」。');
    }
    box.className = STATE.tproxy_enabled ? 'banner info' : 'banner warn';
    box.style.display = 'block';
    box.innerHTML = `
      ${notices.length ? `<div style="margin-bottom:6px;line-height:1.5;">${notices.join('<br>')}</div>` : ''}
      <div><b>${esc(r.domain)}</b> · ${esc(r.dns_behavior)}</div>
      <div style="margin-top:4px;">${esc(r.summary)}</div>
      <div class="muted" style="margin-top:4px;font-size:12px;">实际走线：${esc(r.traffic_path)}</div>
    `;
  } catch (e) {
    box.className = 'banner err';
    box.style.display = 'block';
    box.innerHTML = esc(e.message);
  }
}

function buildOutboundOptions(selectedVal) {
  let html = `<option value="__default__" ${selectedVal === '__default__' ? 'selected' : ''}>跟随默认节点</option>`;
  html += `<option value="__direct__" ${selectedVal === '__direct__' ? 'selected' : ''}>直连 DIRECT（硬件高速出口）</option>`;
  for (const g of (STATE.outbound_groups || [])) {
    const v = 'group:' + g.name;
    html += `<option value="${esc(v)}" ${selectedVal === v ? 'selected' : ''}>组合: ${esc(g.name)}</option>`;
  }
  for (const n of (STATE.nodes || []).filter(x => x.supported)) {
    html += `<option value="${esc(n.tag)}" ${selectedVal === n.tag ? 'selected' : ''}>节点: ${esc(n.tag)}</option>`;
  }
  return html;
}
function describeOutbound(val) {
  if (!val || val === '__direct__') return {label: '直连 DIRECT（硬件高速）', cls: 'ok'};
  if (val === '__default__') return {label: '跟随默认节点', cls: 'pri'};
  if (val.startsWith('group:')) {
    const gName = val.slice(6);
    const exists = (STATE.outbound_groups || []).some(g => g.name === gName);
    return exists ? {label: '组合: ' + gName, cls: 'pri'} : {label: '组合已失效 · 回退直连', cls: 'warn'};
  }
  const exists = (STATE.nodes || []).some(n => n.tag === val && n.supported);
  return exists ? {label: '节点: ' + val, cls: 'pri'} : {label: '节点已失效 · 回退直连', cls: 'warn'};
}
function updateDgDirtyUI() {
  const warn = document.getElementById('dg-dirty-warn');
  const btn = document.getElementById('btn-save-dg');
  if (warn) warn.style.display = DOMAIN_GROUPS_DIRTY ? 'flex' : 'none';
  if (btn) btn.textContent = DOMAIN_GROUPS_DIRTY ? '💾 保存域名规则 *' : '💾 保存域名规则';
}
function renderDomainGroups(s) {
  syncViewModeBtns('dg-view-card-btn', 'dg-view-list-btn', DG_VIEW_MODE);
  const groups = s.groups || [];
  document.getElementById('dg-count-badge').textContent = groups.length;
  updateDgDirtyUI();
  const dupWarn = document.getElementById('dup-domain-warn');
  if (s.duplicate_domains && s.duplicate_domains.length) {
    dupWarn.style.display = 'flex';
    dupWarn.textContent = `⚠️ 检测到 ${s.duplicate_domains.length} 个重复域名（如 ${s.duplicate_domains[0].domain}），将按序号从上到下的第一条规则生效。`;
  } else {
    dupWarn.style.display = 'none';
  }
  const box = document.getElementById('dg-list');
  if (!groups.length) {
    box.className = 'list-cards';
    box.innerHTML = '<div class="muted">当前暂无代理域名分组，所有流量均走硬件直连；可点击上方「+ 新建分组」或快速预设。</div>';
    renderPagerBar('dg-pager', null, 'setDgPage', 'setDgPageSize');
    return;
  }
  const paged = paginateItems(groups, DG_PAGE, DG_PAGE_SIZE);
  DG_PAGE = paged.page;
  const pageGroups = paged.slice;

  if (DG_VIEW_MODE === 'list') {
    box.className = 'table-wrap';
    box.innerHTML = `
      <table>
        <thead>
          <tr>
            <th style="width:52px;">序号</th><th>分组名称</th><th>状态</th><th>出站 / 回退</th><th>域名预览</th><th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${pageGroups.map((g, i) => {
            const idx = paged.start + i;
            const doms = g.domains || [];
            const enabled = g.enabled !== false;
            const ob = describeOutbound(g.outbound);
            const preview = doms.slice(0, 3).join(', ') + (doms.length > 3 ? ` 等 ${doms.length} 个` : '');
            return `
            <tr ${enabled ? '' : 'style="opacity:.65;"'}>
              <td class="td-num"><span class="badge">#${idx + 1}</span></td>
              <td class="td-ellipsis" title="${esc(g.name)}" style="max-width:160px;font-weight:600;">${esc(g.name)}</td>
              <td><span class="badge ${enabled ? 'ok' : 'warn'}">${enabled ? '已启用' : '已停用'}</span></td>
              <td>
                <div style="display:flex;gap:4px;align-items:center;flex-wrap:wrap;">
                  <span class="badge ${ob.cls}">${esc(ob.label)}</span>
                  <span class="badge">${g.fallback === 'default' ? '回退:默认' : '回退:直连'}</span>
                </div>
              </td>
              <td class="td-ellipsis mono muted" title="${esc(doms.join(', '))}" style="max-width:240px;font-size:12px;">
                ${doms.length ? `${esc(preview)} (${doms.length})` : '暂无域名'}
              </td>
              <td>
                <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                  <button class="sm ${enabled ? 'warn' : 'ok'}" onclick="toggleDg(${idx})">${enabled ? '⏸ 停用' : '▶ 启用'}</button>
                  <button class="sm sec" onclick="moveDg(${idx},-1)" ${idx === 0 ? 'disabled' : ''} title="提高优先级">↑</button>
                  <button class="sm sec" onclick="moveDg(${idx},1)" ${idx === groups.length - 1 ? 'disabled' : ''} title="降低优先级">↓</button>
                  <button class="sm pri" onclick="openDgModal(${idx})">编辑</button>
                  <button class="sm danger" onclick="removeDg(${idx})">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`;
    renderPagerBar('dg-pager', paged, 'setDgPage', 'setDgPageSize');
    return;
  }

  box.className = 'list-cards';
  box.innerHTML = pageGroups.map((g, i) => {
    const idx = paged.start + i;
    const doms = g.domains || [];
    const enabled = g.enabled !== false;
    const ob = describeOutbound(g.outbound);
    const previewLimit = 6;
    const chips = doms.slice(0, previewLimit).map(d => `<span class="dg-chip" title="${esc(d)}">${esc(d)}</span>`).join('');
    const moreChip = doms.length > previewLimit ? `<span class="dg-chip more">+${doms.length - previewLimit} 个</span>` : '';
    return `
    <div class="item-card${enabled ? '' : ' disabled-item'}">
      <div class="item-top">
        <div class="item-head-main" style="display:flex;align-items:center;gap:6px;">
          <span class="badge">#${idx + 1}</span>
          <div class="item-name" title="${esc(g.name)}">${esc(g.name)}</div>
        </div>
        <div class="item-badges">
          <span class="badge ${enabled ? 'ok' : 'warn'}">${enabled ? '已启用' : '已停用'}</span>
          <span class="badge">${doms.length} 域名</span>
        </div>
      </div>
      <div class="node-info">
        <div class="node-line">
          <span class="node-key">出站</span>
          <span class="badge ${ob.cls}" style="max-width:100%;overflow:hidden;text-overflow:ellipsis;">${esc(ob.label)}</span>
        </div>
        <div class="node-line">
          <span class="node-key">回退</span>
          <span class="badge">${g.fallback === 'default' ? '默认节点' : '直连'}</span>
        </div>
        <div class="dg-chips">
          ${doms.length ? chips + moreChip : '<span class="muted" style="font-size:12px;">暂无域名，点击「编辑」添加</span>'}
        </div>
      </div>
      <div class="item-actions">
        <button class="sm ${enabled ? 'warn' : 'ok'}" onclick="toggleDg(${idx})">${enabled ? '⏸ 停用' : '▶ 启用'}</button>
        <button class="sm sec" onclick="moveDg(${idx},-1)" ${idx === 0 ? 'disabled' : ''} title="提高优先级">↑ 上移</button>
        <button class="sm sec" onclick="moveDg(${idx},1)" ${idx === groups.length - 1 ? 'disabled' : ''} title="降低优先级">↓ 下移</button>
        <button class="sm pri" onclick="openDgModal(${idx})">编辑</button>
        <button class="sm danger" onclick="removeDg(${idx})">删除</button>
      </div>
    </div>`;
  }).join('');
  renderPagerBar('dg-pager', paged, 'setDgPage', 'setDgPageSize');
}
function updateDgEditCount() {
  const lines = document.getElementById('dg-edit-domains').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  document.getElementById('dg-edit-cnt').textContent = `${lines.length} 个域名`;
}
function openDgModal(idx) {
  const isNew = idx == null || idx < 0;
  const g = isNew ? {name: '', outbound: '__default__', domains: [], fallback: 'direct'} : STATE.groups[idx];
  document.getElementById('modal-dg-title').textContent = isNew ? '新建域名分组' : '编辑域名分组';
  document.getElementById('dg-edit-idx').value = isNew ? '-1' : String(idx);
  document.getElementById('dg-edit-name').value = g.name || '';
  const sel = document.getElementById('dg-edit-outbound');
  sel.innerHTML = buildOutboundOptions(g.outbound || '__default__');
  sel.value = g.outbound || '__default__';
  document.getElementById('dg-edit-fallback').value = g.fallback === 'default' ? 'default' : 'direct';
  document.getElementById('dg-edit-domains').value = (g.domains || []).join('\n');
  updateDgEditCount();
  openModal('modal-dg');
}
function saveDgModal() {
  const idx = parseInt(document.getElementById('dg-edit-idx').value, 10);
  const name = document.getElementById('dg-edit-name').value.trim();
  if (!name) return toast('请输入分组名称', 'err');
  const outbound = document.getElementById('dg-edit-outbound').value;
  const fallback = document.getElementById('dg-edit-fallback').value === 'default' ? 'default' : 'direct';
  const domains = document.getElementById('dg-edit-domains').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  STATE.groups = STATE.groups || [];
  if (idx < 0 || idx >= STATE.groups.length) {
    STATE.groups.unshift({name, outbound, domains, fallback, enabled: true});
    DG_PAGE = 1;
  } else {
    const enabled = STATE.groups[idx]?.enabled !== false;
    STATE.groups[idx] = {name, outbound, domains, fallback, enabled};
  }
  DOMAIN_GROUPS_DIRTY = true;
  closeModal('modal-dg');
  renderDomainGroups(STATE);
  toast('已暂存修改，请点击「保存域名规则」使其生效');
}
function toggleDg(idx) {
  const g = STATE.groups && STATE.groups[idx];
  if (!g) return;
  g.enabled = g.enabled === false;
  DOMAIN_GROUPS_DIRTY = true;
  renderDomainGroups(STATE);
  toast(`已${g.enabled ? '启用' : '停用'}「${g.name}」，请点击「保存域名规则」使其生效`);
}
function moveDg(idx, delta) {
  const j = idx + delta;
  if (j < 0 || j >= STATE.groups.length) return;
  const tmp = STATE.groups[idx];
  STATE.groups[idx] = STATE.groups[j];
  STATE.groups[j] = tmp;
  DOMAIN_GROUPS_DIRTY = true;
  renderDomainGroups(STATE);
}
function removeDg(idx) {
  const name = STATE.groups[idx]?.name || '';
  if (!confirm(`确定删除域名分组「${name}」？`)) return;
  STATE.groups.splice(idx, 1);
  DOMAIN_GROUPS_DIRTY = true;
  renderDomainGroups(STATE);
}
function addPreset(key) {
  const p = DOMAIN_PRESETS[key];
  if (!p) return;
  STATE.groups = STATE.groups || [];
  STATE.groups.unshift({name: p.name, outbound: p.outbound, domains: [...p.domains], fallback: 'direct', enabled: true});
  DG_PAGE = 1;
  DOMAIN_GROUPS_DIRTY = true;
  renderDomainGroups(STATE);
  toast(`已添加「${p.name}」到首位，请记得点击「保存域名规则」`);
}
function addCustomDomainGroup() {
  openDgModal(-1);
}
async function saveDomainGroups() {
  try {
    await api('/api/groups', {method:'POST', body: JSON.stringify({groups: STATE.groups || []})});
    DOMAIN_GROUPS_DIRTY = false;
    toast('域名规则已保存并生效');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

window.addEventListener('beforeunload', e => {
  if (DOMAIN_GROUPS_DIRTY) {
    e.preventDefault();
    e.returnValue = '';
  }
});

bootPage(
  s => {
    const dgBox = document.getElementById('dg-list');
    const dgPager = document.getElementById('dg-pager');
    if (!DOMAIN_GROUPS_DIRTY && !isInteractingInside(dgBox) && !isInteractingInside(dgPager)) {
      renderDomainGroups(s);
    }
  },
  () => !DOMAIN_GROUPS_DIRTY
);
