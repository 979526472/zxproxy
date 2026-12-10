let IP_GROUPS_DIRTY = false;
let IG_VIEW_MODE = getViewMode('zxproxy_ig_view');
let IG_PAGE = 1;
let IG_PAGE_SIZE = getPageSize('zxproxy_ig_page_size', 20);

function setIgViewMode(mode) {
  IG_VIEW_MODE = saveViewMode('zxproxy_ig_view', mode);
  renderIpGroups(STATE);
}
function setIgPage(p) {
  IG_PAGE = Math.max(1, Number(p) || 1);
  renderIpGroups(STATE);
}
function setIgPageSize(sz) {
  IG_PAGE_SIZE = savePageSize('zxproxy_ig_page_size', sz, 20);
  IG_PAGE = 1;
  renderIpGroups(STATE);
}

const IP_PRESETS = {
  telegram: {
    name: 'Telegram',
    outbound: '__default__',
    cidrs: [
      '109.239.140.0/24',
      '149.154.160.0/20',
      '2001:67c:4e8::/48',
      '2001:b28:f23c::/47',
      '2001:b28:f23f::/48',
      '2a0a:f280::/29',
      '5.28.192.0/18',
      '91.108.0.0/16'
    ]
  }
};

let IP_SPEEDTEST_TASK = null;
let IP_SPEEDTEST_STATE = null;

function onIpProbeModeChange() {
  const mode = document.getElementById('chk-ip-mode')?.value || 'ssh';
  const portEl = document.getElementById('chk-ip-port');
  if (portEl) {
    const defaults = { ssh: 22, https: 443, http: 80 };
    portEl.value = String(defaults[mode] || 22);
  }
  validateIpDiagnosticInputs();
}

function validateIpInputText(raw) {
  const s = (raw || '').trim();
  if (!s) return { empty: true, ok: false, error: '' };
  if (s.includes('://')) {
    return { empty: false, ok: false, error: '请直接输入纯 IP 地址（不要包含 http:// 或 https://），协议请在右侧选择' };
  }
  if (/\s/.test(s)) {
    return { empty: false, ok: false, error: 'IP 地址中不能包含空格' };
  }
  if (s.includes('/')) {
    return { empty: false, ok: false, error: '请输入单个 IP 地址（不要包含 /掩码），例如 149.154.167.91' };
  }
  if (s.startsWith('[') && /\]:\d+$/.test(s)) {
    return { empty: false, ok: false, error: '请不要在 IP 中包含端口，请在右侧端口输入框填写' };
  }
  const cleaned = s.replace(/^\[|\]$/g, '');
  if (cleaned.includes(':') && isValidIpv4(cleaned.split(':')[0])) {
    return { empty: false, ok: false, error: '请不要在 IP 中包含端口，请在右侧端口输入框填写' };
  }
  if (!isValidIpv4(cleaned) && !isValidIpv6(cleaned)) {
    return { empty: false, ok: false, error: '请输入有效的 IPv4 或 IPv6 地址，例如 149.154.167.91 或 2001:67c:4e8::1' };
  }
  return { empty: false, ok: true, ip: cleaned, error: '' };
}

function validateIpDiagnosticInputs() {
  const raw = document.getElementById('chk-ip')?.value || '';
  const portRaw = (document.getElementById('chk-ip-port')?.value || '').trim();
  const btnCheck = document.getElementById('btn-check-ip');
  const btnTest = document.getElementById('btn-speedtest-ip');
  const hint = document.getElementById('chk-ip-validation');

  const ipCheck = validateIpInputText(raw);
  const portNum = /^\d+$/.test(portRaw) ? parseInt(portRaw, 10) : NaN;
  const portOk = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535;

  if (btnCheck) btnCheck.disabled = !ipCheck.ok;
  if (btnTest) btnTest.disabled = !(ipCheck.ok && portOk);

  if (hint) {
    let msg = '';
    if (!ipCheck.empty && !ipCheck.ok) msg = ipCheck.error;
    else if (!portOk) msg = '测速端口号须为 1-65535 之间的整数';
    hint.textContent = msg;
    hint.style.display = msg ? 'block' : 'none';
  }
  return { ipCheck, portOk, portNum };
}

function parseIpProbeTarget() {
  const { ipCheck, portOk, portNum } = validateIpDiagnosticInputs();
  if (!ipCheck.ok) {
    toast(ipCheck.error || '请输入有效的 IPv4 或 IPv6 地址', 'err');
    return null;
  }
  if (!portOk) {
    toast('请输入有效的端口号 (1-65535)', 'err');
    return null;
  }
  const mode = document.getElementById('chk-ip-mode')?.value || 'ssh';
  return { ip: ipCheck.ip, mode, port: portNum };
}

function openIpSpeedtestPicker() {
  const tgt = parseIpProbeTarget();
  if (!tgt) return;
  const disp = tgt.ip.includes(':') ? `[${tgt.ip}]:${tgt.port}` : `${tgt.ip}:${tgt.port}`;
  openNodePicker({
    targetDesc: `测速目标：<b>${esc(disp)}</b>（协议：${esc(tgt.mode.toUpperCase())}），仅可选单节点`,
    onConfirm: tags => startIpSpeedtest(tgt.ip, tgt.mode, tgt.port, tags)
  });
}

function stopIpSpeedtest() {
  if (IP_SPEEDTEST_TASK) {
    IP_SPEEDTEST_TASK.cancel();
    IP_SPEEDTEST_TASK = null;
  }
  if (IP_SPEEDTEST_STATE) {
    IP_SPEEDTEST_STATE.running = false;
    renderIpSpeedtestBox();
  }
}

function closeIpSpeedtest() {
  if (IP_SPEEDTEST_TASK) {
    IP_SPEEDTEST_TASK.cancel();
    IP_SPEEDTEST_TASK = null;
  }
  IP_SPEEDTEST_STATE = null;
  const box = document.getElementById('chk-ip-speedtest');
  if (box) {
    box.style.display = 'none';
    box.innerHTML = '';
  }
}

function closeIpCheckResult() {
  const box = document.getElementById('chk-ip-result');
  if (box) {
    box.style.display = 'none';
    box.innerHTML = '';
  }
}

function startIpSpeedtest(ip, mode, port, tags) {
  if (IP_SPEEDTEST_TASK) IP_SPEEDTEST_TASK.cancel();
  IP_SPEEDTEST_STATE = {
    ip,
    mode,
    port,
    running: true,
    done: 0,
    total: tags.length,
    results: []
  };
  renderIpSpeedtestBox();
  IP_SPEEDTEST_TASK = runBatchedTargetSpeedtest({
    apiPath: '/api/test-ip-latency',
    payloadBase: { ip, mode, port },
    tags,
    batchSize: 12,
    onBatch: (allResults, done, total) => {
      if (!IP_SPEEDTEST_STATE) return;
      IP_SPEEDTEST_STATE.results = allResults;
      IP_SPEEDTEST_STATE.done = done;
      IP_SPEEDTEST_STATE.total = total;
      renderIpSpeedtestBox();
    },
    onDone: (allResults, cancelled) => {
      IP_SPEEDTEST_TASK = null;
      if (!IP_SPEEDTEST_STATE) return;
      IP_SPEEDTEST_STATE.results = allResults;
      IP_SPEEDTEST_STATE.running = false;
      renderIpSpeedtestBox();
      if (!cancelled) toast(`IP ${ip} 测速完成`);
    },
    onError: e => {
      IP_SPEEDTEST_TASK = null;
      if (IP_SPEEDTEST_STATE) {
        IP_SPEEDTEST_STATE.running = false;
        renderIpSpeedtestBox();
      }
      toast(e.message || '测速失败', 'err');
    }
  });
}

function renderIpSpeedtestBox() {
  const box = document.getElementById('chk-ip-speedtest');
  const st = IP_SPEEDTEST_STATE;
  if (!box || !st) return;
  box.style.display = 'block';
  const sorted = [...st.results].sort((a, b) => {
    if (a.ok !== b.ok) return a.ok ? -1 : 1;
    if (a.ok && b.ok) return (a.latency_ms ?? 999999) - (b.latency_ms ?? 999999);
    return 0;
  });
  const best = sorted.find(x => x.ok);
  const disp = st.ip.includes(':') ? `[${st.ip}]:${st.port}` : `${st.ip}:${st.port}`;
  const statusBar = st.running
    ? `<div class="banner info" style="margin-bottom:8px;">
        <span>⚡ 正在测速 <b>${esc(disp)}</b> (${esc(st.mode.toUpperCase())})：${st.done} / ${st.total} ...</span>
        <div style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="sm danger" onclick="stopIpSpeedtest()">停止测速</button>
          <button type="button" class="sm sec" onclick="closeIpSpeedtest()" title="关闭测速结果">✕ 关闭</button>
        </div>
      </div>`
    : (best
      ? `<div class="banner info" style="margin-bottom:8px;">
          <span>🏆 <b>${esc(disp)}</b> (${esc(st.mode.toUpperCase())}) 最佳节点：<b>${esc(best.tag)}</b>（<b>${best.latency_ms} ms</b>）</span>
          <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            <button type="button" class="sm pri" onclick="applyIpSpeedtestNode('${esc(st.ip)}', '${esc(best.tag)}')">🚀 一键设为代理出口</button>
            <button type="button" class="sm sec" onclick="closeIpSpeedtest()" title="关闭测速结果">✕ 关闭</button>
          </div>
        </div>`
      : `<div class="banner warn" style="margin-bottom:8px;">
          <span>⚠️ <b>${esc(disp)}</b> 所选节点均测速失败，请尝试切换测速协议/端口或更换节点。</span>
          <button type="button" class="sm sec" onclick="closeIpSpeedtest()" title="关闭测速结果">✕ 关闭</button>
        </div>`);

  const rowsHtml = sorted.length
    ? `<div class="table-wrap">
        <table>
          <thead><tr><th>排名</th><th>节点名称</th><th>延迟</th><th>状态 / 错误</th><th>操作</th></tr></thead>
          <tbody>
            ${sorted.map((r, i) => `
              <tr>
                <td class="td-num"><span class="badge ${i === 0 && r.ok ? 'ok' : ''}">#${i + 1}</span></td>
                <td style="font-weight:${i === 0 && r.ok ? '600' : '400'};">${esc(r.tag)}</td>
                <td>${r.ok ? `<span class="badge ok">${r.latency_ms} ms</span>` : '<span class="badge err">失败</span>'}</td>
                <td class="muted" style="font-size:12px;">${r.ok ? '连接正常' : esc(r.error || '超时')}</td>
                <td>${r.ok ? `<button type="button" class="sm sec" onclick="applyIpSpeedtestNode('${esc(st.ip)}', '${esc(r.tag)}')">设为出口</button>` : '-'}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>`
    : '';

  box.innerHTML = statusBar + rowsHtml;
}

function isExactIpCidrEntry(entry, canonicalIp) {
  const s = (entry || '').trim().toLowerCase();
  const ip = (canonicalIp || '').trim().toLowerCase();
  if (!s || !ip) return false;
  return s === ip || s === `${ip}/32` || s === `${ip}/128`;
}

async function persistIpGroupsImmediate(okMsg) {
  const res = await api('/api/ip-groups', { method: 'POST', body: JSON.stringify({ ip_groups: STATE.ip_groups || [] }) });
  if (res && Array.isArray(res.ip_groups)) {
    STATE.ip_groups = res.ip_groups;
  }
  IP_GROUPS_DIRTY = false;
  closeIpSpeedtest();
  renderIpGroups(STATE);
  toast(okMsg);
  await refreshStatus();
  checkIp();
}

async function applyIpSpeedtestNode(ip, nodeTag) {
  if (IP_GROUPS_DIRTY) {
    return toast('当前有未保存的 IP 规则修改，请先点击「💾 保存 IP 规则」后再一键设置', 'warn');
  }
  let chk;
  try {
    const res = await api('/api/check-ip', { method: 'POST', body: JSON.stringify({ ip }) });
    chk = res.result || res;
  } catch (e) {
    return toast(e.message || '检查 IP 分流状态失败', 'err');
  }
  const canonicalIp = chk.ip || ip;
  STATE.ip_groups = STATE.ip_groups || [];

  if (!chk.matched_group) {
    STATE.ip_groups.unshift({
      name: canonicalIp,
      outbound: nodeTag,
      cidrs: [canonicalIp],
      fallback: 'direct',
      enabled: true
    });
    IG_PAGE = 1;
    try {
      await persistIpGroupsImmediate(`已将「${canonicalIp}」添加到 IP 代理组首位，出口设为「${nodeTag}」`);
    } catch (e) { toast(e.message, 'err'); }
    return;
  }

  const g = STATE.ip_groups.find(x => x.enabled !== false && x.name === chk.matched_group);
  if (!g) {
    STATE.ip_groups.unshift({
      name: canonicalIp,
      outbound: nodeTag,
      cidrs: [canonicalIp],
      fallback: 'direct',
      enabled: true
    });
    IG_PAGE = 1;
    try {
      await persistIpGroupsImmediate(`已将「${canonicalIp}」添加到 IP 代理组首位，出口设为「${nodeTag}」`);
    } catch (e) { toast(e.message, 'err'); }
    return;
  }

  const eff = resolveEffectiveOutboundInfo(g.outbound);
  const currentExit = chk.resolved_node || eff.effectiveNode;
  if (currentExit === nodeTag) {
    toast(`「${canonicalIp}」当前已在 IP 分组「${g.name}」中，且实际出口已是「${nodeTag}」，无需修改`);
    return;
  }

  const hasExact = (g.cidrs || []).some(c => isExactIpCidrEntry(c, canonicalIp));
  const summaryHtml = `
    <div>目标 IP：<b>${esc(canonicalIp)}</b></div>
    <div>已命中 IP 分组：<b>${esc(g.name)}</b>（当前配置：${esc(eff.label)}，实际出口：<b>${esc(currentExit || '直连 DIRECT')}</b>）</div>
    <div>测速选定节点：<b>${esc(nodeTag)}</b></div>
  `;
  const detailHtml = hasExact
    ? `• <b>移出原分组并新建置顶</b>：从「${esc(g.name)}」移除 <code>${esc(canonicalIp)}</code>，并在最前面新建独立分组指向 <b>${esc(nodeTag)}</b>。<br>• <b>更新原分组出口</b>：直接将「${esc(g.name)}」的出站修改为 <b>${esc(nodeTag)}</b>。`
    : `• <b>新建置顶独立分组</b>：「${esc(g.name)}」通过网段 CIDR 匹配了 <code>${esc(canonicalIp)}</code>，在最前面新建 <code>${esc(canonicalIp)}</code> 单 IP 分组即可优先走 <b>${esc(nodeTag)}</b>（保留原网段规则）。<br>• <b>更新原分组出口</b>：直接将「${esc(g.name)}」的出站修改为 <b>${esc(nodeTag)}</b>。`;

  openRouteConflictModal({
    summaryHtml,
    detailHtml,
    moveLabel: hasExact ? '移出原分组并新建置顶' : '新建置顶独立分组',
    updateLabel: `更新「${g.name}」出口`,
    onMove: async () => {
      if (hasExact) {
        g.cidrs = (g.cidrs || []).filter(c => !isExactIpCidrEntry(c, canonicalIp));
      }
      STATE.ip_groups.unshift({
        name: canonicalIp,
        outbound: nodeTag,
        cidrs: [canonicalIp],
        fallback: 'direct',
        enabled: true
      });
      IG_PAGE = 1;
      try {
        await persistIpGroupsImmediate(
          hasExact
            ? `已将「${canonicalIp}」从「${g.name}」移出并置顶新建，出口设为「${nodeTag}」`
            : `已为「${canonicalIp}」新建置顶 IP 分组，出口设为「${nodeTag}」`
        );
      } catch (e) { toast(e.message, 'err'); }
    },
    onUpdate: async () => {
      g.outbound = nodeTag;
      try {
        await persistIpGroupsImmediate(`已将 IP 分组「${g.name}」的出口更新为「${nodeTag}」`);
      } catch (e) { toast(e.message, 'err'); }
    }
  });
}

async function checkIp() {
  const raw = document.getElementById('chk-ip').value.trim();
  if (!raw) return toast('请输入要诊断的 IPv4 或 IPv6 地址', 'err');
  const box = document.getElementById('chk-ip-result');
  try {
    const res = await api('/api/check-ip', {method:'POST', body: JSON.stringify({ip: raw})});
    const r = res.result || res;
    const notices = [];
    if (!STATE.tproxy_enabled) {
      notices.push('⚠️ 当前全局透明代理<b>未开启</b>：以下为规则预演，当前仅手动代理 (:2334) 生效；开启顶部「透明代理」后局域网设备才会自动按此分流。');
    }
    if (IP_GROUPS_DIRTY) {
      notices.push('💡 检测到未保存的 IP 规则修改，当前诊断基于已保存规则，请先点击下方「💾 保存 IP 规则」。');
    }
    box.className = STATE.tproxy_enabled ? 'banner info' : 'banner warn';
    box.style.display = 'block';
    box.innerHTML = `
      <div style="width:100%;">
        ${notices.length ? `<div style="margin-bottom:6px;line-height:1.5;">${notices.join('<br>')}</div>` : ''}
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">
          <div><b>${esc(r.ip)}</b> · ${esc(r.configured_outbound)}</div>
          <button type="button" class="sm sec" onclick="closeIpCheckResult()" title="关闭诊断结果">✕</button>
        </div>
        <div style="margin-top:4px;">${esc(r.summary)}</div>
        <div class="muted" style="margin-top:4px;font-size:12px;">实际走线：${esc(r.traffic_path)}</div>
      </div>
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

function isValidIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255 && (p.length === 1 || !p.startsWith('0')));
}

function isValidIpv6(ip) {
  if (!ip || ip.includes(':::') || (ip.match(/::/g) || []).length > 1) return false;
  if (!/^[0-9a-fA-F:]+$/.test(ip)) return false;
  const sides = ip.split('::');
  if (sides.length === 1) {
    const segs = sides[0].split(':');
    return segs.length === 8 && segs.every(s => /^[0-9a-fA-F]{1,4}$/.test(s));
  }
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides[1] ? sides[1].split(':') : [];
  if (left.length + right.length >= 8) return false;
  return [...left, ...right].every(s => /^[0-9a-fA-F]{1,4}$/.test(s));
}

function isValidIpOrCidr(raw) {
  const s = (raw || '').trim();
  if (!s) return false;
  const slashIdx = s.indexOf('/');
  if (slashIdx === -1) {
    return isValidIpv4(s) || isValidIpv6(s);
  }
  if (s.indexOf('/', slashIdx + 1) !== -1) return false;
  const addr = s.slice(0, slashIdx).trim();
  const prefixStr = s.slice(slashIdx + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  if (isValidIpv4(addr)) return prefix >= 0 && prefix <= 32;
  if (isValidIpv6(addr)) return prefix >= 0 && prefix <= 128;
  return false;
}

function collectInvalidCidrsFromGroups(groups) {
  const invalid = [];
  for (const g of (groups || [])) {
    for (const c of (g.cidrs || [])) {
      const t = (c || '').trim();
      if (t && !isValidIpOrCidr(t) && !invalid.includes(t)) {
        invalid.push(t);
      }
    }
  }
  return invalid;
}

function updateIgDirtyUI() {
  const warn = document.getElementById('ig-dirty-warn');
  const btn = document.getElementById('btn-save-ig');
  if (warn) warn.style.display = IP_GROUPS_DIRTY ? 'flex' : 'none';
  if (btn) btn.textContent = IP_GROUPS_DIRTY ? '💾 保存 IP 规则 *' : '💾 保存 IP 规则';
}

function renderIpGroups(s) {
  syncViewModeBtns('ig-view-card-btn', 'ig-view-list-btn', IG_VIEW_MODE);
  const groups = s.ip_groups || [];
  document.getElementById('ig-count-badge').textContent = groups.length;
  updateIgDirtyUI();
  const dupWarn = document.getElementById('dup-cidr-warn');
  if (s.duplicate_cidrs && s.duplicate_cidrs.length) {
    dupWarn.style.display = 'flex';
    dupWarn.textContent = `⚠️ 检测到 ${s.duplicate_cidrs.length} 个重复 CIDR（如 ${s.duplicate_cidrs[0].cidr}），将按序号从上到下的第一条规则生效。`;
  } else {
    dupWarn.style.display = 'none';
  }
  const invWarn = document.getElementById('invalid-cidr-warn');
  const invalidList = collectInvalidCidrsFromGroups(groups);
  if (invWarn) {
    if (invalidList.length) {
      invWarn.style.display = 'flex';
      invWarn.textContent = `⚠️ 检测到 ${invalidList.length} 条无效 IP/CIDR（如 "${invalidList[0]}"），建议编辑删除；若未删除，保存时将自动排除。`;
    } else {
      invWarn.style.display = 'none';
    }
  }
  const box = document.getElementById('ig-list');
  if (!groups.length) {
    box.className = 'list-cards';
    box.innerHTML = '<div class="muted">当前暂无代理 IP 分组，所有纯 IP 流量均走硬件直连；可点击上方「+ 新建分组」或「+ Telegram」。</div>';
    renderPagerBar('ig-pager', null, 'setIgPage', 'setIgPageSize');
    return;
  }
  const paged = paginateItems(groups, IG_PAGE, IG_PAGE_SIZE);
  IG_PAGE = paged.page;
  const pageGroups = paged.slice;

  if (IG_VIEW_MODE === 'list') {
    box.className = 'table-wrap';
    box.innerHTML = `
      <table>
        <thead>
          <tr>
            <th style="width:52px;">序号</th><th>分组名称</th><th>状态</th><th>出站 / 回退</th><th>CIDR 预览</th><th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${pageGroups.map((g, i) => {
            const idx = paged.start + i;
            const cidrs = g.cidrs || [];
            const enabled = g.enabled !== false;
            const ob = describeOutbound(g.outbound);
            const preview = cidrs.slice(0, 3).join(', ') + (cidrs.length > 3 ? ` 等 ${cidrs.length} 条` : '');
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
              <td class="td-ellipsis mono muted" title="${esc(cidrs.join(', '))}" style="max-width:240px;font-size:12px;">
                ${cidrs.length ? `${esc(preview)} (${cidrs.length})` : '暂无 CIDR'}
              </td>
              <td>
                <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                  <button class="sm ${enabled ? 'warn' : 'ok'}" onclick="toggleIg(${idx})">${enabled ? '⏸ 停用' : '▶ 启用'}</button>
                  <button class="sm sec" onclick="moveIg(${idx},-1)" ${idx === 0 ? 'disabled' : ''} title="提高优先级">↑</button>
                  <button class="sm sec" onclick="moveIg(${idx},1)" ${idx === groups.length - 1 ? 'disabled' : ''} title="降低优先级">↓</button>
                  <button class="sm pri" onclick="openIgModal(${idx})">编辑</button>
                  <button class="sm danger" onclick="removeIg(${idx})">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`;
    renderPagerBar('ig-pager', paged, 'setIgPage', 'setIgPageSize');
    return;
  }

  box.className = 'list-cards';
  box.innerHTML = pageGroups.map((g, i) => {
    const idx = paged.start + i;
    const cidrs = g.cidrs || [];
    const enabled = g.enabled !== false;
    const ob = describeOutbound(g.outbound);
    const previewLimit = 6;
    const chips = cidrs.slice(0, previewLimit).map(c => `<span class="dg-chip" title="${esc(c)}">${esc(c)}</span>`).join('');
    const moreChip = cidrs.length > previewLimit ? `<span class="dg-chip more">+${cidrs.length - previewLimit} 条</span>` : '';
    return `
    <div class="item-card${enabled ? '' : ' disabled-item'}">
      <div class="item-top">
        <div class="item-head-main" style="display:flex;align-items:center;gap:6px;">
          <span class="badge">#${idx + 1}</span>
          <div class="item-name" title="${esc(g.name)}">${esc(g.name)}</div>
        </div>
        <div class="item-badges">
          <span class="badge ${enabled ? 'ok' : 'warn'}">${enabled ? '已启用' : '已停用'}</span>
          <span class="badge">${cidrs.length} 条 CIDR</span>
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
          ${cidrs.length ? chips + moreChip : '<span class="muted" style="font-size:12px;">暂无 CIDR，点击「编辑」添加</span>'}
        </div>
      </div>
      <div class="item-actions">
        <button class="sm ${enabled ? 'warn' : 'ok'}" onclick="toggleIg(${idx})">${enabled ? '⏸ 停用' : '▶ 启用'}</button>
        <button class="sm sec" onclick="moveIg(${idx},-1)" ${idx === 0 ? 'disabled' : ''} title="提高优先级">↑ 上移</button>
        <button class="sm sec" onclick="moveIg(${idx},1)" ${idx === groups.length - 1 ? 'disabled' : ''} title="降低优先级">↓ 下移</button>
        <button class="sm pri" onclick="openIgModal(${idx})">编辑</button>
        <button class="sm danger" onclick="removeIg(${idx})">删除</button>
      </div>
    </div>`;
  }).join('');
  renderPagerBar('ig-pager', paged, 'setIgPage', 'setIgPageSize');
}

function updateIgEditCount() {
  const lines = document.getElementById('ig-edit-cidrs').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const invalid = lines.filter(l => !isValidIpOrCidr(l));
  document.getElementById('ig-edit-cnt').textContent = invalid.length
    ? `${lines.length} 条规则（${invalid.length} 条无效）`
    : `${lines.length} 条规则`;
  const warn = document.getElementById('ig-edit-invalid-warn');
  if (warn) {
    if (invalid.length) {
      warn.style.display = 'block';
      const preview = invalid.slice(0, 3).map(x => `"${esc(x)}"`).join('、');
      const more = invalid.length > 3 ? ` 等 ${invalid.length} 条` : '';
      warn.innerHTML = `⚠️ 发现无效条目：${preview}${more}。请删除或修正为合法 IPv4/IPv6 或 CIDR；若未删除，保存时将自动排除。`;
    } else {
      warn.style.display = 'none';
    }
  }
}

function openIgModal(idx) {
  const isNew = idx == null || idx < 0;
  const g = isNew ? {name: '', outbound: '__default__', cidrs: [], fallback: 'direct'} : STATE.ip_groups[idx];
  document.getElementById('modal-ig-title').textContent = isNew ? '新建 IP 分组' : '编辑 IP 分组';
  document.getElementById('ig-edit-idx').value = isNew ? '-1' : String(idx);
  document.getElementById('ig-edit-name').value = g.name || '';
  const sel = document.getElementById('ig-edit-outbound');
  sel.innerHTML = buildOutboundOptions(g.outbound || '__default__');
  sel.value = g.outbound || '__default__';
  document.getElementById('ig-edit-fallback').value = g.fallback === 'default' ? 'default' : 'direct';
  document.getElementById('ig-edit-cidrs').value = (g.cidrs || []).join('\n');
  updateIgEditCount();
  openModal('modal-ig');
}

function saveIgModal() {
  const idx = parseInt(document.getElementById('ig-edit-idx').value, 10);
  const name = document.getElementById('ig-edit-name').value.trim();
  if (!name) return toast('请输入分组名称', 'err');
  const outbound = document.getElementById('ig-edit-outbound').value;
  const fallback = document.getElementById('ig-edit-fallback').value === 'default' ? 'default' : 'direct';
  const cidrs = document.getElementById('ig-edit-cidrs').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  STATE.ip_groups = STATE.ip_groups || [];
  if (idx < 0 || idx >= STATE.ip_groups.length) {
    STATE.ip_groups.unshift({name, outbound, cidrs, fallback, enabled: true});
    IG_PAGE = 1;
  } else {
    const enabled = STATE.ip_groups[idx]?.enabled !== false;
    STATE.ip_groups[idx] = {name, outbound, cidrs, fallback, enabled};
  }
  IP_GROUPS_DIRTY = true;
  closeModal('modal-ig');
  renderIpGroups(STATE);
  toast('已暂存修改，请点击「保存 IP 规则」使其生效');
}

function toggleIg(idx) {
  const g = STATE.ip_groups && STATE.ip_groups[idx];
  if (!g) return;
  g.enabled = g.enabled === false;
  IP_GROUPS_DIRTY = true;
  renderIpGroups(STATE);
  toast(`已${g.enabled ? '启用' : '停用'}「${g.name}」，请点击「保存 IP 规则」使其生效`);
}

function moveIg(idx, delta) {
  const j = idx + delta;
  if (j < 0 || j >= STATE.ip_groups.length) return;
  const tmp = STATE.ip_groups[idx];
  STATE.ip_groups[idx] = STATE.ip_groups[j];
  STATE.ip_groups[j] = tmp;
  IP_GROUPS_DIRTY = true;
  renderIpGroups(STATE);
}

function removeIg(idx) {
  const name = STATE.ip_groups[idx]?.name || '';
  if (!confirm(`确定删除 IP 分组「${name}」？`)) return;
  STATE.ip_groups.splice(idx, 1);
  IP_GROUPS_DIRTY = true;
  renderIpGroups(STATE);
}

function addIpPreset(key) {
  const p = IP_PRESETS[key];
  if (!p) return;
  STATE.ip_groups = STATE.ip_groups || [];
  STATE.ip_groups.unshift({name: p.name, outbound: p.outbound, cidrs: [...p.cidrs], fallback: 'direct', enabled: true});
  IG_PAGE = 1;
  IP_GROUPS_DIRTY = true;
  renderIpGroups(STATE);
  toast(`已添加「${p.name}」到首位，请记得点击「保存 IP 规则」`);
}

function addCustomIpGroup() {
  openIgModal(-1);
}

async function saveIpGroups() {
  try {
    const res = await api('/api/ip-groups', {method:'POST', body: JSON.stringify({ip_groups: STATE.ip_groups || []})});
    if (res && Array.isArray(res.ip_groups)) {
      STATE.ip_groups = res.ip_groups;
    }
    IP_GROUPS_DIRTY = false;
    if (res && res.invalid_cidrs && res.invalid_cidrs.length) {
      toast(`已保存，并自动排除 ${res.invalid_cidrs.length} 条无效 IP/CIDR`, 'warn');
    } else {
      toast('IP 规则已保存并生效');
    }
    renderIpGroups(STATE);
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

window.addEventListener('beforeunload', e => {
  if (IP_GROUPS_DIRTY) {
    e.preventDefault();
    e.returnValue = '';
  }
});

bootPage(
  s => {
    const igBox = document.getElementById('ig-list');
    const igPager = document.getElementById('ig-pager');
    if (!IP_GROUPS_DIRTY && !isInteractingInside(igBox) && !isInteractingInside(igPager)) {
      renderIpGroups(s);
    }
  },
  () => !IP_GROUPS_DIRTY
);
validateIpDiagnosticInputs();
