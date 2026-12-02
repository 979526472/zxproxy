const JSON_IMPORT_EXAMPLE = JSON.stringify({
  outbounds: [
    {
      type: "vless",
      tag: "示例-HK-Reality",
      server: "example-hk.invalid",
      server_port: 443,
      uuid: "00000000-0000-0000-0000-000000000000",
      flow: "xtls-rprx-vision",
      tls: {
        enabled: true,
        server_name: "www.example.com",
        reality: {
          enabled: true,
          public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          short_id: "01234567"
        }
      }
    },
    {
      type: "hysteria2",
      tag: "示例-JP-Hy2",
      server: "example-jp.invalid",
      server_port: 8443,
      password: "example-password-placeholder",
      tls: {
        enabled: true,
        server_name: "example-jp.invalid",
        insecure: false
      }
    }
  ]
}, null, 2);

let NODE_VIEW_MODE = (() => {
  try { return localStorage.getItem('zxproxy_node_view') === 'list' ? 'list' : 'card'; }
  catch { return 'card'; }
})();
const SELECTED_NODE_TAGS = new Set();
let NODE_SORT_MODE = (() => {
  try {
    const v = localStorage.getItem('zxproxy_node_sort');
    return (v === 'lat_asc' || v === 'lat_desc') ? v : 'default';
  } catch { return 'default'; }
})();
let SPEEDTEST_POLL_TIMER = null;
let WAS_SPEEDTEST_RUNNING = false;

function setNodeViewMode(mode) {
  NODE_VIEW_MODE = mode === 'list' ? 'list' : 'card';
  try { localStorage.setItem('zxproxy_node_view', NODE_VIEW_MODE); } catch {}
  renderNodes(STATE);
}
async function onIpPreferenceChange(val) {
  const labels = {
    auto: '自动竞速 (Happy Eyeballs)',
    prefer_v4: '优先 IPv4',
    prefer_v6: '优先 IPv6'
  };
  try {
    await api('/api/ip-preference', {method:'POST', body: JSON.stringify({ip_preference: val})});
    STATE.ip_preference = val;
    toast('全局 IP 偏好已切换为 ' + (labels[val] || val));
  } catch (e) { toast(e.message, 'err'); }
}
async function onNodeIpPrefChange(tag, val) {
  try {
    const payload = {tag, ip_preference: val === 'inherit' ? null : val};
    await api('/api/node/ip-preference', {method:'POST', body: JSON.stringify(payload)});
    const n = (STATE.nodes || []).find(x => x.tag === tag);
    if (n) n.ip_preference = val === 'inherit' ? null : val;
    toast('节点 IP 偏好已更新');
  } catch (e) { toast(e.message, 'err'); }
}
function ipPrefSelectHtml(n) {
  const cur = n.ip_preference || 'inherit';
  return `<select class="sm" style="width:auto;padding:3px 6px;font-size:11px;" title="节点 IP 偏好覆盖" onchange="onNodeIpPrefChange('${esc(n.tag)}', this.value)">
    <option value="inherit" ${cur === 'inherit' ? 'selected' : ''}>IP: 跟随全局</option>
    <option value="auto" ${cur === 'auto' ? 'selected' : ''}>IP: 自动竞速</option>
    <option value="prefer_v4" ${cur === 'prefer_v4' ? 'selected' : ''}>IP: 优先 v4</option>
    <option value="prefer_v6" ${cur === 'prefer_v6' ? 'selected' : ''}>IP: 优先 v6</option>
  </select>`;
}
async function onSpeedtestTargetChange(val) {
  try {
    await api('/api/speedtest-target', {method:'POST', body: JSON.stringify({target: val})});
    STATE.speedtest_target = val;
    toast('测速目标站已切换为 ' + (val === 'cloudflare' ? 'Cloudflare' : 'Google (gstatic)'));
  } catch (e) { toast(e.message, 'err'); }
}
function syncNodeToolbar(s) {
  const ipSel = document.getElementById('ip-preference-sel');
  if (ipSel && document.activeElement !== ipSel) {
    ipSel.value = ['auto', 'prefer_v4', 'prefer_v6'].includes(s.ip_preference) ? s.ip_preference : 'prefer_v4';
  }
  const targetSel = document.getElementById('speedtest-target-sel');
  if (targetSel && document.activeElement !== targetSel) {
    targetSel.value = s.speedtest_target === 'cloudflare' ? 'cloudflare' : 'google';
  }
  const cBtn = document.getElementById('node-view-card-btn');
  const lBtn = document.getElementById('node-view-list-btn');
  if (cBtn) cBtn.classList.toggle('active', NODE_VIEW_MODE === 'card');
  if (lBtn) lBtn.classList.toggle('active', NODE_VIEW_MODE === 'list');

  const subSel = document.getElementById('node-filter-sub');
  if (subSel && document.activeElement !== subSel) {
    const cur = subSel.value;
    const subs = s.subscriptions || [];
    const nextHtml = '<option value="">全部来源</option><option value="__manual__">手动导入/本地</option>' +
      subs.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join('');
    if (subSel.innerHTML !== nextHtml) {
      subSel.innerHTML = nextHtml;
      if ([...subSel.options].some(o => o.value === cur)) subSel.value = cur;
      else subSel.value = '';
    }
  }
}

function setNodeSortMode(mode) {
  NODE_SORT_MODE = (mode === 'lat_asc' || mode === 'lat_desc') ? mode : 'default';
  try { localStorage.setItem('zxproxy_node_sort', NODE_SORT_MODE); } catch {}
  renderNodes(STATE);
}
function cycleNodeSortMode() {
  const next = NODE_SORT_MODE === 'default'
    ? 'lat_asc'
    : (NODE_SORT_MODE === 'lat_asc' ? 'lat_desc' : 'default');
  setNodeSortMode(next);
}
function sortLatencyRank(lat) {
  if (lat == null) return 2;
  if (lat < 0) return 3;
  return 1;
}
function getFilteredNodes(s) {
  const allNodes = (s && s.nodes) || [];
  const subFilter = document.getElementById('node-filter-sub')?.value || '';
  const kw = (document.getElementById('node-filter-kw')?.value || '').trim().toLowerCase();
  const filtered = allNodes.filter(n => {
    if (subFilter === '__manual__' && n.source_sub) return false;
    if (subFilter && subFilter !== '__manual__' && n.source_sub !== subFilter) return false;
    if (kw) {
      const hay = `${n.tag} ${n.server}:${n.port} ${n.transport}`.toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    return true;
  });
  if (NODE_SORT_MODE === 'lat_asc') {
    filtered.sort((a, b) => {
      const ra = sortLatencyRank(a.latency_ms), rb = sortLatencyRank(b.latency_ms);
      if (ra !== rb) return ra - rb;
      if (ra === 1) return a.latency_ms - b.latency_ms;
      return 0;
    });
  } else if (NODE_SORT_MODE === 'lat_desc') {
    const descRank = lat => (lat == null ? 3 : (lat < 0 ? 2 : 1));
    filtered.sort((a, b) => {
      const ra = descRank(a.latency_ms), rb = descRank(b.latency_ms);
      if (ra !== rb) return ra - rb;
      if (ra === 1) return b.latency_ms - a.latency_ms;
      return 0;
    });
  }
  return filtered;
}

function syncSpeedtestProgress(s) {
  const p = s && s.speedtest_progress;
  const box = document.getElementById('node-speedtest-progress');
  const btn = document.getElementById('btn-test-all');
  if (!p) return;

  if (p.running) {
    WAS_SPEEDTEST_RUNNING = true;
    if (btn) {
      btn.disabled = true;
      btn.textContent = `⏳ 测速中 (${p.completed}/${p.total})`;
    }
    if (box) {
      const pct = p.total > 0 ? Math.min(100, Math.round((p.completed / p.total) * 100)) : 0;
      box.classList.add('show');
      document.getElementById('st-prog-title').textContent = '⚡ 正在测速...';
      document.getElementById('st-prog-pct').textContent = `${pct}%`;
      document.getElementById('st-prog-current').textContent = p.current_tag ? `最近完成: ${p.current_tag}` : '正在并发探测节点延迟...';
      document.getElementById('st-prog-ok').textContent = `成功 ${p.succeeded}`;
      document.getElementById('st-prog-fail').textContent = `超时 ${p.failed}`;
      document.getElementById('st-prog-count').textContent = `${p.completed} / ${p.total}`;
      document.getElementById('st-prog-fill').style.width = `${pct}%`;
    }
    startSpeedtestPolling();
  } else {
    if (btn) {
      btn.disabled = false;
      btn.textContent = '⚡ 全部测速';
    }
    if (WAS_SPEEDTEST_RUNNING) {
      WAS_SPEEDTEST_RUNNING = false;
      stopSpeedtestPolling();
      if (box && p.total > 0) {
        box.classList.add('show');
        document.getElementById('st-prog-title').textContent = '✅ 测速完成';
        document.getElementById('st-prog-pct').textContent = '100%';
        document.getElementById('st-prog-current').textContent = '';
        document.getElementById('st-prog-ok').textContent = `成功 ${p.succeeded}`;
        document.getElementById('st-prog-fail').textContent = `超时 ${p.failed}`;
        document.getElementById('st-prog-count').textContent = `${p.completed} / ${p.total}`;
        document.getElementById('st-prog-fill').style.width = '100%';
      }
      toast(`全部节点测速完成：成功 ${p.succeeded}，超时 ${p.failed}`);
    } else if (box && !p.running && p.total === 0) {
      box.classList.remove('show');
    }
  }
}
function startSpeedtestPolling() {
  if (SPEEDTEST_POLL_TIMER) return;
  SPEEDTEST_POLL_TIMER = setInterval(() => {
    refreshStatus();
  }, 350);
}
function stopSpeedtestPolling() {
  if (SPEEDTEST_POLL_TIMER) {
    clearInterval(SPEEDTEST_POLL_TIMER);
    SPEEDTEST_POLL_TIMER = null;
  }
}

function syncNodeBatchBar(filteredNodes) {
  const allChk = document.getElementById('node-select-all-chk');
  const selBadge = document.getElementById('node-selected-badge');
  const timeoutBtn = document.getElementById('btn-select-timeout');
  const clearBtn = document.getElementById('btn-clear-selection');
  const delBtn = document.getElementById('btn-delete-selected');

  const totalSelected = SELECTED_NODE_TAGS.size;
  const visibleSelected = filteredNodes.filter(n => SELECTED_NODE_TAGS.has(n.tag)).length;
  const timeoutCount = filteredNodes.filter(n => n.latency_ms != null && n.latency_ms < 0).length;

  if (allChk) {
    allChk.disabled = filteredNodes.length === 0;
    allChk.checked = filteredNodes.length > 0 && visibleSelected === filteredNodes.length;
    allChk.indeterminate = visibleSelected > 0 && visibleSelected < filteredNodes.length;
  }
  if (selBadge) {
    selBadge.textContent = `已选 ${totalSelected}`;
    selBadge.className = totalSelected > 0 ? 'badge pri' : 'badge';
  }
  if (timeoutBtn) {
    timeoutBtn.textContent = `⏱ 选中超时 (${timeoutCount})`;
  }
  if (clearBtn) {
    clearBtn.style.display = totalSelected > 0 ? '' : 'none';
  }
  if (delBtn) {
    delBtn.disabled = totalSelected === 0;
    delBtn.textContent = totalSelected > 0 ? `🗑 删除选中 (${totalSelected})` : '🗑 删除选中';
  }
}
function toggleNodeSelect(tag, checked) {
  if (!tag) return;
  if (checked) SELECTED_NODE_TAGS.add(tag);
  else SELECTED_NODE_TAGS.delete(tag);
  renderNodes(STATE);
}
function toggleSelectAllNodes(checked) {
  const nodes = getFilteredNodes(STATE);
  for (const n of nodes) {
    if (checked) SELECTED_NODE_TAGS.add(n.tag);
    else SELECTED_NODE_TAGS.delete(n.tag);
  }
  renderNodes(STATE);
}
function selectTimeoutNodes() {
  const nodes = getFilteredNodes(STATE);
  const timeouts = nodes.filter(n => n.latency_ms != null && n.latency_ms < 0);
  if (!timeouts.length) {
    toast('当前列表暂无测速超时的节点（请先执行测速）');
    return;
  }
  for (const n of timeouts) SELECTED_NODE_TAGS.add(n.tag);
  renderNodes(STATE);
  toast(`已选中 ${timeouts.length} 个超时节点`);
}
function clearNodeSelection() {
  SELECTED_NODE_TAGS.clear();
  renderNodes(STATE);
}
async function deleteSelectedNodes() {
  const tags = Array.from(SELECTED_NODE_TAGS);
  if (!tags.length) return;
  if (!confirm(`确定删除已选中的 ${tags.length} 个节点？若域名组直接绑定了其中节点，将自动回退；动态或开启自动清理的静态组合也会同步更新。`)) return;
  const delBtn = document.getElementById('btn-delete-selected');
  if (delBtn) delBtn.disabled = true;
  try {
    const r = await api('/api/nodes/delete', {method:'POST', body: JSON.stringify({tags})});
    for (const t of tags) SELECTED_NODE_TAGS.delete(t);
    toast(`已删除 ${r.deleted || tags.length} 个节点`);
    refreshStatus();
  } catch (e) {
    toast(e.message, 'err');
    if (delBtn) delBtn.disabled = SELECTED_NODE_TAGS.size === 0;
  }
}

function renderNodes(s) {
  syncNodeToolbar(s);
  syncSpeedtestProgress(s);
  const sortSel = document.getElementById('node-sort-mode');
  if (sortSel && document.activeElement !== sortSel) sortSel.value = NODE_SORT_MODE;
  const allNodes = s.nodes || [];
  const validTags = new Set(allNodes.map(n => n.tag));
  for (const t of Array.from(SELECTED_NODE_TAGS)) {
    if (!validTags.has(t)) SELECTED_NODE_TAGS.delete(t);
  }

  const subFilter = document.getElementById('node-filter-sub')?.value || '';
  const kw = (document.getElementById('node-filter-kw')?.value || '').trim().toLowerCase();
  const nodes = getFilteredNodes(s);
  syncNodeBatchBar(nodes);

  document.getElementById('node-count-badge').textContent = (subFilter || kw)
    ? `${nodes.length} / ${allNodes.length}`
    : `${allNodes.length}`;

  const box = document.getElementById('node-list');
  if (!allNodes.length) {
    box.className = 'list-cards';
    box.innerHTML = '<div class="muted">暂无节点，请点击上方「JSON 导入」或「订阅地址导入」。</div>';
    return;
  }
  if (!nodes.length) {
    box.className = 'list-cards';
    box.innerHTML = '<div class="muted">当前筛选条件下无匹配节点。</div>';
    return;
  }

  const latHtml = n => n.latency_ms == null
    ? '<span class="badge">未测速</span>'
    : (n.latency_ms < 0 ? '<span class="badge err">超时</span>' : `<span class="badge ok">${n.latency_ms} ms</span>`);

  if (NODE_VIEW_MODE === 'list') {
    const visibleSelected = nodes.filter(n => SELECTED_NODE_TAGS.has(n.tag)).length;
    const tblAllChecked = nodes.length > 0 && visibleSelected === nodes.length;
    const sortMark = NODE_SORT_MODE === 'lat_asc' ? ' ↑' : (NODE_SORT_MODE === 'lat_desc' ? ' ↓' : ' ↕');
    box.className = 'table-wrap';
    box.innerHTML = `
      <table>
        <thead>
          <tr>
            <th style="width:36px;"><input type="checkbox" id="node-table-select-all" class="node-chk" ${tblAllChecked ? 'checked' : ''} onchange="toggleSelectAllNodes(this.checked)" title="全选当前"></th>
            <th>节点名称</th><th>类型 / 来源</th><th>地址</th><th class="th-sort" onclick="cycleNodeSortMode()" title="点击切换延迟排序">延迟${sortMark}</th><th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${nodes.map(n => {
            const checked = SELECTED_NODE_TAGS.has(n.tag);
            const subTag = n.source_sub ? `<span class="badge">${esc(subNameById(n.source_sub))}</span>` : '';
            const hostPort = `${n.server}:${n.port}`;
            const rowBg = checked ? 'background:var(--pri-bg);' : (n.active ? 'background:var(--pri-bg);' : '');
            return `
            <tr ${rowBg ? `style="${rowBg}"` : ''}>
              <td><input type="checkbox" class="node-chk" data-tag="${esc(n.tag)}" ${checked ? 'checked' : ''} onchange="toggleNodeSelect(this.dataset.tag, this.checked)"></td>
              <td class="td-ellipsis" title="${esc(n.tag)}" style="max-width:220px;font-weight:600;">
                ${n.active ? '<span class="badge pri" style="margin-right:4px;">默认</span>' : ''}${esc(n.tag)}
              </td>
              <td>
                <div style="display:flex;gap:4px;align-items:center;flex-wrap:wrap;">
                  <span class="badge mono">${esc(n.transport)}</span>${subTag}${n.supported ? '' : '<span class="badge err">配置不完整</span>'}
                </div>
              </td>
              <td class="td-ellipsis mono muted" title="${esc(hostPort)}" style="max-width:240px;font-size:12px;">${esc(hostPort)}</td>
              <td>${latHtml(n)}</td>
              <td>
                <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                  ${ipPrefSelectHtml(n)}
                  ${n.active ? '' : `<button class="sm pri" onclick="selectNode('${esc(n.tag)}')" ${n.supported ? '' : 'disabled'}>设为默认</button>`}
                  <button class="sm sec" onclick="openNodeEdit('${esc(n.tag)}')">编辑</button>
                  <button class="sm danger" onclick="deleteNode('${esc(n.tag)}')">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`;
    const tblChk = document.getElementById('node-table-select-all');
    if (tblChk) tblChk.indeterminate = visibleSelected > 0 && visibleSelected < nodes.length;
    return;
  }

  box.className = 'list-cards';
  box.innerHTML = nodes.map(n => {
    const checked = SELECTED_NODE_TAGS.has(n.tag);
    const lat = n.latency_ms == null ? '' : latHtml(n);
    const subTag = n.source_sub ? `<span class="badge">${esc(subNameById(n.source_sub))}</span>` : '';
    const hostPort = `${n.server}:${n.port}`;
    return `
    <div class="item-card ${n.active ? 'active-item' : ''} ${checked ? 'selected-item' : ''}">
      <div class="item-top">
        <div class="item-head-main" style="display:flex;align-items:center;gap:8px;">
          <input type="checkbox" class="node-chk" data-tag="${esc(n.tag)}" ${checked ? 'checked' : ''} onchange="toggleNodeSelect(this.dataset.tag, this.checked)">
          <div class="item-name" title="${esc(n.tag)}">${esc(n.tag)}</div>
        </div>
        <div class="item-badges">
          ${n.active ? '<span class="badge pri">默认</span>' : ''}
          ${lat}
        </div>
      </div>
      <div class="node-info">
        <div class="node-line">
          <span class="node-key">类型</span>
          <div class="node-tags">
            <span class="badge mono">${esc(n.transport)}</span>
            ${subTag}
            ${n.supported ? '' : '<span class="badge err">配置不完整</span>'}
          </div>
        </div>
        <div class="node-line">
          <span class="node-key">地址</span>
          <span class="node-host" title="${esc(hostPort)}">${esc(hostPort)}</span>
        </div>
      </div>
      <div class="item-actions">
        ${ipPrefSelectHtml(n)}
        ${n.active ? '' : `<button class="sm pri" onclick="selectNode('${esc(n.tag)}')" ${n.supported ? '' : 'disabled'}>设为默认</button>`}
        <button class="sm sec" onclick="openNodeEdit('${esc(n.tag)}')">编辑</button>
        <button class="sm danger" onclick="deleteNode('${esc(n.tag)}')">删除</button>
      </div>
    </div>`;
  }).join('');
}

async function selectNode(tag) {
  try {
    await api('/api/node', {method:'POST', body: JSON.stringify({tag})});
    toast('已切换默认节点: ' + tag);
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}
async function deleteNode(tag) {
  if (!confirm(`确定删除节点「${tag}」？若域名组直接绑定该节点，将自动回退为直连。`)) return;
  try {
    await api('/api/node/delete', {method:'POST', body: JSON.stringify({tag})});
    toast('已删除节点');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}
async function testAllNodes() {
  const btn = document.getElementById('btn-test-all');
  if (btn) btn.disabled = true;
  try {
    const r = await api('/api/test', {method:'POST', body: '{}'});
    if (r.total === 0) {
      toast('暂无可测速的节点');
      if (btn) btn.disabled = false;
      return;
    }
    WAS_SPEEDTEST_RUNNING = true;
    startSpeedtestPolling();
    refreshStatus();
  } catch (e) {
    toast(e.message, 'err');
    if (btn) btn.disabled = false;
  }
}
async function openNodeEdit(tag) {
  try {
    const r = await api('/api/node/detail', {method:'POST', body: JSON.stringify({tag})});
    document.getElementById('edit-node-orig').value = tag;
    document.getElementById('edit-node-json').value = r.json || r.raw_json || '';
    openModal('modal-node-edit');
  } catch (e) { toast(e.message, 'err'); }
}
async function saveNodeEdit() {
  try {
    await api('/api/node/update', {
      method:'POST',
      body: JSON.stringify({
        original_tag: document.getElementById('edit-node-orig').value,
        raw_json: document.getElementById('edit-node-json').value
      })
    });
    closeModal('modal-node-edit');
    toast('节点已更新');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

function openJsonImportModal() {
  document.getElementById('json-import-raw').value = '';
  document.getElementById('json-import-preview').textContent = '提示：支持 Sing-box JSON、Clash YAML/JSON、分享链接或 Base64；可点击右上角「填入示例」查看无真值示例。';
  openModal('modal-json-import');
}
function fillJsonExample() {
  document.getElementById('json-import-raw').value = JSON_IMPORT_EXAMPLE;
}
async function runJsonImport(overrideMode) {
  const raw = document.getElementById('json-import-raw').value.trim();
  if (!raw) return toast('请先粘贴节点配置或分享链接', 'err');
  const mode = overrideMode || document.getElementById('json-import-mode').value;
  try {
    const r = await api('/api/nodes/import', {method:'POST', body: JSON.stringify({raw, mode})});
    const sm = r.summary;
    if (mode === 'check') {
      document.getElementById('json-import-preview').textContent = `解析成功：共 ${sm.total} 个节点，新增 ${sm.new_tags.length}，重名 ${sm.duplicate_tags.length}。`;
    } else {
      closeModal('modal-json-import');
      toast(`导入完成：新增 ${sm.added}，覆盖 ${sm.overwritten}，跳过 ${sm.skipped}`);
      refreshStatus();
    }
  } catch (e) { toast(e.message, 'err'); }
}

function openSubUrlImportModal() {
  document.getElementById('suburl-import-url').value = '';
  document.getElementById('suburl-import-preview').textContent = '仅一次性导入节点，不会保存该订阅地址。';
  openModal('modal-suburl-import');
}
async function runSubUrlImport(overrideMode) {
  const url = document.getElementById('suburl-import-url').value.trim();
  if (!url) return toast('请输入订阅地址', 'err');
  const mode = overrideMode || document.getElementById('suburl-import-mode').value;
  try {
    const r = await api('/api/nodes/import-sub', {method:'POST', body: JSON.stringify({url, mode})});
    const sm = r.summary;
    if (mode === 'check') {
      document.getElementById('suburl-import-preview').textContent = `拉取成功：共 ${sm.total} 个节点，新增 ${sm.new_tags.length}，重名 ${sm.duplicate_tags.length}。`;
    } else {
      closeModal('modal-suburl-import');
      toast(`导入完成：新增 ${sm.added}，覆盖 ${sm.overwritten}，跳过 ${sm.skipped}`);
      refreshStatus();
    }
  } catch (e) { toast(e.message, 'err'); }
}

bootPage(renderNodes);
