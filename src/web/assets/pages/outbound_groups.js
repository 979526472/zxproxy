let OG_VIEW_MODE = getViewMode('zxproxy_og_view');
let OG_PAGE = 1;
let OG_PAGE_SIZE = getPageSize('zxproxy_og_page_size', 20);

function setOgViewMode(mode) {
  OG_VIEW_MODE = saveViewMode('zxproxy_og_view', mode);
  renderOutboundGroups(STATE);
}
function setOgPage(p) {
  OG_PAGE = Math.max(1, Number(p) || 1);
  renderOutboundGroups(STATE);
}
function setOgPageSize(sz) {
  OG_PAGE_SIZE = savePageSize('zxproxy_og_page_size', sz, 20);
  OG_PAGE = 1;
  renderOutboundGroups(STATE);
}
function describeOgSpeedtest(val) {
  if (val === 'cloudflare') return 'Cloudflare (http://cp.cloudflare.com/generate_204)';
  if (val === 'google') return 'Google (http://www.gstatic.com/generate_204)';
  return '跟随全局测速源';
}

function renderOutboundGroups(s) {
  syncViewModeBtns('og-view-card-btn', 'og-view-list-btn', OG_VIEW_MODE);
  const list = s.outbound_groups || [];
  document.getElementById('og-count-badge').textContent = list.length;
  const box = document.getElementById('og-list');
  if (!list.length) {
    box.className = 'list-cards';
    box.innerHTML = '<div class="muted">暂无节点组合，点击右上角「+ 新建节点组合」创建静态或动态组合。</div>';
    renderPagerBar('og-pager', null, 'setOgPage', 'setOgPageSize');
    return;
  }
  const paged = paginateItems(list, OG_PAGE, OG_PAGE_SIZE);
  OG_PAGE = paged.page;
  const pageList = paged.slice;
  const globalTags = new Set((STATE.nodes || []).map(n => n.tag));

  if (OG_VIEW_MODE === 'list') {
    box.className = 'table-wrap';
    box.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>组合名称</th><th>类型</th><th>匹配条件 / 成员</th><th>当前优选</th><th>成员数</th><th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${pageList.map(g => {
            const isDyn = g.group_mode === 'dynamic';
            const modeBadge = isDyn ? '<span class="badge pri">动态组合</span>' : '<span class="badge">静态组合</span>';
            const deletedCnt = !isDyn ? (g.members || []).filter(m => !globalTags.has(m)).length : 0;
            const extraBadges = (!isDyn && g.auto_prune_deleted ? '<span class="badge">自动清理</span>' : '')
              + (deletedCnt > 0 ? `<span class="badge warn">含 ${deletedCnt} 个已删快照</span>` : '');
            const desc = isDyn
              ? `匹配: ${g.dyn_sub_id ? '订阅[' + esc(subNameById(g.dyn_sub_id)) + '] ' : ''}${g.dyn_name_keyword ? '名称[' + esc(g.dyn_name_keyword) + '] ' : ''}${g.dyn_host_keyword ? 'Host[' + esc(g.dyn_host_keyword) + ']' : ''}`
              : `包含 ${g.members.length} 个独立快照节点`;
            const stInfo = isDyn ? `<div class="muted" style="font-size:11px;margin-top:2px;">测速: ${esc(describeOgSpeedtest(g.speedtest_target))}</div>` : '';
            return `
            <tr>
              <td class="td-ellipsis" title="${esc(g.name)}" style="max-width:180px;font-weight:600;">${esc(g.name)}</td>
              <td><div style="display:flex;gap:4px;align-items:center;flex-wrap:wrap;">${modeBadge}${extraBadges}</div></td>
              <td style="max-width:280px;"><div class="td-ellipsis" title="${desc}" style="max-width:280px;">${desc}</div>${stInfo}</td>
              <td class="td-ellipsis" title="${esc(g.selected || '未选定')}" style="max-width:180px;"><b>${esc(g.selected || '未选定')}</b></td>
              <td class="td-num">${g.members.length}</td>
              <td>
                <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                  <button class="sm pri" onclick="testOutboundGroup('${esc(g.name)}')">⚡ 测速优选</button>
                  <button class="sm sec" onclick="openOgModal('${esc(g.name)}')">编辑</button>
                  <button class="sm danger" onclick="deleteOg('${esc(g.name)}')">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`;
    renderPagerBar('og-pager', paged, 'setOgPage', 'setOgPageSize');
    return;
  }

  box.className = 'list-cards';
  box.innerHTML = pageList.map(g => {
    const isDyn = g.group_mode === 'dynamic';
    const modeBadge = isDyn
      ? '<span class="badge pri">动态组合</span>'
      : '<span class="badge">静态组合</span>';
    const deletedCnt = !isDyn
      ? (g.members || []).filter(m => !globalTags.has(m)).length
      : 0;
    const extraBadges = (!isDyn && g.auto_prune_deleted ? '<span class="badge">自动清理</span>' : '')
      + (deletedCnt > 0 ? `<span class="badge warn">含 ${deletedCnt} 个已删快照</span>` : '');
    const desc = isDyn
      ? `匹配: ${g.dyn_sub_id ? '订阅[' + esc(subNameById(g.dyn_sub_id)) + '] ' : ''}${g.dyn_name_keyword ? '名称[' + esc(g.dyn_name_keyword) + '] ' : ''}${g.dyn_host_keyword ? 'Host[' + esc(g.dyn_host_keyword) + ']' : ''}`
      : `包含 ${g.members.length} 个独立快照节点`;
    const stLine = isDyn
      ? `<div class="item-meta" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(describeOgSpeedtest(g.speedtest_target))}">测速站: ${esc(describeOgSpeedtest(g.speedtest_target))}</div>`
      : '';
    return `
    <div class="item-card">
      <div class="item-top">
        <div class="item-head-main">
          <div class="item-name" title="${esc(g.name)}">${esc(g.name)}</div>
        </div>
        <div class="item-badges">${extraBadges}${modeBadge}</div>
      </div>
      <div class="item-meta" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${desc}">${desc}</div>
      ${stLine}
      <div class="item-meta">
        当前优选: <b>${esc(g.selected || '未选定')}</b> · 成员数: ${g.members.length}
      </div>
      <div class="item-actions">
        <button class="sm pri" onclick="testOutboundGroup('${esc(g.name)}')">⚡ 测速优选</button>
        <button class="sm sec" onclick="openOgModal('${esc(g.name)}')">编辑</button>
        <button class="sm danger" onclick="deleteOg('${esc(g.name)}')">删除</button>
      </div>
    </div>`;
  }).join('');
  renderPagerBar('og-pager', paged, 'setOgPage', 'setOgPageSize');
}
function onOgModeChange() {
  const m = document.getElementById('og-mode').value;
  document.getElementById('og-static-box').style.display = m === 'static' ? 'flex' : 'none';
  document.getElementById('og-dynamic-box').style.display = m === 'dynamic' ? 'flex' : 'none';
  if (m === 'dynamic') previewDynNodes();
}
function onOgDynTriggerChange() {
  const t = document.getElementById('og-dyn-trigger').value;
  document.getElementById('og-dyn-trigger-sub-box').style.display = t === 'specific_sub' ? 'flex' : 'none';
}
function onOgSchedChange() {
  const m = document.getElementById('og-sched-mode').value;
  document.getElementById('og-sched-val-box').style.display = m === 'interval' ? 'flex' : 'none';
  document.getElementById('og-sched-daily-box').style.display = m === 'daily' ? 'flex' : 'none';
}
function parseKeywords(raw) {
  return (raw || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
}
function previewDynNodes() {
  const subId = document.getElementById('og-dyn-sub').value;
  const nKws = parseKeywords(document.getElementById('og-dyn-name-kw').value);
  const hKws = parseKeywords(document.getElementById('og-dyn-host-kw').value);
  const matched = (STATE.nodes || []).filter(n => {
    if (!n.supported) return false;
    if (!subId && !nKws.length && !hKws.length) return false;
    if (subId && n.source_sub !== subId) return false;
    if (nKws.length) {
      const tagLower = (n.tag || '').toLowerCase();
      if (!nKws.some(k => tagLower.includes(k))) return false;
    }
    if (hKws.length) {
      const srvLower = (n.server || '').toLowerCase();
      if (!hKws.some(k => srvLower.includes(k))) return false;
    }
    return true;
  });
  document.getElementById('og-dyn-preview-cnt').textContent = matched.length;
  document.getElementById('og-dyn-preview').innerHTML = matched.length
    ? matched.map(n => esc(n.tag)).join('<br>')
    : '暂无匹配节点（请至少填写一项筛选条件）';
}
function openOgModal(name) {
  const og = name ? (STATE.outbound_groups || []).find(x => x.name === name) : null;
  document.getElementById('modal-og-title').textContent = og ? '编辑节点组合' : '新建节点组合';
  document.getElementById('og-orig-name').value = og ? og.name : '';
  document.getElementById('og-name').value = og ? og.name : '';
  document.getElementById('og-mode').value = og ? (og.group_mode || 'static') : 'static';

  const subs = STATE.subscriptions || [];
  document.getElementById('og-dyn-sub').innerHTML = '<option value="">不限订阅</option>' +
    subs.map(s => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('');
  document.getElementById('og-dyn-trigger-sub').innerHTML = subs.length
    ? subs.map(s => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('')
    : '<option value="">暂无订阅</option>';

  document.getElementById('og-dyn-sub').value = og ? (og.dyn_sub_id || '') : '';
  document.getElementById('og-dyn-name-kw').value = og ? (og.dyn_name_keyword || '') : '';
  document.getElementById('og-dyn-host-kw').value = og ? (og.dyn_host_keyword || '') : '';
  document.getElementById('og-dyn-trigger').value = og ? (og.dyn_update_trigger || 'any_sub') : 'any_sub';
  document.getElementById('og-dyn-trigger-sub').value = og ? (og.dyn_trigger_sub_id || '') : '';
  document.getElementById('og-dyn-speedtest').value = (og && og.group_mode === 'dynamic') ? (og.speedtest_target || '') : '';
  document.getElementById('og-sched-mode').value = og ? (og.schedule_mode || 'interval') : 'interval';
  document.getElementById('og-interval').value = og ? (og.interval_secs || 3600) : 3600;
  document.getElementById('og-daily').value = og ? (og.daily_time || '04:00') : '04:00';

  const selectedSet = new Set(og ? (og.members || []) : []);
  const globalTags = new Set((STATE.nodes || []).map(n => n.tag));
  document.getElementById('og-auto-prune').checked = og ? !!og.auto_prune_deleted : false;
  let itemsHtml = (STATE.nodes || []).filter(n => n.supported).map(n => `
    <label class="check-item">
      <input type="checkbox" class="og-member-cb" value="${esc(n.tag)}" ${selectedSet.has(n.tag) ? 'checked' : ''}>
      <span>${esc(n.tag)}</span> <span class="muted" style="font-size:11px;">(${esc(n.server)})</span>
    </label>`).join('');
  let deletedCnt = 0;
  if (og && og.group_mode === 'static') {
    for (const m of (og.members || [])) {
      if (!globalTags.has(m)) {
        deletedCnt++;
        itemsHtml += `
        <label class="check-item og-deleted-item">
          <input type="checkbox" class="og-member-cb" value="${esc(m)}" checked>
          <span>${esc(m)}</span> <span class="badge warn">已从全局删除·保留快照</span>
        </label>`;
      }
    }
  }
  document.getElementById('og-deleted-cnt').textContent = String(deletedCnt);
  document.getElementById('og-deleted-bar').style.display = deletedCnt > 0 ? 'flex' : 'none';
  document.getElementById('og-static-members').innerHTML = itemsHtml || '<div class="muted">暂无可用节点</div>';

  onOgModeChange();
  onOgDynTriggerChange();
  onOgSchedChange();
  openModal('modal-og');
}
function clearDeletedOgMembers() {
  const items = document.querySelectorAll('#og-static-members .og-deleted-item');
  const cnt = items.length;
  items.forEach(el => el.remove());
  document.getElementById('og-deleted-bar').style.display = 'none';
  document.getElementById('og-deleted-cnt').textContent = '0';
  if (!document.querySelector('#og-static-members .check-item')) {
    document.getElementById('og-static-members').innerHTML = '<div class="muted">暂无可用节点</div>';
  }
  if (cnt > 0) toast(`已清空 ${cnt} 个已删除节点，点击「保存组合」后生效`);
}
async function saveOg() {
  const orig = document.getElementById('og-orig-name').value;
  const name = document.getElementById('og-name').value.trim();
  if (!name) return toast('请输入组合名称', 'err');
  const group_mode = document.getElementById('og-mode').value;
  const existing = orig ? (STATE.outbound_groups || []).find(x => x.name === orig) : null;
  const members = group_mode === 'static'
    ? Array.from(document.querySelectorAll('.og-member-cb:checked')).map(c => c.value)
    : [];
  const nextObj = {
    name,
    members,
    group_mode,
    static_nodes: (group_mode === 'static' && existing) ? (existing.static_nodes || []) : [],
    auto_prune_deleted: group_mode === 'static' ? document.getElementById('og-auto-prune').checked : false,
    dyn_sub_id: document.getElementById('og-dyn-sub').value,
    dyn_name_keyword: document.getElementById('og-dyn-name-kw').value.trim(),
    dyn_host_keyword: document.getElementById('og-dyn-host-kw').value.trim(),
    dyn_update_trigger: document.getElementById('og-dyn-trigger').value,
    dyn_trigger_sub_id: document.getElementById('og-dyn-trigger-sub').value,
    speedtest_target: group_mode === 'dynamic' ? document.getElementById('og-dyn-speedtest').value : '',
    schedule_mode: document.getElementById('og-sched-mode').value,
    interval_secs: parseInt(document.getElementById('og-interval').value || '3600', 10),
    daily_time: document.getElementById('og-daily').value || '04:00',
    selected: existing ? existing.selected : null,
    last_tested_unix: existing ? existing.last_tested_unix : 0
  };
  const list = [...(STATE.outbound_groups || [])];
  if (orig) {
    const idx = list.findIndex(x => x.name === orig);
    if (idx >= 0) list[idx] = nextObj;
    else list.push(nextObj);
  } else {
    if (list.some(x => x.name === name)) return toast('组合名称已存在', 'err');
    list.push(nextObj);
  }
  try {
    await api('/api/outbound-groups', {method:'POST', body: JSON.stringify({outbound_groups: list})});
    closeModal('modal-og');
    toast('节点组合已保存');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}
async function deleteOg(name) {
  if (!confirm(`确定删除节点组合「${name}」？引用该组合的域名组将自动回退为直连。`)) return;
  const list = (STATE.outbound_groups || []).filter(x => x.name !== name);
  try {
    await api('/api/outbound-groups', {method:'POST', body: JSON.stringify({outbound_groups: list})});
    toast('节点组合已删除');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}
async function testOutboundGroup(name) {
  try {
    await api('/api/outbound-groups/test', {method:'POST', body: JSON.stringify({name})});
    toast('组合测速完成');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

bootPage(renderOutboundGroups);
