let SUB_VIEW_MODE = getViewMode('zxproxy_sub_view');
let SUB_PAGE = 1;
let SUB_PAGE_SIZE = getPageSize('zxproxy_sub_page_size', 20);

function maskSubUrl(u) {
  const s = String(u || '');
  return s.replace(/([?&](?:token|key|access_token|auth)=)([^&#]+)/gi, (m, p1, p2) => {
    if (p2.length <= 4) return p1 + '****';
    return p1 + p2.slice(0, 2) + '****' + p2.slice(-2);
  });
}

function setSubViewMode(mode) {
  SUB_VIEW_MODE = saveViewMode('zxproxy_sub_view', mode);
  renderSubscriptions(STATE);
}
function setSubPage(p) {
  SUB_PAGE = Math.max(1, Number(p) || 1);
  renderSubscriptions(STATE);
}
function setSubPageSize(sz) {
  SUB_PAGE_SIZE = savePageSize('zxproxy_sub_page_size', sz, 20);
  SUB_PAGE = 1;
  renderSubscriptions(STATE);
}

function dupLabel(m) {
  return m === 'skip' ? '跳过' : (m === 'coexist' ? '共存' : '覆盖');
}
function subSchedLabel(s) {
  if (s.schedule_mode === 'daily') return `每天 ${s.daily_time}`;
  if (s.schedule_mode === 'interval') {
    if (s.interval_secs === 3600) return '每 1 小时';
    return `每 ${Math.round(s.interval_secs / 86400)} 天`;
  }
  return '关闭';
}
function fmtSubExpire(expire) {
  if (!expire || expire <= 0) return null;
  const ms = expire * 1000;
  const d = new Date(ms);
  const pad = n => String(n).padStart(2, '0');
  const dateStr = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const diff = ms - Date.now();
  if (diff < 0) return { cls: 'err', text: `已过期 (${dateStr})` };
  if (diff <= 7 * 86400000) return { cls: 'warn', text: `即将到期 (${dateStr})` };
  return { cls: '', text: `到期 ${dateStr}` };
}
function renderSubTraffic(sub, compact) {
  const u = sub && sub.userinfo;
  if (!u) return '';
  const total = Number(u.total) || 0;
  const upload = Math.max(0, Number(u.upload) || 0);
  const download = Math.max(0, Number(u.download) || 0);
  const expire = Number(u.expire) || 0;
  if (total <= 0 && expire <= 0) return '';

  const exp = fmtSubExpire(expire);
  if (total <= 0) {
    return compact
      ? `<div class="sub-traffic-mini"><span class="sub-traffic-exp ${exp.cls}">${esc(exp.text)}</span></div>`
      : `<div class="sub-traffic"><div class="sub-traffic-head"><span class="sub-traffic-val">流量不限</span><span class="sub-traffic-exp ${exp.cls}">${esc(exp.text)}</span></div></div>`;
  }

  const used = upload + download;
  const rem = Math.max(0, total - used);
  const remPct = Math.max(0, Math.min(100, (rem / total) * 100));
  const fillCls = remPct <= 10 ? 'err' : (remPct <= 30 ? 'warn' : '');
  const tip = `已上传 ${fmtBytes(upload)} · 已下载 ${fmtBytes(download)} · 已用 ${fmtBytes(used)} · 剩余 ${fmtBytes(rem)} / ${fmtBytes(total)}${exp ? ' · ' + exp.text : ''}`;
  const label = `剩余 ${fmtBytes(rem)} / ${fmtBytes(total)}`;

  if (compact) {
    return `
      <div class="sub-traffic-mini" title="${esc(tip)}">
        <div class="sub-traffic-head">
          <span class="sub-traffic-val">${esc(label)}</span>
          <span class="muted">${remPct.toFixed(0)}%</span>
        </div>
        <div class="sub-traffic-track"><div class="sub-traffic-fill ${fillCls}" style="width:${remPct.toFixed(1)}%"></div></div>
        ${exp ? `<span class="sub-traffic-exp ${exp.cls}">${esc(exp.text)}</span>` : ''}
      </div>`;
  }

  return `
    <div class="sub-traffic" title="${esc(tip)}">
      <div class="sub-traffic-head">
        <span class="sub-traffic-val">${esc(label)} <span class="muted">(${remPct.toFixed(1)}%)</span></span>
        ${exp ? `<span class="sub-traffic-exp ${exp.cls}">${esc(exp.text)}</span>` : `<span class="muted">已用 ${esc(fmtBytes(used))}</span>`}
      </div>
      <div class="sub-traffic-track"><div class="sub-traffic-fill ${fillCls}" style="width:${remPct.toFixed(1)}%"></div></div>
    </div>`;
}
function renderSubscriptions(s) {
  syncViewModeBtns('sub-view-card-btn', 'sub-view-list-btn', SUB_VIEW_MODE);
  const list = s.subscriptions || [];
  document.getElementById('sub-count-badge').textContent = list.length;
  const box = document.getElementById('sub-list');
  if (!list.length) {
    box.className = 'list-cards';
    box.innerHTML = '<div class="muted">暂无订阅，点击右上角「+ 添加订阅」开始配置。</div>';
    renderPagerBar('sub-pager', null, 'setSubPage', 'setSubPageSize');
    return;
  }
  const paged = paginateItems(list, SUB_PAGE, SUB_PAGE_SIZE);
  SUB_PAGE = paged.page;
  const pageList = paged.slice;

  if (SUB_VIEW_MODE === 'list') {
    box.className = 'table-wrap';
    box.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>订阅名称</th><th>状态</th><th>订阅地址</th><th>重名 / 自动更新</th><th>上次更新</th><th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${pageList.map(sub => {
            const stBadge = sub.last_status === 'ok'
              ? `<span class="badge ok">正常 · ${sub.node_count} 节点</span>`
              : (sub.last_status === 'error' ? `<span class="badge err" title="${esc(sub.last_error)}">失败</span>` : `<span class="badge">未更新</span>`);
            return `
            <tr>
              <td class="td-ellipsis" title="${esc(sub.name)}" style="max-width:160px;font-weight:600;">${esc(sub.name)}</td>
              <td>${stBadge}${renderSubTraffic(sub, true)}</td>
              <td class="td-ellipsis mono muted" title="${esc(maskSubUrl(sub.url))}" style="max-width:240px;font-size:12px;">${esc(maskSubUrl(sub.url))}</td>
              <td style="font-size:12px;">${dupLabel(sub.dup_strategy)} · ${subSchedLabel(sub)}</td>
              <td class="td-num muted" style="font-size:12px;">
                ${fmtUnix(sub.last_updated_unix)}
                ${sub.last_error ? `<div class="err-text" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(sub.last_error)}">${esc(sub.last_error)}</div>` : ''}
              </td>
              <td>
                <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                  <button class="sm pri" onclick="updateSubNow('${esc(sub.id)}', this)">🔄 立即更新</button>
                  <button class="sm sec" onclick="openSubModal('${esc(sub.id)}')">编辑</button>
                  <button class="sm danger" onclick="deleteSub('${esc(sub.id)}')">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`;
    renderPagerBar('sub-pager', paged, 'setSubPage', 'setSubPageSize');
    return;
  }

  box.className = 'list-cards';
  box.innerHTML = pageList.map(sub => {
    const stBadge = sub.last_status === 'ok'
      ? `<span class="badge ok">正常 · ${sub.node_count} 节点</span>`
      : (sub.last_status === 'error' ? `<span class="badge err" title="${esc(sub.last_error)}">失败</span>` : `<span class="badge">未更新</span>`);
    return `
    <div class="item-card">
      <div class="item-top">
        <div class="item-head-main">
          <div class="item-name" title="${esc(sub.name)}">${esc(sub.name)}</div>
        </div>
        <div class="item-badges">${stBadge}</div>
      </div>
      <div class="item-url" title="${esc(maskSubUrl(sub.url))}">${esc(maskSubUrl(sub.url))}</div>
      ${renderSubTraffic(sub, false)}
      <div class="item-meta">
        重名策略: <b>${dupLabel(sub.dup_strategy)}</b> · 自动更新: <b>${subSchedLabel(sub)}</b><br>
        上次更新: ${fmtUnix(sub.last_updated_unix)}
        ${sub.last_error ? `<div class="err-text" style="margin-top:4px;word-break:break-word;">${esc(sub.last_error)}</div>` : ''}
      </div>
      <div class="item-actions">
        <button class="sm pri" onclick="updateSubNow('${esc(sub.id)}', this)">🔄 立即更新</button>
        <button class="sm sec" onclick="openSubModal('${esc(sub.id)}')">编辑</button>
        <button class="sm danger" onclick="deleteSub('${esc(sub.id)}')">删除</button>
      </div>
    </div>`;
  }).join('');
  renderPagerBar('sub-pager', paged, 'setSubPage', 'setSubPageSize');
}
function onSubSchedModeChange() {
  const m = document.getElementById('sub-sched-mode').value;
  document.getElementById('sub-sched-interval-box').style.display = m === 'interval' ? 'flex' : 'none';
  document.getElementById('sub-sched-daily-box').style.display = m === 'daily' ? 'flex' : 'none';
}
function setSubIntervalPreset(unit, val) {
  document.getElementById('sub-interval-unit').value = unit;
  document.getElementById('sub-interval-val').value = val;
}
function openSubModal(id) {
  const sub = id ? (STATE.subscriptions || []).find(x => x.id === id) : null;
  document.getElementById('modal-sub-title').textContent = sub ? '编辑订阅' : '添加订阅';
  document.getElementById('sub-id').value = sub ? sub.id : '';
  document.getElementById('sub-name').value = sub ? sub.name : '';
  document.getElementById('sub-url').value = sub ? sub.url : '';
  document.getElementById('sub-dup').value = sub ? sub.dup_strategy : 'overwrite';
  document.getElementById('sub-sched-mode').value = sub ? sub.schedule_mode : 'off';
  if (sub && sub.interval_secs === 3600) {
    document.getElementById('sub-interval-unit').value = 'hour';
    document.getElementById('sub-interval-val').value = 1;
  } else {
    document.getElementById('sub-interval-unit').value = 'day';
    document.getElementById('sub-interval-val').value = sub ? Math.max(1, Math.min(1000, Math.round((sub.interval_secs || 86400) / 86400))) : 1;
  }
  document.getElementById('sub-daily-time').value = sub ? (sub.daily_time || '04:00') : '04:00';
  onSubSchedModeChange();
  openModal('modal-sub');
}
async function saveSub() {
  const unit = document.getElementById('sub-interval-unit').value;
  let val = parseInt(document.getElementById('sub-interval-val').value || '1', 10);
  val = Math.max(1, Math.min(1000, isNaN(val) ? 1 : val));
  const interval_secs = unit === 'hour' ? 3600 : val * 86400;
  const sub = {
    id: document.getElementById('sub-id').value.trim(),
    name: document.getElementById('sub-name').value.trim(),
    url: document.getElementById('sub-url').value.trim(),
    dup_strategy: document.getElementById('sub-dup').value,
    schedule_mode: document.getElementById('sub-sched-mode').value,
    interval_secs,
    daily_time: document.getElementById('sub-daily-time').value || '04:00'
  };
  if (!sub.url) return toast('请输入订阅地址', 'err');
  try {
    await api('/api/subscriptions/save', {method:'POST', body: JSON.stringify({subscription: sub})});
    closeModal('modal-sub');
    toast('订阅已保存');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}
async function deleteSub(id) {
  const sub = (STATE.subscriptions || []).find(x => x.id === id);
  const name = sub ? sub.name : id;
  const nodeCnt = (STATE.nodes || []).filter(n => n.source_sub === id).length;
  const msg = nodeCnt > 0
    ? `确定删除订阅「${name}」？\n\n注意：该订阅关联的 ${nodeCnt} 个全局节点也会一并被删除（已配置到静态节点组合的节点快照不受影响）。`
    : `确定删除订阅「${name}」？`;
  if (!confirm(msg)) return;
  try {
    await api('/api/subscriptions/delete', {method:'POST', body: JSON.stringify({id})});
    toast(nodeCnt > 0 ? `订阅已删除（同步清理 ${nodeCnt} 个关联节点）` : '订阅已删除');
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}
async function updateSubNow(id, btn) {
  if (btn) btn.disabled = true;
  try {
    const r = await api('/api/subscriptions/update', {method:'POST', body: JSON.stringify({id})});
    const sm = r.summary;
    toast(`更新完成：新增 ${sm.added}，覆盖 ${sm.overwritten}，跳过 ${sm.skipped}`);
    refreshStatus();
  } catch (e) {
    toast(e.message, 'err');
    refreshStatus();
  } finally {
    if (btn) btn.disabled = false;
  }
}

bootPage(renderSubscriptions);
