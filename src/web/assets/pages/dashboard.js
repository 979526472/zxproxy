const METRICS_WINDOW_MS = 5 * 60 * 1000;
const METRICS_STORAGE_KEY = 'zxproxy_metrics_v1';
let METRICS_HISTORY = [];
let CHART_HOVER = {active: false, clientX: 0};
let PREV_TRAFFIC_SAMPLE = null;

function pruneMetrics(arr, now = Date.now()) {
  const cutoff = now - METRICS_WINDOW_MS;
  const valid = (Array.isArray(arr) ? arr : []).filter(p =>
    p && typeof p.ts === 'number' && p.ts >= cutoff && p.ts <= now + 5000 &&
    typeof p.cpu === 'number' && typeof p.mem === 'number'
  );
  return valid.length > 360 ? valid.slice(-360) : valid;
}
function loadMetricsHistory() {
  try {
    const raw = localStorage.getItem(METRICS_STORAGE_KEY);
    METRICS_HISTORY = raw ? pruneMetrics(JSON.parse(raw)) : [];
  } catch {
    METRICS_HISTORY = [];
  }
}
function saveMetricsHistory() {
  try {
    if (METRICS_HISTORY.length) {
      localStorage.setItem(METRICS_STORAGE_KEY, JSON.stringify(METRICS_HISTORY));
    } else {
      localStorage.removeItem(METRICS_STORAGE_KEY);
    }
  } catch {}
}

function fmtClock(ts) {
  const d = new Date(ts);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function recordMetrics(s) {
  const now = Date.now();
  const cpu = s.sys_cpu_percent != null ? Math.max(0, Math.min(100, Number(s.sys_cpu_percent))) : 0;
  const mem = s.sys_mem_percent != null ? Math.max(0, Math.min(100, Number(s.sys_mem_percent))) : 0;
  const temp = s.sys_cpu_temp_c != null ? Number(s.sys_cpu_temp_c) : null;
  METRICS_HISTORY.push({
    ts: now,
    cpu,
    mem,
    temp,
    rssMb: Number(((s.rss_kb || 0) / 1024).toFixed(1)),
    conns: s.active_conns || 0
  });
  METRICS_HISTORY = pruneMetrics(METRICS_HISTORY, now);
  saveMetricsHistory();
  renderResourceChart();
}

function renderResourceChart() {
  if (document.hidden) return;
  const wrap = document.getElementById('res-chart-wrap');
  if (!wrap) return;
  const n = METRICS_HISTORY.length;
  const latest = n ? METRICS_HISTORY[n - 1] : null;
  document.getElementById('ch-cpu-now').textContent = latest ? latest.cpu.toFixed(1) + '%' : '-';
  document.getElementById('ch-mem-now').textContent = latest ? latest.mem.toFixed(0) + '%' : '-';
  if (n > 1) {
    const spanSec = Math.max(1, Math.round((latest.ts - METRICS_HISTORY[0].ts) / 1000));
    const spanTxt = spanSec >= 60 ? `${Math.floor(spanSec / 60)}分${spanSec % 60}秒` : `${spanSec}秒`;
    document.getElementById('ch-samples').textContent = `${n} 点 · ${spanTxt}`;
  } else {
    document.getElementById('ch-samples').textContent = '浏览器本地采样';
  }
  if (n < 2) {
    wrap.className = 'chart-empty';
    wrap.textContent = '正在采集第 1 个采样点，即将生成动态曲线...';
    return;
  }
  if (wrap.clientWidth <= 0) return;

  wrap.className = '';
  wrap.style.height = '100%';
  const W = wrap.clientWidth;
  const H = Math.max(160, wrap.clientHeight || 180);
  const padL = 38, padR = 12, padT = 12, padB = 22;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const tMin = METRICS_HISTORY[0].ts;
  const tSpan = Math.max(1000, latest.ts - tMin);

  let maxVal = 0;
  for (const p of METRICS_HISTORY) {
    if (p.cpu > maxVal) maxVal = p.cpu;
    if (p.mem > maxVal) maxVal = p.mem;
  }
  const yMax = maxVal <= 16 ? 20 : maxVal <= 32 ? 40 : maxVal <= 48 ? 60 : maxVal <= 68 ? 80 : 100;
  const xAt = ts => padL + ((ts - tMin) / tSpan) * plotW;
  const yAt = v => padT + (1 - Math.max(0, Math.min(yMax, v)) / yMax) * plotH;

  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const val = Math.round((yMax * i) / 4);
    const y = yAt(val).toFixed(1);
    grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--border)" stroke-width="1" stroke-dasharray="${i === 0 ? '' : '3 3'}"/>`;
    grid += `<text x="${padL - 6}" y="${Number(y) + 3.5}" text-anchor="end" fill="var(--muted)" font-size="11">${val}%</text>`;
  }
  const midTs = tMin + tSpan / 2;
  grid += `<text x="${padL}" y="${H - 4}" text-anchor="start" fill="var(--muted)" font-size="11">${fmtClock(tMin)}</text>`;
  grid += `<text x="${(padL + W - padR) / 2}" y="${H - 4}" text-anchor="middle" fill="var(--muted)" font-size="11">${fmtClock(midTs)}</text>`;
  grid += `<text x="${W - padR}" y="${H - 4}" text-anchor="end" fill="var(--muted)" font-size="11">${fmtClock(latest.ts)}</text>`;

  const gapThreshold = Math.max(8000, POLL_MS * 3);
  const segments = [];
  let curSeg = [];
  for (let i = 0; i < METRICS_HISTORY.length; i++) {
    const p = METRICS_HISTORY[i];
    if (curSeg.length > 0 && p.ts - curSeg[curSeg.length - 1].ts > gapThreshold) {
      segments.push(curSeg);
      curSeg = [];
    }
    curSeg.push(p);
  }
  if (curSeg.length > 0) segments.push(curSeg);

  const baseY = yAt(0).toFixed(1);
  let cpuPathD = '';
  let memPathD = '';
  let cpuAreaD = '';
  let singleDots = '';
  for (const seg of segments) {
    if (seg.length === 1) {
      const sx = xAt(seg[0].ts).toFixed(1);
      singleDots += `<circle cx="${sx}" cy="${yAt(seg[0].mem).toFixed(1)}" r="2.5" fill="var(--ok)"/>`;
      singleDots += `<circle cx="${sx}" cy="${yAt(seg[0].cpu).toFixed(1)}" r="2.5" fill="var(--accent)"/>`;
      continue;
    }
    cpuPathD += seg.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(p.ts).toFixed(1)},${yAt(p.cpu).toFixed(1)}`).join(' ') + ' ';
    memPathD += seg.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(p.ts).toFixed(1)},${yAt(p.mem).toFixed(1)}`).join(' ') + ' ';
    const xStart = xAt(seg[0].ts).toFixed(1);
    const xEnd = xAt(seg[seg.length - 1].ts).toFixed(1);
    cpuAreaD += `M${xStart},${baseY} ` + seg.map(p => `L${xAt(p.ts).toFixed(1)},${yAt(p.cpu).toFixed(1)}`).join(' ') + ` L${xEnd},${baseY} Z `;
  }
  const lx = xAt(latest.ts).toFixed(1);
  window._CHART_META = {W, H, padL, padR, padT, padB, tMin, tSpan, yMax};

  wrap.innerHTML = `
    <svg id="res-chart-svg" class="chart-svg" viewBox="0 0 ${W} ${H}" style="touch-action:pan-y;" onmousemove="onChartHover(event)" onmouseleave="hideChartTip()" ontouchstart="onChartHover(event)" ontouchmove="onChartHover(event)" ontouchend="hideChartTip()">
      <defs>
        <linearGradient id="cpuGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>
          <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      ${grid}
      ${cpuAreaD ? `<path d="${cpuAreaD}" fill="url(#cpuGrad)"/>` : ''}
      ${memPathD ? `<path d="${memPathD}" fill="none" stroke="var(--ok)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>` : ''}
      ${cpuPathD ? `<path d="${cpuPathD}" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>` : ''}
      ${singleDots}
      <line id="res-crosshair" x1="0" y1="${padT}" x2="0" y2="${H - padB}" stroke="var(--muted)" stroke-width="1" stroke-dasharray="3 3" visibility="hidden"/>
      <circle cx="${lx}" cy="${yAt(latest.mem).toFixed(1)}" r="3.5" fill="var(--ok)"/>
      <circle cx="${lx}" cy="${yAt(latest.cpu).toFixed(1)}" r="3.5" fill="var(--accent)"/>
      <circle id="res-hover-mem" cx="0" cy="0" r="4.5" fill="var(--ok)" stroke="var(--card)" stroke-width="1.5" visibility="hidden"/>
      <circle id="res-hover-cpu" cx="0" cy="0" r="4.5" fill="var(--accent)" stroke="var(--card)" stroke-width="1.5" visibility="hidden"/>
    </svg>`;
  if (CHART_HOVER.active) {
    applyChartHover();
  }
}

window.addEventListener('resize', () => {
  if (METRICS_HISTORY.length >= 2) renderResourceChart();
});
function onChartHover(e) {
  const clientX = (e.touches && e.touches.length) ? e.touches[0].clientX : e.clientX;
  if (clientX == null) return;
  CHART_HOVER.active = true;
  CHART_HOVER.clientX = clientX;
  applyChartHover();
}
function applyChartHover() {
  const m = window._CHART_META;
  const svg = document.getElementById('res-chart-svg');
  if (!CHART_HOVER.active || !m || !svg || METRICS_HISTORY.length < 2) return;
  const rect = svg.getBoundingClientRect();
  if (rect.width <= 0) return;
  const svgX = ((CHART_HOVER.clientX - rect.left) / rect.width) * m.W;
  const plotW = m.W - m.padL - m.padR;
  const ratio = Math.max(0, Math.min(1, (svgX - m.padL) / Math.max(1, plotW)));
  const targetTs = m.tMin + ratio * m.tSpan;
  let bestIdx = 0;
  let bestDist = Infinity;
  for (let i = 0; i < METRICS_HISTORY.length; i++) {
    const d = Math.abs(METRICS_HISTORY[i].ts - targetTs);
    if (d < bestDist) { bestDist = d; bestIdx = i; }
  }
  const p = METRICS_HISTORY[bestIdx];
  const plotH = m.H - m.padT - m.padB;
  const px = (m.padL + ((p.ts - m.tMin) / m.tSpan) * plotW).toFixed(1);
  const pyCpu = (m.padT + (1 - Math.max(0, Math.min(m.yMax, p.cpu)) / m.yMax) * plotH).toFixed(1);
  const pyMem = (m.padT + (1 - Math.max(0, Math.min(m.yMax, p.mem)) / m.yMax) * plotH).toFixed(1);

  const line = document.getElementById('res-crosshair');
  const dCpu = document.getElementById('res-hover-cpu');
  const dMem = document.getElementById('res-hover-mem');
  if (line) { line.setAttribute('x1', px); line.setAttribute('x2', px); line.setAttribute('visibility', 'visible'); }
  if (dCpu) { dCpu.setAttribute('cx', px); dCpu.setAttribute('cy', pyCpu); dCpu.setAttribute('visibility', 'visible'); }
  if (dMem) { dMem.setAttribute('cx', px); dMem.setAttribute('cy', pyMem); dMem.setAttribute('visibility', 'visible'); }

  const tip = document.getElementById('res-chart-tip');
  tip.style.display = 'block';
  const tempTxt = p.temp != null ? ` · ${p.temp.toFixed(1)}°C` : '';
  tip.textContent = `${fmtClock(p.ts)} · CPU ${p.cpu.toFixed(1)}%${tempTxt} · 内存 ${p.mem.toFixed(0)}% · 进程 ${p.rssMb.toFixed(1)} MB · 活跃 ${p.conns}`;
}
function hideChartTip() {
  CHART_HOVER.active = false;
  const tip = document.getElementById('res-chart-tip');
  if (tip) tip.style.display = 'none';
  ['res-crosshair', 'res-hover-cpu', 'res-hover-mem'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.setAttribute('visibility', 'hidden');
  });
}

function calcTrafficRates(upBytes, downBytes) {
  const now = Date.now();
  let upRate = 0;
  let downRate = 0;
  if (PREV_TRAFFIC_SAMPLE && now > PREV_TRAFFIC_SAMPLE.ts &&
      upBytes >= PREV_TRAFFIC_SAMPLE.up && downBytes >= PREV_TRAFFIC_SAMPLE.down) {
    const dtSec = (now - PREV_TRAFFIC_SAMPLE.ts) / 1000;
    upRate = (upBytes - PREV_TRAFFIC_SAMPLE.up) / dtSec;
    downRate = (downBytes - PREV_TRAFFIC_SAMPLE.down) / dtSec;
  }
  PREV_TRAFFIC_SAMPLE = {ts: now, up: upBytes, down: downBytes};
  return {upRate, downRate};
}

function renderDashboard(s) {
  document.getElementById('st-active-node').textContent = s.active_node_tag || '无可用节点';
  document.getElementById('st-uptime').textContent = '运行时长: ' + fmtDur(s.uptime_secs);
  document.getElementById('st-active-conns').textContent = s.active_conns;
  document.getElementById('st-total-conns').textContent = s.total_conns;
  document.getElementById('st-failed-conns').textContent = s.failed_conns;

  const {upRate, downRate} = calcTrafficRates(s.bytes_up || 0, s.bytes_down || 0);
  document.getElementById('st-speed').textContent = `↑ ${fmtSpeed(upRate)} · ↓ ${fmtSpeed(downRate)}`;
  document.getElementById('st-traffic').textContent = `↑ ${fmtBytes(s.bytes_up)} / ↓ ${fmtBytes(s.bytes_down)}`;
  document.getElementById('st-fakeip').textContent = s.fakeip_count;

  const cpuTxt = s.sys_cpu_percent != null ? `CPU ${s.sys_cpu_percent.toFixed(1)}%` : 'CPU -';
  const tempTxt = s.sys_cpu_temp_c != null ? ` · ${s.sys_cpu_temp_c.toFixed(1)}°C` : '';
  document.getElementById('st-cpu').textContent = cpuTxt + tempTxt;

  const memPct = `${s.sys_mem_percent.toFixed(0)}%`;
  const memMb = s.sys_mem_total_kb > 0
    ? ` (${Math.round(s.sys_mem_used_kb / 1024)}/${Math.round(s.sys_mem_total_kb / 1024)}M)`
    : '';
  document.getElementById('st-mem').textContent = memPct + memMb;
  document.getElementById('st-rss').textContent = `${(s.rss_kb / 1024).toFixed(1)} MB`;
  document.getElementById('st-load').textContent = s.sys_load_1m != null ? s.sys_load_1m.toFixed(2) : '-';
  recordMetrics(s);
  renderRecentConns(s);
}

function matchesConnFilter(text, query) {
  if (!query) return true;
  const hay = String(text || '').toLowerCase();
  const tokens = query.split(/\s+/).filter(Boolean);
  return tokens.every(tok => hay.includes(tok));
}

function clearRecentConnFilters() {
  const peerEl = document.getElementById('conn-filter-peer');
  const targetEl = document.getElementById('conn-filter-target');
  if (peerEl) peerEl.value = '';
  if (targetEl) targetEl.value = '';
  renderRecentConns(STATE);
}

function renderRecentConns(s) {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return;
  const allConns = Array.isArray(s && s.recent_conns) ? s.recent_conns.slice(0, 100) : [];
  const peerKw = (document.getElementById('conn-filter-peer')?.value || '').trim().toLowerCase();
  const targetKw = (document.getElementById('conn-filter-target')?.value || '').trim().toLowerCase();
  const hasFilter = Boolean(peerKw || targetKw);

  const clearBtn = document.getElementById('conn-filter-clear');
  if (clearBtn) clearBtn.style.display = hasFilter ? '' : 'none';

  const filtered = hasFilter
    ? allConns.filter(c => matchesConnFilter(c.peer, peerKw) && matchesConnFilter(c.target, targetKw))
    : allConns;

  const countEl = document.getElementById('recent-conns-count');
  if (countEl) {
    countEl.textContent = hasFilter ? `${filtered.length} / ${allConns.length}` : String(allConns.length);
  }

  if (!allConns.length) {
    tb.innerHTML = '<tr><td colspan="7" class="muted">暂无连接记录</td></tr>';
    return;
  }
  if (!filtered.length) {
    tb.innerHTML = '<tr><td colspan="7" class="muted">没有匹配的连接记录</td></tr>';
    return;
  }
  tb.innerHTML = filtered.map(c => `
    <tr>
      <td class="muted td-num">${esc(fmtUnix(c.ts_unix).slice(11))}</td>
      <td><span class="badge">${esc(c.mode)}</span></td>
      <td class="muted td-num">${esc(c.peer)}</td>
      <td class="td-ellipsis" title="${esc(c.target)}">${esc(c.target)}</td>
      <td>${esc(c.group)}</td>
      <td>${esc(c.node)}</td>
      <td><span class="badge ${c.status === 'ok' ? 'ok' : 'err'}">${esc(c.status)}</span></td>
    </tr>
  `).join('');
}

loadMetricsHistory();
renderResourceChart();
bootPage(renderDashboard);
