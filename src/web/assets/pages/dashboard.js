const METRICS_WINDOW_MS = 5 * 60 * 1000;
const METRICS_STORAGE_KEY = 'zxproxy_metrics_v1';
let METRICS_HISTORY = [];
let CHART_HOVER = {active: false, clientX: 0, chartId: null};
let CHART_METAS = {};
let PREV_TRAFFIC_SAMPLE = null;
let SYS_CPU_CORES = null;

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

function niceStepMax(maxVal, steps) {
  for (const s of steps) {
    if (maxVal <= s * 0.85) return s;
  }
  const last = steps[steps.length - 1] || 100;
  return Math.ceil(maxVal / last) * last || last;
}

function recordMetrics(s) {
  const now = Date.now();
  if (s && s.sys_cpu_cores >= 1) {
    SYS_CPU_CORES = Number(s.sys_cpu_cores);
  }
  const cpu = s.sys_cpu_percent != null ? Math.max(0, Math.min(100, Number(s.sys_cpu_percent))) : 0;
  const mem = s.sys_mem_percent != null ? Math.max(0, Math.min(100, Number(s.sys_mem_percent))) : 0;
  const load = s.sys_load_1m != null && Number.isFinite(Number(s.sys_load_1m))
    ? Math.max(0, Number(s.sys_load_1m))
    : null;
  const temp = s.sys_cpu_temp_c != null && Number.isFinite(Number(s.sys_cpu_temp_c))
    ? Number(s.sys_cpu_temp_c)
    : null;
  METRICS_HISTORY.push({
    ts: now,
    cpu,
    mem,
    load,
    temp,
    rssMb: Number(((s.rss_kb || 0) / 1024).toFixed(1)),
    conns: s.active_conns || 0
  });
  METRICS_HISTORY = pruneMetrics(METRICS_HISTORY, now);
  saveMetricsHistory();
  renderResourceChart();
}

function splitChartSegments(points, gapThreshold) {
  const segments = [];
  let curSeg = [];
  for (let i = 0; i < points.length; i++) {
    const p = points[i];
    if (curSeg.length > 0 && p.ts - curSeg[curSeg.length - 1].ts > gapThreshold) {
      segments.push(curSeg);
      curSeg = [];
    }
    curSeg.push(p);
  }
  if (curSeg.length > 0) segments.push(curSeg);
  return segments;
}

function renderChartPanel(cfg) {
  const wrap = document.getElementById(cfg.wrapId);
  if (!wrap) return;
  const validPoints = METRICS_HISTORY.filter(p => cfg.series.some(sr => typeof p[sr.key] === 'number'));
  if (METRICS_HISTORY.length < 2) {
    delete CHART_METAS[cfg.id];
    wrap.className = 'chart-empty';
    wrap.textContent = '正在采集第 1 个采样点，即将生成动态曲线...';
    return;
  }
  if (validPoints.length < 2) {
    delete CHART_METAS[cfg.id];
    wrap.className = 'chart-empty';
    wrap.textContent = cfg.emptyMsg || '暂无可用采样数据';
    return;
  }
  if (wrap.clientWidth <= 0) return;

  wrap.className = '';
  wrap.style.height = '100%';
  const W = wrap.clientWidth;
  const H = Math.max(140, wrap.clientHeight || 156);
  const padL = cfg.padL || 40, padR = 10, padT = 10, padB = 20;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const tMin = METRICS_HISTORY[0].ts;
  const latestTs = METRICS_HISTORY[METRICS_HISTORY.length - 1].ts;
  const tSpan = Math.max(1000, latestTs - tMin);

  let maxVal = 0;
  for (const p of validPoints) {
    for (const sr of cfg.series) {
      const v = p[sr.key];
      if (typeof v === 'number' && v > maxVal) maxVal = v;
    }
  }
  const yMax = cfg.computeYMax(maxVal);
  const xAt = ts => padL + ((ts - tMin) / tSpan) * plotW;
  const yAt = v => padT + (1 - Math.max(0, Math.min(yMax, v)) / yMax) * plotH;

  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const val = (yMax * i) / 4;
    const y = yAt(val).toFixed(1);
    grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--border)" stroke-width="1" stroke-dasharray="${i === 0 ? '' : '3 3'}"/>`;
    grid += `<text x="${padL - 5}" y="${Number(y) + 3.5}" text-anchor="end" fill="var(--muted)" font-size="10.5">${cfg.formatY(val)}</text>`;
  }
  const midTs = tMin + tSpan / 2;
  grid += `<text x="${padL}" y="${H - 4}" text-anchor="start" fill="var(--muted)" font-size="10.5">${fmtClock(tMin)}</text>`;
  grid += `<text x="${(padL + W - padR) / 2}" y="${H - 4}" text-anchor="middle" fill="var(--muted)" font-size="10.5">${fmtClock(midTs)}</text>`;
  grid += `<text x="${W - padR}" y="${H - 4}" text-anchor="end" fill="var(--muted)" font-size="10.5">${fmtClock(latestTs)}</text>`;

  const gapThreshold = Math.max(8000, POLL_MS * 3);
  const baseY = yAt(0).toFixed(1);
  let defs = '';
  let areas = '';
  let lines = '';
  let dots = '';
  let latestDots = '';
  let hoverDots = '';

  cfg.series.forEach((sr, idx) => {
    const pts = METRICS_HISTORY.filter(p => typeof p[sr.key] === 'number');
    const segs = splitChartSegments(pts, gapThreshold);
    let pathD = '';
    let areaD = '';
    for (const seg of segs) {
      if (seg.length === 1) {
        dots += `<circle cx="${xAt(seg[0].ts).toFixed(1)}" cy="${yAt(seg[0][sr.key]).toFixed(1)}" r="2.2" fill="${sr.color}"/>`;
        continue;
      }
      pathD += seg.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(p.ts).toFixed(1)},${yAt(p[sr.key]).toFixed(1)}`).join(' ') + ' ';
      if (sr.area) {
        const xStart = xAt(seg[0].ts).toFixed(1);
        const xEnd = xAt(seg[seg.length - 1].ts).toFixed(1);
        areaD += `M${xStart},${baseY} ` + seg.map(p => `L${xAt(p.ts).toFixed(1)},${yAt(p[sr.key]).toFixed(1)}`).join(' ') + ` L${xEnd},${baseY} Z `;
      }
    }
    if (sr.area && areaD) {
      const gradId = `grad-${cfg.id}-${idx}`;
      defs += `<linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${sr.color}" stop-opacity="0.26"/><stop offset="100%" stop-color="${sr.color}" stop-opacity="0.02"/></linearGradient>`;
      areas += `<path d="${areaD}" fill="url(#${gradId})"/>`;
    }
    if (pathD) {
      lines += `<path d="${pathD}" fill="none" stroke="${sr.color}" stroke-width="${sr.width || 2}" stroke-linejoin="round" stroke-linecap="round"/>`;
    }
    if (pts.length) {
      const lp = pts[pts.length - 1];
      latestDots += `<circle cx="${xAt(lp.ts).toFixed(1)}" cy="${yAt(lp[sr.key]).toFixed(1)}" r="3.2" fill="${sr.color}"/>`;
    }
    hoverDots += `<circle id="hover-${cfg.id}-${sr.key}" cx="0" cy="0" r="4" fill="${sr.color}" stroke="var(--card)" stroke-width="1.5" visibility="hidden"/>`;
  });

  CHART_METAS[cfg.id] = {
    id: cfg.id,
    tipId: cfg.tipId,
    svgId: `svg-${cfg.id}`,
    W, H, padL, padR, padT, padB, tMin, tSpan, yMax,
    series: cfg.series,
    formatTip: cfg.formatTip
  };

  wrap.innerHTML = `
    <svg id="svg-${cfg.id}" class="chart-svg" viewBox="0 0 ${W} ${H}" style="touch-action:pan-y;" onmousemove="onChartHover(event,'${cfg.id}')" onmouseleave="hideChartTip()" ontouchstart="onChartHover(event,'${cfg.id}')" ontouchmove="onChartHover(event,'${cfg.id}')" ontouchend="hideChartTip()">
      ${defs ? `<defs>${defs}</defs>` : ''}
      ${grid}
      ${areas}
      ${lines}
      ${dots}
      <line id="crosshair-${cfg.id}" x1="0" y1="${padT}" x2="0" y2="${H - padB}" stroke="var(--muted)" stroke-width="1" stroke-dasharray="3 3" visibility="hidden"/>
      ${latestDots}
      ${hoverDots}
    </svg>`;
}

function renderResourceChart() {
  if (document.hidden) return;
  const n = METRICS_HISTORY.length;
  const latest = n ? METRICS_HISTORY[n - 1] : null;
  const setTxt = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };

  setTxt('ch-cpu-now', latest ? latest.cpu.toFixed(1) + '%' : '-');
  setTxt('ch-mem-now', latest ? latest.mem.toFixed(0) + '%' : '-');
  const loadTxt = latest && latest.load != null
    ? (SYS_CPU_CORES ? `${latest.load.toFixed(2)} / ${SYS_CPU_CORES}核` : latest.load.toFixed(2))
    : '-';
  setTxt('ch-load-now', loadTxt);
  setTxt('ch-temp-now', latest && latest.temp != null ? latest.temp.toFixed(1) + '°C' : '-');
  setTxt('ch-rss-now', latest ? latest.rssMb.toFixed(1) + ' MB' : '-');

  if (n > 1) {
    const spanSec = Math.max(1, Math.round((latest.ts - METRICS_HISTORY[0].ts) / 1000));
    const spanTxt = spanSec >= 60 ? `${Math.floor(spanSec / 60)}分${spanSec % 60}秒` : `${spanSec}秒`;
    setTxt('ch-samples', `${n} 点 · ${spanTxt}`);
  } else {
    setTxt('ch-samples', '浏览器本地采样');
  }

  renderChartPanel({
    id: 'cpu-mem',
    wrapId: 'chart-wrap-cpu-mem',
    tipId: 'chart-tip-cpu-mem',
    padL: 36,
    computeYMax: m => niceStepMax(m, [20, 40, 60, 80, 100]),
    formatY: v => Math.round(v) + '%',
    series: [
      {key: 'mem', color: 'var(--ok)', area: false, width: 1.9},
      {key: 'cpu', color: 'var(--accent)', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · CPU ${p.cpu.toFixed(1)}% · 内存 ${p.mem.toFixed(0)}%`
  });

  renderChartPanel({
    id: 'load',
    wrapId: 'chart-wrap-load',
    tipId: 'chart-tip-load',
    padL: 36,
    emptyMsg: '暂无 CPU 负载数据',
    computeYMax: m => {
      if (SYS_CPU_CORES && SYS_CPU_CORES >= 1) {
        return niceStepMax(m, [
          SYS_CPU_CORES,
          SYS_CPU_CORES * 2,
          SYS_CPU_CORES * 4,
          SYS_CPU_CORES * 8
        ]);
      }
      return niceStepMax(m, [0.4, 1, 2, 4, 8, 16]);
    },
    formatY: v => v >= 10 ? v.toFixed(0) : v.toFixed(2).replace(/\.?0+$/, ''),
    series: [
      {key: 'load', color: 'var(--info)', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · 负载 ${p.load != null ? p.load.toFixed(2) : '-'}${SYS_CPU_CORES ? ' / ' + SYS_CPU_CORES + '核' : ''}`
  });

  renderChartPanel({
    id: 'temp',
    wrapId: 'chart-wrap-temp',
    tipId: 'chart-tip-temp',
    padL: 36,
    emptyMsg: '当前设备暂未上报温度传感器数据',
    computeYMax: m => niceStepMax(m, [60, 80, 100, 120]),
    formatY: v => Math.round(v) + '°',
    series: [
      {key: 'temp', color: 'var(--warn)', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · 温度 ${p.temp != null ? p.temp.toFixed(1) + '°C' : '-'}`
  });

  renderChartPanel({
    id: 'rss',
    wrapId: 'chart-wrap-rss',
    tipId: 'chart-tip-rss',
    padL: 42,
    computeYMax: m => niceStepMax(m, [8, 16, 32, 64, 128, 256, 512, 1024]),
    formatY: v => (v >= 100 ? Math.round(v) : v.toFixed(1).replace(/\.0$/, '')) + 'M',
    series: [
      {key: 'rssMb', color: '#8b5cf6', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · 进程内存 ${p.rssMb.toFixed(1)} MB`
  });

  if (CHART_HOVER.active) {
    applyChartHover();
  }
}

window.addEventListener('resize', () => {
  if (METRICS_HISTORY.length >= 2) renderResourceChart();
});
function onChartHover(e, chartId) {
  const clientX = (e.touches && e.touches.length) ? e.touches[0].clientX : e.clientX;
  if (clientX == null) return;
  CHART_HOVER.active = true;
  CHART_HOVER.clientX = clientX;
  CHART_HOVER.chartId = chartId;
  applyChartHover();
}
function applyChartHover() {
  const srcMeta = CHART_METAS[CHART_HOVER.chartId];
  const srcSvg = srcMeta ? document.getElementById(srcMeta.svgId) : null;
  if (!CHART_HOVER.active || !srcMeta || !srcSvg || METRICS_HISTORY.length < 2) return;
  const rect = srcSvg.getBoundingClientRect();
  if (rect.width <= 0) return;
  const svgX = ((CHART_HOVER.clientX - rect.left) / rect.width) * srcMeta.W;
  const srcPlotW = srcMeta.W - srcMeta.padL - srcMeta.padR;
  const ratio = Math.max(0, Math.min(1, (svgX - srcMeta.padL) / Math.max(1, srcPlotW)));
  const targetTs = srcMeta.tMin + ratio * srcMeta.tSpan;
  let bestIdx = 0;
  let bestDist = Infinity;
  for (let i = 0; i < METRICS_HISTORY.length; i++) {
    const d = Math.abs(METRICS_HISTORY[i].ts - targetTs);
    if (d < bestDist) { bestDist = d; bestIdx = i; }
  }
  const p = METRICS_HISTORY[bestIdx];

  for (const m of Object.values(CHART_METAS)) {
    const plotW = m.W - m.padL - m.padR;
    const plotH = m.H - m.padT - m.padB;
    const px = (m.padL + ((p.ts - m.tMin) / m.tSpan) * plotW).toFixed(1);
    const line = document.getElementById(`crosshair-${m.id}`);
    if (line) { line.setAttribute('x1', px); line.setAttribute('x2', px); line.setAttribute('visibility', 'visible'); }
    for (const sr of m.series) {
      const dot = document.getElementById(`hover-${m.id}-${sr.key}`);
      if (!dot) continue;
      const val = p[sr.key];
      if (typeof val === 'number') {
        const py = (m.padT + (1 - Math.max(0, Math.min(m.yMax, val)) / m.yMax) * plotH).toFixed(1);
        dot.setAttribute('cx', px);
        dot.setAttribute('cy', py);
        dot.setAttribute('visibility', 'visible');
      } else {
        dot.setAttribute('visibility', 'hidden');
      }
    }
    const tip = document.getElementById(m.tipId);
    if (tip) {
      if (m.id === CHART_HOVER.chartId) {
        tip.style.display = 'block';
        tip.textContent = m.formatTip(p);
      } else {
        tip.style.display = 'none';
      }
    }
  }
}
function hideChartTip() {
  CHART_HOVER.active = false;
  CHART_HOVER.chartId = null;
  for (const m of Object.values(CHART_METAS)) {
    const tip = document.getElementById(m.tipId);
    if (tip) tip.style.display = 'none';
    const line = document.getElementById(`crosshair-${m.id}`);
    if (line) line.setAttribute('visibility', 'hidden');
    for (const sr of m.series) {
      const dot = document.getElementById(`hover-${m.id}-${sr.key}`);
      if (dot) dot.setAttribute('visibility', 'hidden');
    }
  }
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

function metricLevelClass(val, warnAt, errAt, normalCls = 'val-ok') {
  if (val == null || !Number.isFinite(Number(val))) return '';
  const n = Number(val);
  if (n >= errAt) return 'val-err';
  if (n >= warnAt) return 'val-warn';
  return normalCls;
}

function renderDashboard(s) {
  const activeNodeEl = document.getElementById('st-active-node');
  activeNodeEl.textContent = s.active_node_tag || '无可用节点';
  activeNodeEl.className = s.active_node_tag ? 'stat-val' : 'stat-val val-warn';

  const uptimeTxt = fmtDur(s.uptime_secs);
  document.getElementById('st-uptime').textContent = '运行时长: ' + uptimeTxt;

  const activeConnsEl = document.getElementById('st-active-conns');
  activeConnsEl.textContent = s.active_conns;
  activeConnsEl.className = s.active_conns > 0 ? 'val-pri' : '';

  document.getElementById('st-total-conns').textContent = s.total_conns;
  const failedConnsEl = document.getElementById('st-failed-conns');
  failedConnsEl.textContent = s.failed_conns;
  failedConnsEl.className = s.failed_conns > 0 ? 'val-err' : '';

  const {upRate, downRate} = calcTrafficRates(s.bytes_up || 0, s.bytes_down || 0);
  document.getElementById('st-speed').innerHTML =
    `<span class="val-info">↑ ${fmtSpeed(upRate)}</span> <span class="muted">·</span> <span class="val-ok">↓ ${fmtSpeed(downRate)}</span>`;
  document.getElementById('st-traffic').textContent = `↑ ${fmtBytes(s.bytes_up)} / ↓ ${fmtBytes(s.bytes_down)}`;
  document.getElementById('st-fakeip').textContent = s.fakeip_count;

  const cpuEl = document.getElementById('st-cpu');
  const cpuTxt = s.sys_cpu_percent != null ? `CPU ${s.sys_cpu_percent.toFixed(1)}%` : 'CPU -';
  const cpuCls = metricLevelClass(s.sys_cpu_percent, 60, 85, 'val-pri');
  let cpuHtml = `<span class="${cpuCls}">${cpuTxt}</span>`;
  if (s.sys_cpu_temp_c != null && Number.isFinite(Number(s.sys_cpu_temp_c))) {
    const tempCls = metricLevelClass(s.sys_cpu_temp_c, 65, 80, 'val-temp');
    cpuHtml += ` <span class="muted">·</span> <span class="${tempCls}">${Number(s.sys_cpu_temp_c).toFixed(1)}°C</span>`;
  }
  cpuEl.innerHTML = cpuHtml;

  const memEl = document.getElementById('st-mem');
  const memPct = `${s.sys_mem_percent.toFixed(0)}%`;
  const memMb = s.sys_mem_total_kb > 0
    ? ` (${Math.round(s.sys_mem_used_kb / 1024)}/${Math.round(s.sys_mem_total_kb / 1024)}M)`
    : '';
  memEl.textContent = memPct + memMb;
  memEl.className = metricLevelClass(s.sys_mem_percent, 70, 88, 'val-ok');

  const rssEl = document.getElementById('st-rss');
  rssEl.textContent = `${(s.rss_kb / 1024).toFixed(1)} MB`;
  rssEl.className = 'val-rss';

  const loadEl = document.getElementById('st-load');
  const cores = SYS_CPU_CORES >= 1 ? SYS_CPU_CORES : 1;
  const loadRatio = s.sys_load_1m != null ? s.sys_load_1m / cores : null;
  loadEl.textContent = s.sys_load_1m != null ? s.sys_load_1m.toFixed(2) : '-';
  loadEl.className = metricLevelClass(loadRatio, 0.7, 1.0, 'val-info');

  const sysUptimeEl = document.getElementById('st-sys-uptime');
  sysUptimeEl.textContent = uptimeTxt;
  sysUptimeEl.className = 'val-strong';
  recordMetrics(s);
  ingestRecentConns(s && s.recent_conns);
  renderRecentConns(s);
}

const CONN_LIMIT_STORAGE_KEY = 'zxproxy_conn_limit';
const CONN_LOGS_STORAGE_KEY = 'zxproxy_conn_logs_v1';
const VALID_CONN_LIMITS = [10, 20, 50, 100];
let CONN_LOG_LIMIT = loadConnLimit();
let LOGS_PAUSED = false;
let BROWSER_LOGS = [];
let LAST_SERVER_KEYS = [];
let IS_HOVERING_LOGS = false;
let IS_SELECTING_LOGS = false;
let LOGS_RENDER_DEFERRED = false;
let USER_EDITED_CONN_FILTER = false;

function onConnFilterInput() {
  USER_EDITED_CONN_FILTER = true;
  renderRecentConns(STATE);
}

function clearAutofilledConnFilters() {
  if (USER_EDITED_CONN_FILTER) return;
  const peerEl = document.getElementById('conn-filter-peer');
  const targetEl = document.getElementById('conn-filter-target');
  let cleared = false;
  if (peerEl && peerEl.value && document.activeElement !== peerEl) {
    peerEl.value = '';
    cleared = true;
  }
  if (targetEl && targetEl.value && document.activeElement !== targetEl) {
    targetEl.value = '';
    cleared = true;
  }
  if (cleared) renderRecentConns(STATE);
}

function pruneConnLogs(arr, now = Date.now()) {
  const cutoff = now - METRICS_WINDOW_MS;
  const valid = (Array.isArray(arr) ? arr : []).filter(c =>
    c && typeof c.cached_at === 'number' && c.cached_at >= cutoff && c.cached_at <= now + 5000
  );
  return valid.slice(0, CONN_LOG_LIMIT);
}

function loadBrowserLogs() {
  try {
    const raw = localStorage.getItem(CONN_LOGS_STORAGE_KEY);
    BROWSER_LOGS = raw ? pruneConnLogs(JSON.parse(raw)) : [];
  } catch {
    BROWSER_LOGS = [];
  }
}

function saveBrowserLogs() {
  try {
    if (BROWSER_LOGS.length) {
      localStorage.setItem(CONN_LOGS_STORAGE_KEY, JSON.stringify(BROWSER_LOGS));
    } else {
      localStorage.removeItem(CONN_LOGS_STORAGE_KEY);
    }
  } catch {}
}

function connLogKey(c) {
  if (!c) return '';
  if (c.id != null) {
    return `id:${c.id}|${c.ts_secs}|${c.ts_unix}|${c.mode}|${c.peer}|${c.target}`;
  }
  return `${c.ts_secs}|${c.ts_unix}|${c.mode}|${c.peer}|${c.target}|${c.group}|${c.node}|${c.status}`;
}

function ingestRecentConns(serverLogs) {
  if (LOGS_PAUSED || !Array.isArray(serverLogs)) return;
  const now = Date.now();
  const prevLen = BROWSER_LOGS.length;
  BROWSER_LOGS = pruneConnLogs(BROWSER_LOGS, now);
  let changed = BROWSER_LOGS.length !== prevLen;

  const serverMap = new Map();
  for (const c of serverLogs) {
    serverMap.set(connLogKey(c), c);
  }
  const existingKeys = new Set();
  for (let i = 0; i < BROWSER_LOGS.length; i++) {
    const k = connLogKey(BROWSER_LOGS[i]);
    existingKeys.add(k);
    const latest = serverMap.get(k);
    if (latest && latest.status !== BROWSER_LOGS[i].status) {
      BROWSER_LOGS[i] = {...latest, cached_at: now};
      changed = true;
    }
  }
  const fresh = serverLogs
    .filter(c => !existingKeys.has(connLogKey(c)))
    .map(c => ({...c, cached_at: now}));
  if (fresh.length > 0) {
    BROWSER_LOGS = fresh.concat(BROWSER_LOGS).slice(0, CONN_LOG_LIMIT);
    changed = true;
  }
  if (changed) saveBrowserLogs();
  LAST_SERVER_KEYS = serverLogs.map(connLogKey);
}

function hasRecentConnsSelection() {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return false;
  const sel = window.getSelection ? window.getSelection() : null;
  if (!sel || sel.isCollapsed || !sel.toString()) return false;
  const anchorIn = sel.anchorNode && tb.contains(sel.anchorNode);
  const focusIn = sel.focusNode && tb.contains(sel.focusNode);
  return Boolean(anchorIn || focusIn);
}

function isRecentConnsFrozenForInteraction() {
  return !LOGS_PAUSED && (IS_HOVERING_LOGS || IS_SELECTING_LOGS || hasRecentConnsSelection());
}

function flushDeferredRecentConns() {
  if (LOGS_RENDER_DEFERRED && !isRecentConnsFrozenForInteraction()) {
    LOGS_RENDER_DEFERRED = false;
    renderRecentConns(STATE);
  } else {
    updateCaptureBadgeUi();
  }
}

function copyLogTarget(btn) {
  const val = btn && btn.dataset ? btn.dataset.copy : '';
  if (val) copyText(val, '目标');
}

function loadConnLimit() {
  try {
    const v = Number(localStorage.getItem(CONN_LIMIT_STORAGE_KEY));
    return VALID_CONN_LIMITS.includes(v) ? v : 100;
  } catch {
    return 100;
  }
}

function syncConnLimitSelect() {
  const sel = document.getElementById('conn-limit-sel');
  if (sel) sel.value = String(CONN_LOG_LIMIT);
}

function getDashboardStatusUrl() {
  return LOGS_PAUSED ? '/api/status' : `/api/status?logs=1&log_limit=${CONN_LOG_LIMIT}`;
}

function updateCaptureBadgeUi() {
  const badge = document.getElementById('logs-capture-badge');
  const btn = document.getElementById('conn-capture-btn');
  if (badge) {
    if (LOGS_PAUSED) {
      badge.textContent = '已暂停';
      badge.className = 'badge warn';
    } else if (IS_SELECTING_LOGS || hasRecentConnsSelection()) {
      badge.textContent = '选择中·已暂停刷新';
      badge.className = 'badge warn';
    } else if (IS_HOVERING_LOGS) {
      badge.textContent = '悬停冻结中';
      badge.className = 'badge pri';
    } else {
      badge.textContent = '实时捕获中';
      badge.className = 'badge ok';
    }
  }
  if (btn) {
    btn.textContent = LOGS_PAUSED ? '恢复捕获' : '暂停捕获';
    btn.className = LOGS_PAUSED ? 'sm pri' : 'sm sec';
  }
}

function onConnLimitChange(val) {
  const v = Number(val);
  CONN_LOG_LIMIT = VALID_CONN_LIMITS.includes(v) ? v : 100;
  try { localStorage.setItem(CONN_LIMIT_STORAGE_KEY, String(CONN_LOG_LIMIT)); } catch {}
  if (BROWSER_LOGS.length > CONN_LOG_LIMIT) {
    BROWSER_LOGS = BROWSER_LOGS.slice(0, CONN_LOG_LIMIT);
    saveBrowserLogs();
  }
  if (LOGS_PAUSED) {
    renderRecentConns(STATE, true);
  } else {
    renderRecentConns(STATE, true);
    refreshStatus();
  }
}

async function toggleConnCapture() {
  if (!LOGS_PAUSED) {
    LOGS_PAUSED = true;
    LAST_SERVER_KEYS = [];
    updateCaptureBadgeUi();
    renderRecentConns(STATE, true);
    try {
      await api('/api/logs/pause', {method: 'POST'});
    } catch (e) {
      toast(e.message, 'err');
    }
  } else {
    LOGS_PAUSED = false;
    LAST_SERVER_KEYS = [];
    updateCaptureBadgeUi();
    await refreshStatus();
  }
}

function clearRecentLogs() {
  BROWSER_LOGS = [];
  saveBrowserLogs();
  LOGS_RENDER_DEFERRED = false;
  renderRecentConns(STATE, true);
  toast('已清空浏览器连接日志');
}

function notifyPauseLogsOnLeave() {
  if (navigator.sendBeacon) {
    navigator.sendBeacon('/api/logs/pause');
  } else {
    fetch('/api/logs/pause', {method: 'POST', keepalive: true}).catch(() => {});
  }
}
window.addEventListener('pagehide', notifyPauseLogsOnLeave);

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

function renderRecentConns(s, force = false) {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return;
  if (!force && isRecentConnsFrozenForInteraction()) {
    LOGS_RENDER_DEFERRED = true;
    updateCaptureBadgeUi();
    return;
  }
  LOGS_RENDER_DEFERRED = false;
  updateCaptureBadgeUi();
  const allConns = BROWSER_LOGS.slice(0, CONN_LOG_LIMIT);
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
    const emptyTxt = LOGS_PAUSED ? '已暂停日志捕获（路由器未缓存连接日志）' : '暂无连接记录';
    tb.innerHTML = `<tr><td colspan="7" class="muted">${emptyTxt}</td></tr>`;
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
      <td>
        <div class="target-cell">
          <span class="td-ellipsis" title="${esc(c.target)}">${esc(c.target)}</span>
          <button type="button" class="copy-mini-btn" data-copy="${esc(c.target)}" onclick="copyLogTarget(this)" title="复制目标">复制</button>
        </div>
      </td>
      <td>${esc(c.group)}</td>
      <td>${esc(c.node)}</td>
      <td><span class="badge ${c.status === 'ok' ? 'ok' : (c.status === 'connecting' ? 'warn' : 'err')}">${esc(c.status)}</span></td>
    </tr>
  `).join('');
}

function bindRecentConnsInteractionHandlers() {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return;
  tb.addEventListener('mouseenter', () => {
    IS_HOVERING_LOGS = true;
    updateCaptureBadgeUi();
  });
  tb.addEventListener('mouseleave', () => {
    IS_HOVERING_LOGS = false;
    flushDeferredRecentConns();
  });
  tb.addEventListener('mousedown', () => {
    IS_SELECTING_LOGS = true;
    updateCaptureBadgeUi();
  });
  window.addEventListener('mouseup', () => {
    if (!IS_SELECTING_LOGS) return;
    IS_SELECTING_LOGS = false;
    setTimeout(flushDeferredRecentConns, 0);
  });
  document.addEventListener('selectionchange', () => {
    if (IS_SELECTING_LOGS) return;
    if (!hasRecentConnsSelection() && LOGS_RENDER_DEFERRED) {
      flushDeferredRecentConns();
    } else if (hasRecentConnsSelection()) {
      updateCaptureBadgeUi();
    }
  });
}

loadMetricsHistory();
loadBrowserLogs();
renderResourceChart();
syncConnLimitSelect();
clearAutofilledConnFilters();
setTimeout(clearAutofilledConnFilters, 150);
window.addEventListener('pageshow', () => {
  clearAutofilledConnFilters();
  setTimeout(clearAutofilledConnFilters, 150);
});
updateCaptureBadgeUi();
renderRecentConns(null, true);
bindRecentConnsInteractionHandlers();
bootPage(renderDashboard, null, getDashboardStatusUrl);
