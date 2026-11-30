(() => {
"use strict";
// ------------------------------------------------------------ helpers
const C = {bg:'#070b0f', line:'#17232d', dim:'#6f8797', mute:'#40525f', fg:'#d5e2ea',
           red:'#ff4d6a', amber:'#ffb547', green:'#37e6a0', cyan:'#4cc9ff', violet:'#b49cff'};
const MONO = getComputedStyle(document.documentElement).getPropertyValue('--mono').trim() || 'monospace';
const $ = id => document.getElementById(id);
const fmt = n => n == null ? '–' : Math.round(n).toLocaleString('en-US');
// Mọi chuỗi từ log (username, password, lệnh, client) là dữ liệu của kẻ tấn công → luôn escape.
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clip = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
const p2 = n => String(n).padStart(2, '0');
const hms = ts => { const d = new Date(ts * 1000); return `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`; };
const ago = ts => { if (!ts) return '–'; const a = Math.max(0, Date.now() / 1000 - ts);
  return a < 60 ? Math.round(a) + 's' : a < 3600 ? Math.round(a / 60) + 'm' : a < 86400 ? Math.round(a / 3600) + 'h' : Math.round(a / 86400) + 'd'; };
const asnShort = a => a ? clip(String(a).replace(/^AS\d+\s*/, ''), 26) : '';
const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
const GROUP_COLOR = {failed:C.red, login:C.green, cmd:C.green, download:C.violet, upload:C.violet, tunnel:C.violet, probe:C.amber};

// Tên quốc gia của DB-IP → tên trong world.json (Natural Earth rút gọn)
const MAPNAME = {'United States':'United States','South Korea':'Korea','Korea, Republic of':'Korea','North Korea':'Dem. Rep. Korea',
  'Czechia':'Czech Rep.','Czech Republic':'Czech Rep.','Bosnia and Herzegovina':'Bosnia and Herz.','Dominican Republic':'Dominican Rep.',
  'North Macedonia':'Macedonia','Ivory Coast':"Côte d'Ivoire","Côte d'Ivoire":"Côte d'Ivoire",'DR Congo':'Dem. Rep. Congo',
  'Congo Republic':'Congo','Republic of the Congo':'Congo','Laos':'Lao PDR','South Sudan':'S. Sudan','Central African Republic':'Central African Rep.',
  'Eswatini':'Swaziland','Equatorial Guinea':'Eq. Guinea','Solomon Islands':'Solomon Is.','Western Sahara':'W. Sahara',
  'Russian Federation':'Russia','Viet Nam':'Vietnam','Türkiye':'Turkey','The Netherlands':'Netherlands','Cabo Verde':'Cape Verde',
  'Palestinian Territory':'Palestine','Timor Leste':'Timor-Leste','Myanmar (Burma)':'Myanmar'};

// ------------------------------------------------------------ state
let RANGE = '24h';
{ const m = (location.hash || '').match(/^#(24h|7d|30d)$/); if (m) RANGE = m[1]; }
let ST = null, TARGET = [151.21, -33.87], lastHit = 0, PROMPT = 'root@server:~#';
const seen = new Set();

// ------------------------------------------------------------ map
let map = null; const arcs = []; let lastLiveArc = 0;
async function initMap() {
  if (!window.echarts) { $('map').innerHTML = '<p class="empty">chart library failed to load</p>'; return; }
  try {
    const r = await fetch('/vendor/world.json'); echarts.registerMap('world', await r.json());
  } catch (e) { $('map').innerHTML = '<p class="empty">map data failed to load</p>'; return; }
  map = echarts.init($('map'), null, {devicePixelRatio: Math.min(2, devicePixelRatio || 1)});
  map.setOption({
    backgroundColor: 'transparent', animation: false,
    geo: {map: 'world', roam: false, silent: true, boundingCoords: [[-170, 80], [190, -58]], left: 6, right: 6, top: 8, bottom: 8,
      itemStyle: {areaColor: '#0d1821', borderColor: '#1e3140', borderWidth: .6},
      emphasis: {disabled: true}, regions: [{name: 'Antarctica', itemStyle: {opacity: 0}}]},
    visualMap: {show: false, seriesIndex: 0, min: 0, max: 1, inRange: {color: ['#10212c', '#3b1a2a', '#8c2340']}},
    series: [
      {type: 'map', geoIndex: 0, data: []},
      {type: 'scatter', coordinateSystem: 'geo', zlevel: 1, data: [], symbolSize: v => 2.5 + Math.min(11, Math.sqrt(v[2]) * 1.1),
        itemStyle: {color: C.red, opacity: .75, shadowBlur: 6, shadowColor: C.red}},
      {type: 'lines', coordinateSystem: 'geo', zlevel: 2, data: [], polyline: false,
        effect: {show: !RM, period: 1.3, trailLength: .55, symbol: 'circle', symbolSize: 3.2, loop: false},
        lineStyle: {width: .8, opacity: .22, curveness: .28}},
      {type: 'effectScatter', coordinateSystem: 'geo', zlevel: 3, data: [], symbolSize: 9, rippleEffect: {scale: 5, brushType: 'stroke', period: 3},
        itemStyle: {color: C.cyan, shadowBlur: 10, shadowColor: C.cyan},
        label: {show: true, position: 'right', formatter: '  SERVER', color: C.cyan, fontFamily: MONO, fontSize: 11}},
    ]});
  updateMap();
}
function updateMap() {
  if (!map || !ST) return;
  const data = []; let mx = 1;
  for (const c of ST.countries || []) { const v = Math.sqrt(c.count); data.push({name: MAPNAME[c.country] || c.country, value: v}); mx = Math.max(mx, v); }
  map.setOption({visualMap: {max: mx}, series: [{data}, {data: ST.sources || []}, {}, {data: [{name: 'server', value: [TARGET[0], TARGET[1], 1]}]}]});
}
function addArc(lon, lat, color, alpha = 1) {
  if (!map || lon == null || lat == null || document.hidden) return;
  arcs.push({born: performance.now(), d: {coords: [[lon, lat], TARGET], lineStyle: {color, opacity: .25 * alpha}, effect: {color}}});
  if (arcs.length > 60) arcs.splice(0, arcs.length - 60);
  drawArcs();
}
function drawArcs() {
  if (!map) return;
  const now = performance.now();
  for (let i = arcs.length - 1; i >= 0; i--) if (now - arcs[i].born > 3200) arcs.splice(i, 1);
  map.setOption({series: [{}, {}, {data: arcs.map(a => a.d)}, {}]});
}
setInterval(drawArcs, 800);
setInterval(() => {   // khi luồng live yên ắng: phát lại ngẫu nhiên theo trọng số nguồn trong khoảng đã chọn
  if (!ST || !ST.sources || !ST.sources.length || document.hidden || performance.now() - lastLiveArc < 5000) return;
  const src = ST.sources; let sum = 0; for (const s of src) sum += Math.sqrt(s[2]);
  let r = Math.random() * sum;
  for (const s of src) { r -= Math.sqrt(s[2]); if (r <= 0) { addArc(s[0], s[1], C.cyan, .5); break; } }
}, 1600);

// ------------------------------------------------------------ live feed
function lineHtml(ev) {
  let mid, st, cls = '';
  switch (ev.type) {
    case 'login': mid = `<span class="u">${esc(clip(ev.user, 20))}</span><span class="sep"> : </span><span class="p">${esc(clip(ev.pw, 24))}</span><span class="note"> → fake shell</span>`;
      st = '<span class="st shell">FAKE SHELL</span>'; cls = ' shellln'; break;
    case 'cmd': mid = `<span class="c">$ ${esc(clip(ev.detail, 100))}</span>`; st = '<span class="st cmd">CMD</span>'; cls = ' shellln'; break;
    case 'download': case 'upload': { let d = {}; try { d = JSON.parse(ev.detail || '{}'); } catch (e) {}
      mid = `<span class="note">${ev.type === 'upload' ? 'uploaded' : 'fetched'}</span> <span class="u">${esc(clip(String(d.url || '').replace(/http/g, 'hxxp').replace(/\./g, '[.]'), 60))}</span>`;
      st = `<span class="st dl">${ev.type === 'upload' ? 'UPLOAD' : 'DROPPER'}</span>`; cls = ' shellln'; break; }
    case 'tunnel': mid = `<span class="note">port-forward request →</span> <span class="u">${esc(clip(ev.detail, 50))}</span>`; st = '<span class="st dl">PROXY</span>'; break;
    case 'failed': mid = `<span class="u">${esc(clip(ev.user, 22))}</span><span class="sep"> : </span><span class="p">${esc(clip(ev.pw, 28))}</span>`;
      st = '<span class="st denied">DENIED</span>'; break;
    default: mid = `<span class="note">connected, no login tried${ev.detail ? ' · ' + esc(clip(ev.detail, 34)) : ''}</span>`; st = '<span class="st probe">PROBE</span>';
  }
  const tip = [ev.city, ev.country, ev.asn, ev.client].filter(Boolean).join(' · ');
  return {cls, tip, html: `<span class="t">${hms(ev.ts)}</span><span class="cc">${esc(ev.cc || '--')}</span><span class="ip">${esc(ev.ip)}</span><span class="cred">${mid}</span>${st}`};
}
function pushLine(ev, isNew, atEnd) {
  const feed = $('feed'); const e = feed.querySelector('.empty'); if (e) e.remove();
  const L = lineHtml(ev), d = document.createElement('div');
  d.className = 'ln' + L.cls + (isNew ? ' new' : ''); d.title = L.tip; d.innerHTML = L.html;
  atEnd ? feed.appendChild(d) : feed.insertBefore(d, feed.firstChild);
  while (feed.children.length > 80) feed.removeChild(feed.lastChild);
}
function resetFeed(list) {
  const feed = $('feed'); feed.innerHTML = '';
  (list || []).forEach(ev => { seen.add(ev.id); pushLine(ev, false, true); });
  if (!feed.children.length) feed.innerHTML = '<div class="empty">nothing recorded yet</div>';
}

// ------------------------------------------------------------ banner + live events
let bannerTimer = null; const recentByIp = new Map();
function banner(html, cls) { const b = $('banner'); b.className = 'banner' + (cls ? ' ' + cls : ''); b.innerHTML = html; b.hidden = false;
  clearTimeout(bannerTimer); bannerTimer = setTimeout(() => { b.hidden = true; }, 7000); }
function bump(id) { const el = $(id); el.classList.remove('bump'); void el.offsetWidth; el.classList.add('bump'); }
function onEvent(ev) {
  if (seen.has(ev.id)) return; seen.add(ev.id); if (seen.size > 20000) seen.clear();
  lastHit = Math.max(lastHit, ev.ts);
  pushLine(ev, true);
  if (ST && RANGE === '24h') {
    ST.hostile++; ST.last_60s++; $('k-hostile').textContent = fmt(ST.hostile); $('k-rate').textContent = fmt(ST.last_60s); bump('k-hostile');
    if (ev.type === 'login') { ST.logins++; $('k-shell').textContent = fmt(ST.logins); }
  }
  if (ev.type === 'cmd') addShellLine({ts: ev.ts, ip: ev.ip, cc: ev.cc, asn: ev.asn, cmd: ev.detail}, true);
  let burst = false;
  if (ev.type === 'failed') {
    const now = Date.now(), arr = (recentByIp.get(ev.ip) || []).filter(t => now - t < 20000); arr.push(now); recentByIp.set(ev.ip, arr);
    if (arr.length === 8) { burst = true; banner(`⚠ BURST &nbsp;<b>${esc(ev.ip)}</b> (${esc(ev.cc || '??')}${ev.asn ? ' · ' + esc(asnShort(ev.asn)) : ''}) &nbsp;8+ login attempts in 20s`); }
    if (recentByIp.size > 5000) recentByIp.clear();
  }
  if (ev.type === 'login') banner(`✔ FAKE SHELL &nbsp;<b>${esc(ev.ip)}</b> (${esc(ev.cc || '??')}) logged in as <b>${esc(clip(ev.user, 20))}</b> / ${esc(clip(ev.pw, 20))} — watching what it does`, 'shell');
  if (ev.lat != null) { addArc(ev.lon, ev.lat, burst ? C.amber : (GROUP_COLOR[ev.type] || C.red), ev.type === 'probe' ? .6 : 1); lastLiveArc = performance.now(); }
}

// ------------------------------------------------------------ panels
function renderList(id, rows, cls, emptyText) {
  const el = $(id); if (!el) return;
  if (!rows || !rows.length) { el.innerHTML = `<li class="empty">${esc(emptyText)}</li>`; return; }
  const max = Math.max(...rows.map(r => r.w), 1e-9);
  el.innerHTML = rows.map(r => `<li title="${esc(r.tip || '')}"><div class="rk ${cls}"><div class="fill" style="width:${Math.max(2, r.w / max * 100).toFixed(1)}%"></div><span>${r.label}</span></div><span class="n">${esc(r.n)}</span></li>`).join('');
}
const SHELL_MAX = 160; let shellKey = '';
const atBottom = el => el.scrollHeight - el.scrollTop - el.clientHeight < 40;
function addShellLine(c, isNew) {
  const el = $('shellterm'); const e = el.querySelector('.empty'); if (e) e.remove();
  const stick = !isNew || atBottom(el);
  let s = el.lastElementChild;
  if (!s || s.dataset.ip !== String(c.ip) || c.ts - (+s.dataset.last) > 300) {   // cùng IP, cách nhau < 5 phút = 1 phiên
    s = document.createElement('div'); s.className = 'sess'; s.dataset.ip = c.ip;
    s.innerHTML = `<div class="sh">── session ${hms(c.ts)} · <a>${esc(c.ip)}</a> · ${esc(c.cc || '??')}${c.asn ? ' · ' + esc(asnShort(c.asn)) : ''} ──</div>`;
    el.appendChild(s);
  }
  s.dataset.last = c.ts;
  const d = document.createElement('div'); d.className = 'cl' + (isNew ? ' shnew' : ''); d.title = new Date(c.ts * 1000).toLocaleString();
  d.innerHTML = `<span class="pr">${esc(PROMPT)}</span> <span class="cm">${esc(c.cmd)}</span>`;
  s.appendChild(d);
  let n = el.querySelectorAll('.cl').length;
  while (n > SHELL_MAX) { const f = el.firstElementChild, l = f.querySelector('.cl'); if (l) { l.remove(); n--; } if (!f.querySelector('.cl')) f.remove(); }
  if (stick) el.scrollTop = el.scrollHeight;
}
function renderShell(list) {
  const el = $('shellterm'), key = list.map(c => c.ts).join(',');
  if (key === shellKey) return;
  const stick = !shellKey || atBottom(el), top = el.scrollTop; shellKey = key; el.innerHTML = '';
  if (!list.length) { el.innerHTML = '<div class="empty">no bot has reached the fake shell yet</div>'; return; }
  list.slice().reverse().forEach(c => addShellLine(c, false));
  el.scrollTop = stick ? el.scrollHeight : top;
}
function renderKpis() {
  const s = ST;
  $('k-hostile').textContent = fmt(s.hostile); $('k-hostile-sub').textContent = `${fmt(s.attempts)} logins · ${fmt(s.probes)} probes`;
  $('k-rate').textContent = fmt(s.last_60s); $('k-rate5').textContent = `${fmt(s.rate_5m)} / 5 min`;
  $('k-ips').textContent = fmt(s.unique_ips); $('k-ips-sub').textContent = `${fmt(s.new_ips)} new · ${fmt(s.returning_ips)} returning`;
  $('k-cc').textContent = fmt(s.unique_countries); $('k-asn').textContent = `${fmt(s.unique_asns)} networks (ASN)`;
  $('k-sess').textContent = fmt(s.sessions); $('k-probe').textContent = `${fmt(s.tunnels)} proxy attempts`;
  $('k-shell').textContent = fmt(s.logins); $('k-cmds').textContent = `${fmt(s.cmd_total)} commands · ${fmt(s.downloads)} payloads`;
  spark(s.series_minute || []);
}
function spark(vals) {
  const cv = $('spark'), x = cv.getContext('2d'), W = cv.width, H = cv.height; x.clearRect(0, 0, W, H);
  if (vals.length < 2) return; const mx = Math.max(...vals, 1);
  const pts = vals.map((v, i) => [i / (vals.length - 1) * (W - 8) + 4, H - 5 - v / mx * (H - 12)]);
  x.beginPath(); pts.forEach((p, i) => i ? x.lineTo(...p) : x.moveTo(...p)); x.lineTo(pts.at(-1)[0], H); x.lineTo(pts[0][0], H); x.closePath();
  x.fillStyle = 'rgba(255,77,106,.14)'; x.fill();
  x.beginPath(); pts.forEach((p, i) => i ? x.lineTo(...p) : x.moveTo(...p)); x.strokeStyle = C.red; x.lineWidth = 2; x.stroke();
  const e = pts.at(-1); x.beginPath(); x.arc(e[0], e[1], 3.2, 0, 7); x.fillStyle = '#fff'; x.fill();
}
function renderPanels() {
  const s = ST;
  renderList('l-user', (s.top_users || []).map(u => ({label: esc(clip(u.user, 30)), w: u.count, n: fmt(u.count)})), '', 'no login attempts in this range');
  renderList('l-pass', (s.top_passwords || []).map(p => ({label: esc(clip(p.password === '' ? '(empty)' : p.password, 30)), w: p.count, n: fmt(p.count)})), 'red', 'waiting for the first password');
  renderList('l-combo', (s.top_combos || []).map(p => ({label: esc(clip(p.combo, 36)), w: p.count, n: fmt(p.count)})), 'red', 'no combos yet');
  $('pw-distinct').textContent = fmt(s.pw_distinct); $('user-distinct').textContent = fmt(s.user_distinct); $('pw-all').textContent = fmt(s.records && s.records.all_passwords);
  renderList('l-cmd', (s.commands || []).map(c => ({label: '<span style="color:var(--green)">$</span> ' + esc(clip(c.cmd, 70)), w: c.count, n: fmt(c.count), tip: c.cmd})), 'grn', 'no commands captured yet');
  renderList('l-work', (s.working_creds || []).map(c => ({label: esc(clip(c.combo, 40)), w: c.count, n: fmt(c.count)})), 'grn', 'nobody got in yet');
  renderList('l-mal', (s.malware || []).map(m => ({label: `${esc(clip(m.url || '(no url)', 52))}${m.sha ? `<em>${esc(m.sha.slice(0, 12))}…</em>` : ''}`, w: m.count, n: ago(m.last), tip: m.sha || ''})), 'vio', 'no payloads seen yet');
  renderList('l-cc', (s.countries || []).slice(0, 10).map(c => ({label: `${esc(c.cc)}<em>${esc(c.country)}</em>`, w: c.count, n: fmt(c.count)})), 'amb', 'no data yet');
  renderList('l-asn', (s.asns || []).map(a => ({label: `${esc((String(a.asn).match(/^AS\d+/) || ['?'])[0])}<em>${esc(asnShort(a.asn))}</em>`, w: a.count, n: fmt(a.count), tip: a.asn})), '', 'no data yet');
  renderList('l-ip', (s.top_ips || []).map(r => ({label: `${esc(r.ip)}<em>${esc(r.cc || '??')}${r.asn ? ' · ' + esc(asnShort(r.asn)) : ''}</em>`, w: r.count, n: fmt(r.count),
    tip: `active ${r.days} day(s) · first seen ${ago(r.first)} ago · last ${ago(r.last)} ago`})), 'red', 'no attackers in this range');
  const kits = (s.clients || []).map(k => ({label: esc(clip(k.client, 40)), w: k.count, n: fmt(k.count)}));
  (s.hassh || []).slice(0, 3).forEach(h => kits.push({label: `<span style="color:var(--mute)">hassh</span> ${esc(h.hassh.slice(0, 12))}…<em>${esc(clip(h.client || '', 22))}</em>`, w: h.count, n: fmt(h.count), tip: h.hassh}));
  renderList('l-kit', kits, 'vio', 'no ssh clients seen yet');
  const r = s.records || {}, rows = [];
  if (r.record_day) rows.push(['Record day', `<b>${fmt(r.record_day.count)}</b><em>${esc(r.record_day.day)}</em>`]);
  if (r.persistent_ip) rows.push(['Most persistent', `<b>${esc(r.persistent_ip.ip)}</b><em>${esc(r.persistent_ip.cc || '')} · ${fmt(r.persistent_ip.days)} days</em>`]);
  if (r.busiest_hour_ip) rows.push(['Fastest attacker', `<b>${esc(r.busiest_hour_ip.ip)}</b><em>${fmt(r.busiest_hour_ip.count)} in 1h</em>`]);
  rows.push(['Attacker IPs ever', `<b>${fmt(r.all_ips)}</b>`]);
  rows.push(['SSH sessions ever', `<b>${fmt(r.all_sessions)}</b>`]);
  rows.push(['Distinct passwords', `<b>${fmt(r.all_passwords)}</b>`]);
  rows.push(['All-time events', `<b>${fmt(s.total_all)}</b><em>since ${s.first_ts ? new Date(s.first_ts * 1000).toISOString().slice(0, 10) : '–'}</em>`]);
  $('records').innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('');
  $('foot-since').textContent = s.first_ts ? `recording since ${new Date(s.first_ts * 1000).toISOString().slice(0, 10)}` : '';
  renderShell(s.recent_commands || []);
}

// ------------------------------------------------------------ charts
let line = null, heat = null, pwlen = null;
const AX = {axisLine: {lineStyle: {color: C.line}}, axisTick: {show: false}, axisLabel: {color: C.dim, fontFamily: MONO, fontSize: 10}, splitLine: {lineStyle: {color: C.line, type: 'dashed'}}};
const TIP = {backgroundColor: '#0e161e', borderColor: '#22323f', textStyle: {color: C.fg, fontFamily: MONO, fontSize: 11}};
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const SERIES = [['auth', 'login attempts', C.red], ['probe', 'probes', C.amber], ['shell', 'shell activity', C.green]];
function initCharts() {
  if (!window.echarts) return; const o = {devicePixelRatio: Math.min(2, devicePixelRatio || 1)};
  line = echarts.init($('c-line'), null, o); heat = echarts.init($('c-heat'), null, o); pwlen = echarts.init($('c-pwlen'), null, o);
}
function label(t, b) { const d = new Date(t * 1000); if (b >= 86400) return `${p2(d.getDate())}/${p2(d.getMonth() + 1)}`;
  if (b > 3600) return `${p2(d.getDate())}/${p2(d.getMonth() + 1)} ${p2(d.getHours())}h`; return `${p2(d.getHours())}:00`; }
function rgba(hex, a) { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; }
function renderCharts() {
  if (!line) return; const S = ST.series;
  $('line-meta').textContent = (S.bucket >= 86400 ? 'per day' : S.bucket > 3600 ? 'per 6 hours' : 'per hour') + ' · your local time';
  line.setOption({backgroundColor: 'transparent', grid: {left: 46, right: 14, top: 30, bottom: 26}, tooltip: Object.assign({trigger: 'axis'}, TIP),
    legend: {top: 0, right: 6, textStyle: {color: C.dim, fontFamily: MONO, fontSize: 10}, itemWidth: 10, itemHeight: 6},
    xAxis: Object.assign({type: 'category', boundaryGap: false, data: [...Array(S.n).keys()].map(i => label(S.start + i * S.bucket, S.bucket))}, AX,
      {splitLine: {show: false}, axisLabel: {color: C.dim, fontFamily: MONO, fontSize: 10, interval: Math.max(0, Math.floor(S.n / 8) - 1)}}),
    yAxis: Object.assign({type: 'value', minInterval: 1}, AX),
    series: SERIES.map(([k, name, col]) => ({type: 'line', name, data: S.data[k], smooth: .3, symbol: 'none',
      lineStyle: {color: col, width: 1.5}, itemStyle: {color: col},
      areaStyle: {color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{offset: 0, color: rgba(col, .32)}, {offset: 1, color: rgba(col, .02)}])}}))}, true);
  const data = []; let hmax = 1;
  (ST.heat || []).forEach((row, d) => row.forEach((v, h) => { data.push([h, d, v]); hmax = Math.max(hmax, v); }));
  heat.setOption({backgroundColor: 'transparent', grid: {left: 40, right: 10, top: 8, bottom: 26},
    tooltip: Object.assign({formatter: p => `${DAYS[p.value[1]]} ${p2(p.value[0])}:00 UTC · ${fmt(p.value[2])} events`}, TIP),
    xAxis: Object.assign({type: 'category', data: [...Array(24).keys()].map(p2)}, AX, {splitLine: {show: false}, axisLabel: {color: C.dim, fontFamily: MONO, fontSize: 10, interval: 2}}),
    yAxis: Object.assign({type: 'category', data: DAYS, inverse: true}, AX, {splitLine: {show: false}}),
    visualMap: {show: false, min: 0, max: hmax, inRange: {color: ['#0d1821', '#14394a', '#1f7fa6', '#4cc9ff']}},
    series: [{type: 'heatmap', data, itemStyle: {borderColor: C.bg, borderWidth: 2}}]});
  const L = ST.pw_lengths || [];
  pwlen.setOption({backgroundColor: 'transparent', grid: {left: 32, right: 4, top: 6, bottom: 20},
    tooltip: Object.assign({trigger: 'axis', formatter: p => `length ${p[0].name} · ${fmt(p[0].value)}`}, TIP),
    xAxis: Object.assign({type: 'category', data: L.map((_, i) => i === 20 ? '20+' : String(i))}, AX, {splitLine: {show: false}, axisLabel: {color: C.dim, fontFamily: MONO, fontSize: 9, interval: 3}}),
    yAxis: Object.assign({type: 'value', minInterval: 1}, AX, {axisLabel: {color: C.dim, fontFamily: MONO, fontSize: 9}}),
    series: [{type: 'bar', data: L, barWidth: '70%', itemStyle: {color: C.red, borderRadius: [2, 2, 0, 0]}}]});
}

// ------------------------------------------------------------ fetch / view
function applyStats(s, fresh) {
  ST = s; PROMPT = s.prompt || PROMPT;
  if (s.target) { TARGET = [s.target.lon, s.target.lat]; $('target-chip').textContent = `server · ${s.target.cc} · ${s.target.city}`; }
  if (s.last_hit) lastHit = Math.max(lastHit, s.last_hit);
  if (fresh) resetFeed(s.recent);
  renderKpis(); renderPanels(); updateMap(); renderCharts();
}
let pollTimer = null;
async function fetchStats(fresh) {
  try { const r = await fetch(`/api/stats?range=${RANGE}`, {cache: 'no-store'}); if (!r.ok) return;
    const s = await r.json(); if (s.range === RANGE) applyStats(s, fresh); } catch (e) { console.error("stats:", e && e.stack || e); }
}
function setRange(r) {
  RANGE = r;
  document.querySelectorAll('#range-tabs button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.range === RANGE)));
  document.querySelectorAll('.rl').forEach(el => { el.textContent = RANGE === '24h' ? '24h' : RANGE === '7d' ? '7 days' : '30 days'; });
  try { history.replaceState(null, '', RANGE === '24h' ? location.pathname : '#' + RANGE); } catch (e) {}
  fetchStats(true);
  clearInterval(pollTimer); pollTimer = setInterval(() => { if (!document.hidden) fetchStats(false); }, RANGE === '24h' ? 15000 : 60000);
}
document.querySelectorAll('#range-tabs button').forEach(b => b.addEventListener('click', () => setRange(b.dataset.range)));

// ------------------------------------------------------------ stream
function setLive(on) {
  $('live').classList.toggle('off', !on); $('live-txt').textContent = on ? 'live' : 'reconnecting';
  const b = $('boot-stream'); b.className = on ? 'ok' : 'warn'; b.textContent = on ? '[connected]' : '[reconnecting]';
}
function connect() {
  if (!window.EventSource) return;
  const es = new EventSource('/events');
  es.onopen = () => setLive(true);
  es.onerror = () => setLive(false);
  es.onmessage = e => { let m; try { m = JSON.parse(e.data); } catch (_) { return; } setLive(true); if (m.kind === 'event') onEvent(m.event); };
}
function tick() {
  const d = new Date(); $('clock').textContent = `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
  if (lastHit) $('last-hit').textContent = `last hit ${ago(lastHit)} ago`;
}
let rz, lastW = innerWidth;
addEventListener('resize', () => { if (innerWidth === lastW) return; lastW = innerWidth; clearTimeout(rz);
  rz = setTimeout(() => { map && map.resize(); line && line.resize(); heat && heat.resize(); pwlen && pwlen.resize(); }, 150); });

initCharts(); initMap(); setRange(RANGE); connect(); tick(); setInterval(tick, 1000);
})();
