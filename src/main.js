import { api, isTauri, askElevation, exportFile } from './api.js';
import { $, $$, esc, icon, toast, closeDrawer, closeMenu, bytes, bits, pct, date, duration } from './ui.js';

// ── Module registry ─────────────────────────────────────────
const H = () => import('./pages/hardware.js');
const S = () => import('./pages/system.js');
const N = () => import('./pages/network.js');
const A = () => import('./pages/admin.js');
export const MODULES = [
  { id: 'overview', group: 'Workspace', label: 'System Overview', icon: 'overview', desc: 'Operating system, hardware, live telemetry, uptime and health of this computer.', load: () => import('./pages/overview.js').then((m) => m.render) },
  { id: 'devices', group: 'Management', label: 'Device Manager', icon: 'devices', desc: 'Hardware inventory by class, device status, problem codes, driver details and enable / disable.', load: () => H().then((m) => m.devices) },
  { id: 'disks', group: 'Management', label: 'Disk Management', icon: 'disks', desc: 'Physical disks, partition layout, volumes, file systems, SMART-style reliability counters.', load: () => H().then((m) => m.disks) },
  { id: 'services', group: 'Management', label: 'Services', icon: 'services', desc: 'Windows services — state, startup type, account, dependencies and recovery.', load: () => S().then((m) => m.services) },
  { id: 'users', group: 'Management', label: 'Users & Groups', icon: 'users', desc: 'Local accounts, group membership, administrators, password age and account policy.', load: () => S().then((m) => m.users) },
  { id: 'events', group: 'Management', label: 'Event Viewer', icon: 'events', desc: 'System, Application, Security and every operational log with level, time and full-text filters.', load: () => S().then((m) => m.events) },
  { id: 'tasks', group: 'Management', label: 'Task Scheduler', icon: 'tasks', desc: 'All scheduled tasks with triggers, actions, last result and next run.', load: () => S().then((m) => m.tasks) },
  { id: 'config', group: 'Management', label: 'Computer Configuration', icon: 'config', desc: 'Computer name, domain, time sync, remote access, virtual memory, restore points and environment.', load: () => S().then((m) => m.config) },
  { id: 'network', group: 'Management', label: 'Network', icon: 'network', desc: 'Adapters, IP / DNS / gateway, firewall profiles and rules, connections, routes and shares.', load: () => N().then((m) => m.network) },
  { id: 'software', group: 'Management', label: 'Software', icon: 'software', desc: 'Installed desktop programs, Store packages, startup entries and Windows updates.', load: () => A().then((m) => m.software) },
  { id: 'security', group: 'Advanced', label: 'Security Center', icon: 'security', desc: 'Defender, firewall, UAC, BitLocker, TPM, Secure Boot, VBS and hardening posture.', load: () => A().then((m) => m.security) },
  { id: 'drivers', group: 'Advanced', label: 'Drivers Center', icon: 'drivers', desc: 'Driver inventory with provider, version, age and signature; Windows Update driver check.', load: () => H().then((m) => m.drivers) },
  { id: 'registry', group: 'Advanced', label: 'Registry Manager', icon: 'registry', desc: 'Browse hives and edit values with automatic .reg backups, audit trail and restore.', load: () => A().then((m) => m.registry) },
  { id: 'power', group: 'Advanced', label: 'Power Management', icon: 'power', desc: 'Power plans, display / sleep / hibernate timeouts, battery health and sleep blockers.', load: () => A().then((m) => m.power) },
  { id: 'storage', group: 'Advanced', label: 'Storage Analyzer', icon: 'storage', desc: 'Folder sizes, largest files, file types and cleanup candidates.', load: () => H().then((m) => m.storage) },
  { id: 'remote', group: 'Advanced', label: 'Remote Management', icon: 'remote', desc: 'Probe and inventory other Windows computers over WinRM, or open RDP and remote consoles.', load: () => N().then((m) => m.remote) },
  { id: 'audit', group: 'System', label: 'Activity Log', icon: 'audit', desc: 'Every change made through Bridge Computer Management, with arguments, result and elevation state.', load: () => A().then((m) => m.audit) },
  { id: 'settings', group: 'System', label: 'Settings', icon: 'settings', desc: 'Theme, density, telemetry interval, privileges and the safety model.', load: () => A().then((m) => m.settings) },
];

// ── Live telemetry bus ──────────────────────────────────────
export const live = {
  last: null, history: { cpu: [], mem: [], rx: [], tx: [] }, subs: new Set(),
  on(fn) { this.subs.add(fn); return () => this.subs.delete(fn); },
};
let liveTimer;
async function tick() {
  try {
    const s = await api.live(40);
    live.last = s;
    const h = live.history;
    const push = (a, v) => { a.push(v); if (a.length > 60) a.shift(); };
    push(h.cpu, s.cpu); push(h.mem, (s.memUsed / s.memTotal) * 100); push(h.rx, s.rx); push(h.tx, s.tx);
    $('#tCpu').textContent = pct(s.cpu); $('#tMem').textContent = pct((s.memUsed / s.memTotal) * 100); $('#tNet').textContent = bits(s.rx + s.tx);
    live.subs.forEach((f) => { try { f(s); } catch (e) { console.error(e); } });
  } catch (e) { console.warn('live', e); }
  liveTimer = setTimeout(tick, +(localStorage.getItem('pb-interval') || 2000));
}

// ── Navigation ──────────────────────────────────────────────
let current = null; let cleanup = null; let currentParams = {};
function renderNav() {
  let g = '';
  $('#nav').innerHTML = MODULES.map((m, i) => {
    const head = m.group !== g ? `<div class="nav-cap">${(g = m.group)}</div>` : '';
    return `${head}<a class="nav-item" href="#${m.id}" data-id="${m.id}" title="${esc(m.label)}${i < 9 ? ` (Alt+${i + 1})` : ''}">${icon(m.icon)}<span>${esc(m.label)}</span><em class="nav-badge" id="nb-${m.id}"></em></a>`;
  }).join('');
}

export async function go(id, params = {}) {
  const m = MODULES.find((x) => x.id === id) || MODULES[0];
  if (location.hash.slice(1) !== m.id) history.replaceState(null, '', `#${m.id}`);
  current = m; currentParams = params;
  $$('.nav-item').forEach((a) => a.classList.toggle('on', a.dataset.id === m.id));
  $('#crumbGroup').textContent = m.group; $('#crumb').textContent = m.label;
  $('#title').textContent = m.label; $('#desc').textContent = m.desc;
  $('#eyebrow').innerHTML = `${esc(m.group)} <span class="live-tag"><i></i>${isTauri ? 'LOCAL MACHINE' : 'DEMO DATA'}</span>`;
  closeDrawer(); closeMenu();
  if (typeof cleanup === 'function') cleanup();
  cleanup = null;
  // A fresh node per render keeps page-level listeners from accumulating.
  const fresh = document.createElement('div'); fresh.className = 'page'; $('#page').replaceWith(fresh); fresh.id = 'page';
  fresh.innerHTML = '<div class="page-loading"><i></i><i></i><i></i></div>';
  $('#content').scrollTop = 0;
  try {
    const render = await m.load();
    if (current !== m) return;
    cleanup = await render(fresh, params);
    $('#updated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (e) {
    console.error(e);
    if (current === m) fresh.innerHTML = `<div class="err big">${icon('alert')}<div><b>Could not load ${esc(m.label)}</b><small>${esc(e?.message || e)}</small><button class="btn sm" onclick="dispatchEvent(new Event('pb:refresh'))">Retry</button></div></div>`;
  }
}
window.addEventListener('pb:refresh', () => current && go(current.id, { ...currentParams, force: true }));
window.addEventListener('hashchange', () => { const id = location.hash.slice(1); if (id && id !== current?.id) go(id); });

// ── Theme & preferences ─────────────────────────────────────
function applyPrefs() {
  const t = localStorage.getItem('pb-theme') || 'system';
  const dark = t === 'dark' || (t === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.documentElement.dataset.density = localStorage.getItem('pb-density') || 'compact';
  $('#themeBtn use').setAttribute('href', dark ? '#i-sun' : '#i-moon');
}
window.addEventListener('pb:prefs', applyPrefs);
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyPrefs);
$('#themeBtn').onclick = () => { localStorage.setItem('pb-theme', document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'); applyPrefs(); };
$('#collapse').onclick = () => { $('#app').classList.toggle('collapsed'); localStorage.setItem('pb-collapsed', $('#app').classList.contains('collapsed') ? '1' : ''); };
if (localStorage.getItem('pb-collapsed')) $('#app').classList.add('collapsed');

// ── Command palette ─────────────────────────────────────────
const TOOLS = [
  ['compmgmt', 'Computer Management (classic)'], ['devmgmt', 'Device Manager (classic)'], ['diskmgmt', 'Disk Management (classic)'], ['services', 'Services (classic)'], ['eventvwr', 'Event Viewer (classic)'],
  ['taskschd', 'Task Scheduler (classic)'], ['lusrmgr', 'Local Users and Groups'], ['wf', 'Windows Defender Firewall with Advanced Security'], ['gpedit', 'Local Group Policy Editor'], ['secpol', 'Local Security Policy'],
  ['certmgr', 'Certificates — current user'], ['regedit', 'Registry Editor'], ['perfmon', 'Performance Monitor'], ['resmon', 'Resource Monitor'], ['taskmgr', 'Task Manager'], ['msinfo32', 'System Information'],
  ['sysdm', 'System Properties'], ['ncpa', 'Network Connections'], ['appwiz', 'Programs and Features'], ['powercfg', 'Power Options'], ['winsec', 'Windows Security'], ['settings-update', 'Windows Update'], ['cleanmgr', 'Disk Cleanup'],
];
const QUICK = [
  ['Flush DNS cache', () => api.act('network.flushdns', {}, { skipConfirm: true })],
  ['Defender quick scan', () => api.act('defender.quickscan', {}, { title: 'Run a Defender quick scan?', admin: true })],
  ['Update Defender signatures', () => api.act('defender.update', {}, { title: 'Update Defender signatures', admin: true })],
  ['Create system restore point', () => api.act('config.restorepoint', { text: 'Bridge Computer Management checkpoint' }, { title: 'Create a restore point?', admin: true })],
  ['Generate battery report', () => api.act('power.batteryreport', {}, { skipConfirm: true })],
  ['Restart as administrator', () => askElevation()],
  ['Export system report', () => report()],
  ['Toggle dark / light theme', () => $('#themeBtn').click()],
];
let palItems = []; let palSel = 0;
function openPalette() { $('#palette').classList.add('on'); $('#palInput').value = ''; paintPalette(''); $('#palInput').focus(); }
function closePalette() { $('#palette').classList.remove('on'); }
function paintPalette(q) {
  q = q.toLowerCase();
  const fuzzy = (s) => !q || s.toLowerCase().includes(q) || q.split(/\s+/).every((w) => s.toLowerCase().includes(w));
  palItems = [
    ...MODULES.filter((m) => fuzzy(m.label + ' ' + m.desc)).map((m) => ({ k: 'Module', label: m.label, sub: m.desc, ico: m.icon, run: () => go(m.id) })),
    ...QUICK.filter(([l]) => fuzzy(l)).map(([l, f]) => ({ k: 'Action', label: l, ico: 'bolt', run: f })),
    ...TOOLS.filter(([id, l]) => fuzzy(l + ' ' + id)).map(([id, l]) => ({ k: 'Windows tool', label: l, sub: id, ico: 'external', run: () => api.launch(id).catch((e) => toast(String(e), 'bad')) })),
  ];
  if (q.length > 1) {
    palItems.push({ k: 'Search', label: `Services matching “${q}”`, ico: 'services', run: () => go('services', { q }) });
    palItems.push({ k: 'Search', label: `Open registry path “${q}”`, ico: 'registry', run: () => go('registry', { path: q.replace(/^HKEY_LOCAL_MACHINE/i, 'HKLM').replace(/^HKEY_CURRENT_USER/i, 'HKCU') }), hide: !/^hk/i.test(q) });
    palItems.push({ k: 'Search', label: `Analyze folder “${q}”`, ico: 'storage', run: () => go('storage', { path: q }), hide: !/^[a-z]:\\/i.test(q) });
    palItems = palItems.filter((i) => !i.hide);
  }
  palSel = 0;
  $('#palList').innerHTML = palItems.map((it, i) => `<button class="pal-item ${i === 0 ? 'sel' : ''}" data-i="${i}">${icon(it.ico)}<span><b>${esc(it.label)}</b>${it.sub ? `<small>${esc(it.sub)}</small>` : ''}</span><em>${it.k}</em></button>`).join('') || '<div class="faint pad">No matches</div>';
}
$('#palInput').addEventListener('input', (e) => paintPalette(e.target.value));
$('#palInput').addEventListener('keydown', (e) => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); palSel = (palSel + (e.key === 'ArrowDown' ? 1 : -1) + palItems.length) % palItems.length; $$('.pal-item').forEach((b, i) => b.classList.toggle('sel', i === palSel)); $$('.pal-item')[palSel]?.scrollIntoView({ block: 'nearest' }); }
  if (e.key === 'Enter' && palItems[palSel]) { closePalette(); palItems[palSel].run(); }
});
$('#palList').addEventListener('click', (e) => { const b = e.target.closest('.pal-item'); if (b) { closePalette(); palItems[+b.dataset.i].run(); } });
$('#palette').addEventListener('click', (e) => e.target.id === 'palette' && closePalette());
$('#cmdOpen').onclick = openPalette;

// ── Keyboard ───────────────────────────────────────────────
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
  else if (e.key === 'Escape') { closePalette(); closeDrawer(); closeMenu(); }
  else if (e.key === 'F5') { e.preventDefault(); window.dispatchEvent(new Event('pb:refresh')); }
  else if (e.altKey && /^[1-9]$/.test(e.key)) { e.preventDefault(); go(MODULES[+e.key - 1].id); }
  else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'l') { e.preventDefault(); $('#themeBtn').click(); }
});
$('#scrim').onclick = closeDrawer;
$('#refreshBtn').onclick = () => window.dispatchEvent(new Event('pb:refresh'));
$('#reportBtn').onclick = () => report();
$('#priv').onclick = () => askElevation();

// ── System report (HTML) ───────────────────────────────────
async function report() {
  toast('Collecting system report…', 'info', 9000);
  const [o, h, d, sec, sw, svc] = await Promise.all(['overview', 'health', 'disks', 'security', 'software', 'services'].map((m) => api.query(m).catch(() => null)));
  const s = live.last || {};
  const row = (k, v) => `<tr><th>${esc(k)}</th><td>${v ?? '—'}</td></tr>`;
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>Bridge Computer Management report — ${esc(o?.hostname)}</title><style>body{font:13px/1.5 'Segoe UI',system-ui,sans-serif;color:#1b2430;max-width:1000px;margin:32px auto;padding:0 24px}h1{font-size:22px;margin:0}h2{font-size:15px;margin:28px 0 8px;border-bottom:2px solid #1b4fd8;padding-bottom:4px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e8ef;vertical-align:top}th{width:240px;color:#5b6778;font-weight:600}.ok{color:#11804f}.warn{color:#b26b00}.bad{color:#c62828}small{color:#5b6778}</style></head><body>
    <h1>Bridge Computer Management — System report</h1><small>${esc(o?.hostname)} · generated ${new Date().toLocaleString()} ${isTauri ? '' : '· DEMO DATA'}</small>
    <h2>System</h2><table>${row('Computer', esc(`${o?.manufacturer} ${o?.model}`))}${row('Operating system', esc(`${o?.osCaption} ${o?.displayVersion} (build ${o?.build}) ${o?.arch}`))}${row('Domain / workgroup', esc(o?.partOfDomain ? o.domain : o?.workgroup))}${row('Last boot', date(o?.lastBoot))}${row('Uptime', duration(s.uptime))}${row('Processor', esc(o?.cpus?.map((c) => `${c.name} (${c.cores}C/${c.threads}T)`).join(', ')))}${row('Memory', `${bytes(o?.totalMemory)} · ${o?.memory?.length} module(s)`)}${row('Graphics', esc(o?.gpus?.map((g) => g.name).join(', ')))}${row('BIOS', esc(`${o?.biosVendor} ${o?.biosVersion} · ${o?.firmware} · Secure Boot ${o?.secureBoot ? 'on' : 'off'}`))}${row('Serial', esc(o?.serial))}</table>
    <h2>Health</h2><table>${(h || []).map((c) => row(c.name, `<span class="${c.state}">${c.state.toUpperCase()}</span> — ${esc(c.detail)}`)).join('')}</table>
    <h2>Storage</h2><table>${(d?.volumes || []).filter((v) => v.letter).map((v) => row(`${v.letter}: ${v.label || ''}`, `${esc(v.fs)} · ${bytes(v.free)} free of ${bytes(v.size)} · ${esc(v.health)}`)).join('')}${(d?.disks || []).map((k) => row(`Disk ${k.number}`, esc(`${k.name} · ${k.media || ''} ${k.bus} · ${bytes(k.size)} · ${k.health}`))).join('')}</table>
    <h2>Security</h2><table>${row('Defender real-time', sec?.defender ? (sec.defender.realtime ? '<span class="ok">On</span>' : '<span class="bad">Off</span>') : '—')}${row('Signatures', esc(sec?.defender?.signatureVersion))}${row('Firewall', esc(sec?.firewall?.map((f) => `${f.name} ${f.enabled ? 'on' : 'OFF'}`).join(', ')))}${row('UAC', sec?.uac?.enabled ? 'Enabled' : '<span class="bad">Disabled</span>')}${row('BitLocker', esc(sec?.bitlocker?.map((b) => `${b.drive} ${b.state}`).join(', ')))}${row('Last Windows update', date(sec?.lastUpdate))}</table>
    <h2>Software</h2><table>${row('Installed programs', sw?.apps?.length)}${row('Store packages', sw?.store?.length)}${row('Startup entries', esc(sw?.startup?.map((x) => x.name).join(', ')))}${row('Recent updates', esc(sw?.hotfixes?.slice(0, 6).map((x) => x.id).join(', ')))}</table>
    <h2>Services</h2><table>${row('Total / running', `${svc?.length} / ${svc?.filter((x) => x.state === 'Running').length}`)}${row('Automatic but stopped', esc(svc?.filter((x) => x.start === 'Auto' && x.state !== 'Running').map((x) => x.name).join(', ') || 'None'))}</table>
    </body></html>`;
  exportFile(`Bridge-Computer-Management-${o?.hostname || 'report'}-${new Date().toISOString().slice(0, 10)}.html`, html);
}

// ── Boot ───────────────────────────────────────────────────
(async function boot() {
  applyPrefs(); renderNav();
  if (!isTauri) $('#demoBadge').hidden = false;
  go(location.hash.slice(1) || 'overview');
  tick();
  try {
    const info = await api.info();
    const o = await api.query('overview').catch(() => null);
    $('#mHost').textContent = o?.hostname || info.user;
    $('#mOs').textContent = o ? `${(o.osCaption || '').replace('Microsoft ', '')} · ${o.displayVersion || ''}` : 'Windows';
    $('#priv').classList.toggle('admin', info.elevated);
    $('#privTitle').textContent = info.elevated ? 'Administrator' : 'Standard user';
    $('#privSub').textContent = info.elevated ? 'Elevated session · changes allowed' : 'Click to restart as administrator';
    if (info.elevated) $('#priv').onclick = null;
  } catch (e) { console.warn(e); }
  window.addEventListener('pb:health', (e) => {
    const bad = e.detail.checks.filter((c) => c.state !== 'ok').length;
    const b = $('#nb-overview'); if (b) { b.textContent = bad || ''; b.className = `nav-badge ${bad ? 'warn' : ''}`; }
  });
  api.query('devices').then((d) => { const n = d.filter((x) => x.present && x.problem && x.problem !== 22).length; const b = $('#nb-devices'); if (n && b) { b.textContent = n; b.className = 'nav-badge bad'; } }).catch(() => {});
  api.query('event_summary').then((s) => { const b = $('#nb-events'); if (s.critical + s.error && b) { b.textContent = s.critical + s.error; b.className = `nav-badge ${s.critical ? 'bad' : 'warn'}`; } }).catch(() => {});
})();
