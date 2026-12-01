// Backend bridge. Inside the desktop app every call goes to Rust via Tauri IPC.
// In a plain browser (npm run dev) a clearly labelled demo dataset is used instead.
import { demo } from './demo.js';
import { dialog, toast, esc } from './ui.js';

export const isTauri = typeof window !== 'undefined' && !!window.__TAURI_INTERNALS__;
let _invoke;
async function invoke(cmd, args) {
  if (!_invoke) _invoke = (await import('@tauri-apps/api/core')).invoke;
  return _invoke(cmd, args);
}
const call = (cmd, args = {}) => (isTauri ? invoke(cmd, args) : demo.call(cmd, args));

const cache = new Map();
export const state = { info: null };

export const api = {
  info: () => call('app_info'),
  live: (top = 40) => call('live', { top }),
  volumes: () => call('volumes'),
  /** Read-only module query with a short cache (force=true bypasses). */
  async query(module, args = {}, { force = false, ttl = 60_000 } = {}) {
    const key = module + JSON.stringify(args);
    const hit = cache.get(key);
    if (!force && hit && Date.now() - hit.t < ttl) return hit.v;
    const v = await call('query', { module, args });
    cache.set(key, { t: Date.now(), v });
    return v;
  },
  invalidate(module) { for (const k of cache.keys()) if (k.startsWith(module)) cache.delete(k); },
  storageScan: (path, budget = 25) => call('storage_scan', { path, budget }),
  cleanup: () => call('cleanup_candidates'),
  audit: () => call('audit_log'),
  backups: () => call('registry_backups'),
  saveReport: (name, content) => call('save_report', { name, content }),
  openData: (sub) => call('open_data_folder', { sub }),
  launch: (tool, host) => call('launch', { tool, host }),
  relaunchElevated: () => call('relaunch_elevated'),
  remoteHosts: (set) => call('remote_hosts', set ? { set } : {}),

  /**
   * Run a state-changing action with a confirmation dialog that states the impact.
   * Handles the ELEVATION_REQUIRED contract by offering a UAC relaunch.
   */
  async act(kind, args, { title, body = '', impact = '', danger = false, confirm = 'Apply', skipConfirm = false, admin = false } = {}) {
    if (!skipConfirm) {
      const ok = await dialog({
        title: title || kind, danger, confirm,
        body: `${body}<div class="act-meta"><code>${esc(kind)}</code>${admin ? '<span class="tag warn">Requires administrator</span>' : ''}<span class="tag muted">Recorded in audit log</span></div>`,
        impact,
      });
      if (!ok) return null;
    }
    try {
      const r = await call('action', { kind, args });
      if (r && r.ok) toast(r.message || 'Done', 'good'); else toast((r && r.message) || 'Action failed', 'bad', 7000);
      return r;
    } catch (e) {
      const msg = String(e?.message || e);
      if (msg.includes('ELEVATION_REQUIRED')) { await askElevation(); return null; }
      toast(msg, 'bad', 7000);
      return null;
    }
  },
};

export async function askElevation() {
  const ok = await dialog({
    title: 'Administrator rights required',
    body: '<p>This operation changes system-wide configuration. Bridge Computer Management is currently running with standard privileges.</p><p>Restart the app as administrator? Windows will show a UAC consent prompt — nothing is elevated silently.</p>',
    confirm: 'Restart as administrator',
  });
  if (!ok) return;
  try { await api.relaunchElevated(); } catch (e) { toast(String(e), 'warn'); }
}

export async function exportFile(name, content) {
  if (isTauri) {
    const p = await api.saveReport(name, content);
    toast(`Saved to ${p}`, 'good', 6000);
  } else {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type: 'text/plain' }));
    a.download = name; a.click(); URL.revokeObjectURL(a.href);
  }
}
window.addEventListener('pb:export', (e) => exportFile(e.detail.name, e.detail.content));
