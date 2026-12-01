<p align="center"><img src="design/icon-1024.png" width="112" alt="PELORUS Bridge icon"/></p>

<h1 align="center">PELORUS Bridge</h1>
<p align="center"><b>Computer Management Center for Windows 10 / 11</b><br/>
One modern console for Device Manager, Disk Management, Services, Event Viewer, Task Scheduler, Users &amp; Groups, Network, Security, Registry, Power and Storage — with live telemetry, an audit trail and a strict safety model.</p>

<p align="center">
  <img src="design/screenshot-dark-overview.png" width="32%" alt="System overview (dark)"/>
  <img src="design/screenshot-dark-security.png" width="32%" alt="Security center (dark)"/>
  <img src="design/screenshot-light-services.png" width="32%" alt="Services (light)"/>
</p>

> **Name.** On a ship, the *bridge* is where every system is commanded from; a *pelorus* is the bearing instrument mounted there. The icon combines a ship's helm with a compass rose whose north point is highlighted.

---

## Status — v0.2.0

| Roadmap step | State |
|---|---|
| 1. Windows 10/11 hardware & system inventory | ✅ Live (CIM/WMI, registry, sysinfo) |
| 2. Device Manager, Services, Disk Management | ✅ Live read + guarded actions |
| 3. Event Viewer, Task Scheduler, Network | ✅ Live read + guarded actions |
| 4. Users & Groups, Software, Drivers | ✅ Live read + guarded actions |
| 5. Registry, Security, Power, Storage | ✅ Live read + guarded actions |
| 6. UAC elevation, audit log, rollback | ✅ UAC relaunch, JSONL audit log, automatic `.reg` backup + restore for registry edits. Other actions are logged but not auto-reversible. |
| 7. MSI / EXE build & Windows test | ⚙️ GitHub Actions builds portable EXE + MSI + NSIS on `windows-latest` (plus Linux `.deb/.rpm/.AppImage` and macOS `.dmg`) and runs every read-only provider against a real Windows system first. **Not yet tested by hand on Windows 10/11 hardware.** |

The browser preview (`npm run dev`) uses a clearly labelled **DEMO DATA** set. The desktop build never uses demo data.

## Modules

| Module | Read | Actions (all confirmed + audited) |
|---|---|---|
| **System Overview** | OS/build/edition, model, BIOS/UEFI, Secure Boot, CPU/GPU/RAM modules/monitors, live CPU (per core), memory, volumes, network, processes, 9-point health check | Open classic consoles |
| **Device Manager** | All PnP devices by class, hidden devices, problem codes (decoded), driver/INF/hardware IDs, install history | Enable / disable 🛡, scan for hardware changes 🛡 |
| **Disk Management** | Physical disks (bus, media, health, temperature, wear, power-on hours), partition map, volumes | Optimize/TRIM 🛡, online scan (`Repair-Volume -Scan`) 🛡. *Format / delete partition deliberately not implemented → opens diskmgmt.msc* |
| **Services** | State, startup type incl. delayed, account, PID, path, dependencies, recovery, SDDL | Start / stop / restart 🛡, startup type 🛡 |
| **Users & Groups** | Local users, groups & members, admins, stale accounts, password age, `net accounts` policy, sessions | Enable / disable 🛡 (refuses your own account), add / remove group members 🛡 |
| **Event Viewer** | Every log incl. Applications & Services, level/time/count filters, full text, 24 h histogram, top sources | — (read-only) |
| **Task Scheduler** | All tasks via COM: triggers, actions, run-as, last result, next run, non-Microsoft filter (persistence review) | Run / end / enable / disable |
| **Computer Configuration** | Name, domain/workgroup, time sync, RDP + NLA, page file, crash dump, restore points, features, environment | Rename 🛡, description 🛡, restore point 🛡, scheduled restart 🛡 / cancel |
| **Network** | Adapters (IP, gateway, DNS, profile), live throughput, firewall profiles + rules, TCP/UDP endpoints → process, routes, DNS cache, shares, proxy | Flush DNS, renew DHCP 🛡, adapter enable/disable 🛡, firewall profile **on** 🛡 (turning off is not offered) |
| **Software** | Desktop apps (64/32-bit, machine/user), Store packages, startup entries, hotfixes | Launch the app's own uninstaller (command read from registry, never from the UI) |
| **Security Center** | Score over 13 controls: Defender (real-time, tamper, signatures), firewall, UAC level, BitLocker, TPM, Secure Boot, VBS/HVCI, LSA PPL, SMBv1, update age, RDP; threat history | Quick scan 🛡, signature update 🛡 |
| **Drivers Center** | Every signed driver: provider, version, date, INF, signature, age flags | Check Windows Update for driver updates |
| **Registry Manager** | Hives, favourites (Run keys, IFEO, Winlogon, policies…), subkeys, typed values | Set / create / delete value — **automatic `.reg` backup first**, HKLM 🛡, SAM/SECURITY/BCD blocked, restore from backup 🛡 |
| **Power Management** | Plans, AC/DC timeouts, lid/button actions, CPU min/max, battery health (design vs full charge), sleep states, power requests | Activate plan, edit timeouts, hibernate on/off 🛡, battery report |
| **Storage Analyzer** | Native Rust walker (skips junctions, 25 s budget): treemap, folder sizes, top 60 files, file types; cleanup candidates | Clean `%TEMP%` (> 24 h), empty Recycle Bin, open cleanmgr / Storage Sense |
| **Remote Management** | Saved hosts; probe ping / WinRM / RDP / SMB / RPC; CIM inventory over WinRM with your Windows credentials | Open RDP, remote Computer Management, remote Event Viewer, remote Services |
| **Activity Log** | Every action with arguments, result, elevation, user | — |

🛡 = requires the app to run as administrator.

UI: dark + light (follows Windows), compact/comfortable density, responsive down to a 760 px window (the sidebar collapses to icons below 1000 px), `Ctrl K` command palette (modules, actions, 23 classic tools, registry paths, folders), right-click row menus, sortable/filterable tables with CSV export, detail drawers, HTML system report export, `Alt 1–9`, `F5`.

## Architecture

```
index.html, src/            Vanilla JS + CSS (Vite). No framework, no CDN, no web fonts (Segoe UI Variable).
  main.js                   Router, live telemetry bus, command palette, report export
  api.js                    Tauri IPC bridge (+ demo fallback in a plain browser)
  ui.js                     Table, drawer, dialog, toast, SVG charts
  pages/*.js                One render function per module
src-tauri/src/
  main.rs                   Tauri commands, UAC relaunch, tool launcher whitelist
  ps.rs                     PowerShell runner (-EncodedCommand, env-var arguments, timeouts) + validators
  providers.rs              Read-only inventory scripts (CIM/WMI, Storage, NetTCPIP, COM)
  actions.rs                Whitelisted state-changing actions
  audit.rs                  JSONL audit log
  metrics.rs                Live CPU/memory/network/process telemetry (sysinfo, no PowerShell)
  storage.rs                Native folder-size walker
```

## Safety model

* **Read-only by default.** Inventory runs with your current rights.
* **No silent elevation.** Admin-only actions return `ELEVATION_REQUIRED`; the UI offers *Restart as administrator*, which goes through the normal UAC prompt.
* **No script injection.** PowerShell scripts are compile-time constants. User values are validated in Rust and passed only as environment variables (`$env:PB_*`), never concatenated into script text. Scripts are sent with `-EncodedCommand`.
* **Whitelists everywhere.** Only the listed action kinds and the listed classic tools can be invoked.
* **Impact summaries.** Every change shows a confirmation dialog explaining consequences.
* **Registry rollback.** A `.reg` export precedes every write or delete; the change aborts if the backup fails.
* **Audit.** `%APPDATA%\org.pelorus.bridge\audit.log` (JSON lines).
* **Intentionally out of scope:** formatting/partitioning, turning the firewall off, deleting registry keys, creating accounts with passwords, installing anything remotely.

## Build

### Option A — GitHub Actions (no local toolchain)
The workflow `.github/workflows/build.yml` builds on all three platforms and uploads one artifact per platform:

| Artifact | Runner | Contents |
|---|---|---|
| **PELORUS-Bridge-windows-x64** | `windows-latest` | `PELORUS-Bridge-portable.exe`, `.msi`, NSIS `-setup.exe` |
| **PELORUS-Bridge-linux-x64** | `ubuntu-22.04` | `.deb`, `.rpm`, `.AppImage` |
| **PELORUS-Bridge-macos-arm64** | `macos-latest` | `.dmg`, zipped `.app` |

Pushing a tag such as `v0.2.0` also attaches them to a draft release.

> **Platform note.** PELORUS Bridge manages *Windows*: every inventory module and action runs through Windows PowerShell, CIM/WMI and Windows tools. The Linux and macOS builds start, show the UI and live CPU/memory/network/process telemetry and the storage analyzer, but the Windows modules show a "Could not start PowerShell" error there. They are packaged so the console can be evaluated and developed on any desktop.

### Option B — locally on Windows
Requirements: Node.js 20+, Rust stable (MSVC), Visual Studio Build Tools (C++), WebView2 (preinstalled on Windows 10 21H2+/11).

```powershell
npm install
npm run tauri dev      # run with hot reload
cargo test --manifest-path src-tauri/Cargo.toml   # unit + live provider smoke tests
npm run tauri build    # EXE + MSI + NSIS under src-tauri/target/release/
```

Browser-only UI preview with demo data: `npm run dev` → http://127.0.0.1:5173

Regenerate icons after editing `design/pelorus-bridge-icon.svg`: render it to `design/icon-1024.png`, then `npm run icons` (the hand-tuned small-size `icon.ico` lives in `src-tauri/icons/`).

## Known limitations / next steps

* Not yet validated by hand on physical Windows 10 and 11 machines; localized Windows (DE/TR) may show localized labels in `net accounts`, `w32tm` and `powercfg /a` text panels.
* Some reads need elevation (Security event log, TPM, BitLocker details, SMB config, restore points, optional features); the UI says so where relevant.
* Rollback exists for registry edits only. Service/device/task changes are audited but must be reverted manually.
* Code signing is not configured — Windows SmartScreen will warn on first run until the EXE/MSI is signed.
* Remote management is read-only inventory; remote *actions* would need an authenticated agent design.

## License
[MIT](LICENSE)
