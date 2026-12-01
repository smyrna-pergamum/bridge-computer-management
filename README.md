<p align="center"><img src="design/icon-1024.png" width="112" alt="Bridge Computer Management icon"/></p>

<h1 align="center">Bridge Computer Management</h1>

<p align="center"><b>One modern console for managing a Windows 10 / 11 computer.</b><br/>
Device Manager, Disk Management, Services, Event Viewer, Task Scheduler, Users &amp; Groups, Network, Security, Registry, Power and Storage in one window, with live telemetry, an audit trail and a strict safety model.</p>

<p align="center">
  <a href="https://github.com/smyrna-pergamum/bridge-computer-management/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/smyrna-pergamum/bridge-computer-management?label=download&color=2f6fe8"/></a>
  <a href="https://github.com/smyrna-pergamum/bridge-computer-management/actions/workflows/build.yml"><img alt="Build" src="https://img.shields.io/github/actions/workflow/status/smyrna-pergamum/bridge-computer-management/build.yml?branch=main"/></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078d4"/>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green"/></a>
</p>

<p align="center">
  <img src="design/screenshot-dark-overview.png" width="32%" alt="System overview, dark theme"/>
  <img src="design/screenshot-dark-security.png" width="32%" alt="Security center, dark theme"/>
  <img src="design/screenshot-light-services.png" width="32%" alt="Services, light theme"/>
</p>

## Download

Get the files from the **[latest release](https://github.com/smyrna-pergamum/bridge-computer-management/releases/latest)**.

| Platform | File | When to use it |
|---|---|---|
| **Windows 10 / 11 (x64)** | `…_x64-setup.exe` | Recommended installer (per-user or per-machine) |
| | `…_x64_en-US.msi` | Managed / GPO deployment |
| | `Bridge-Computer-Management-portable.exe` | Run without installing |
| Linux (x64) | `.deb` · `.rpm` | Preview only, see the platform note |
| macOS (Apple silicon) | `.dmg` | Preview only, see the platform note |

`SHA256SUMS.txt` in each release lists the checksum of every file.

* **The builds are not code-signed yet.** On Windows, SmartScreen shows *"Windows protected your PC"*: choose **More info → Run anyway**. On macOS, right-click the app and choose **Open**.
* **Windows is the target platform.** Every management module runs through Windows PowerShell, CIM/WMI and built-in Windows tools. The Linux and macOS builds open the console with live CPU, memory, network and process telemetry and the storage analyzer. The Windows modules show a "Could not start PowerShell" error there.
* WebView2 is required. It is built into Windows 11 and Windows 10 21H2+, and the installers add it if it is missing.

## Modules

| Module | What you see | What you can do (confirmed and audited) |
|---|---|---|
| **System Overview** | OS, build, model, BIOS/UEFI, Secure Boot, CPU/GPU/RAM/monitors, live per-core CPU, memory, volumes, network, processes, 9-point health check | Open the classic Windows consoles |
| **Device Manager** | All PnP devices by class, hidden devices, decoded problem codes, driver/INF/hardware IDs | Enable / disable 🛡, scan for hardware changes 🛡 |
| **Disk Management** | Physical disks (bus, health, temperature, wear, power-on hours), partition map, volumes | Optimize/TRIM 🛡, online scan 🛡 |
| **Services** | State, startup type (incl. delayed), account, PID, path, dependencies, recovery | Start / stop / restart 🛡, change startup type 🛡 |
| **Users & Groups** | Local users and groups, administrators, stale accounts, password age, account policy | Enable / disable 🛡 (never your own account), add / remove group members 🛡 |
| **Event Viewer** | Every log, level/time filters, full text, 24 h histogram, top sources | Read-only |
| **Task Scheduler** | All tasks with triggers, actions, run-as, last result and next run; a non-Microsoft filter for persistence review | Run / end / enable / disable |
| **Computer Configuration** | Name, domain/workgroup, time sync, RDP + NLA, page file, crash dump, restore points, optional features, environment | Rename 🛡, description 🛡, restore point 🛡, scheduled restart 🛡 |
| **Network** | Adapters, live throughput, firewall profiles and rules, TCP/UDP endpoints → process, routes, DNS cache, shares, proxy | Flush DNS, renew DHCP 🛡, adapter on/off 🛡, firewall profile **on** 🛡 |
| **Software** | Desktop apps (64/32-bit, machine/user), Store packages, startup entries, hotfixes | Launch the app's own uninstaller |
| **Security Center** | Score over 13 controls: Defender, firewall, UAC, BitLocker, TPM, Secure Boot, VBS/HVCI, LSA protection, SMBv1, update age, RDP; threat history | Quick scan 🛡, signature update 🛡 |
| **Drivers Center** | Every driver with provider, version, date, INF, signature and age | Check Windows Update for driver updates |
| **Registry Manager** | Hives, favourites (Run keys, IFEO, Winlogon, policies…), typed values | Set / create / delete values with an **automatic `.reg` backup first**, restore from backup 🛡 |
| **Power Management** | Plans, AC/DC timeouts, lid and button actions, CPU limits, battery health, sleep states, power requests | Activate plan, edit timeouts, hibernate on/off 🛡, battery report |
| **Storage Analyzer** | Treemap, folder sizes, 60 largest files, file types, cleanup candidates | Clean old `%TEMP%` files, empty the Recycle Bin |
| **Remote Management** | Saved hosts; ping / WinRM / RDP / SMB / RPC probes; CIM inventory over WinRM | Open RDP and remote consoles |
| **Activity Log** | Every change with arguments, result, elevation and user | — |

🛡 = needs the app to run as administrator. The app asks to restart itself through the normal UAC prompt.

**Interface:** dark and light themes (follows Windows), compact or comfortable density, `Ctrl K` command palette, right-click row menus, sortable tables with CSV export, HTML system report, `Alt 1–9` and `F5` shortcuts. The layout adapts down to a 760 px window, and the sidebar collapses to icons below 1000 px.

## Safety model

* **Read-only by default.** Inventory runs with your current rights.
* **No silent elevation.** Admin-only actions return `ELEVATION_REQUIRED`, and the UI offers *Restart as administrator* through the standard UAC prompt.
* **No script injection.** PowerShell scripts are compile-time constants. User values are validated in Rust and passed only as environment variables (`$env:PB_*`), never concatenated into script text, and scripts are sent with `-EncodedCommand`.
* **Whitelists only.** Only the listed action kinds and classic tools can be invoked.
* **Impact first.** Every change shows a confirmation dialog that explains its consequences.
* **Registry rollback.** A `.reg` export precedes every registry write or delete, and the change is aborted if the backup fails.
* **Audit log.** `%APPDATA%\io.github.smyrna-pergamum.bridge-computer-management\audit.log` (JSON lines).
* **Deliberately out of scope:** formatting or partitioning disks, turning the firewall off, deleting registry keys, creating accounts with passwords, installing anything remotely.

## Build from source

Requirements: Node.js 20+, Rust stable (MSVC on Windows) and the Visual Studio C++ Build Tools.

```powershell
npm install
npm run tauri dev                                   # desktop app with hot reload
cargo test --manifest-path src-tauri/Cargo.toml     # unit tests + live Windows provider smoke test
npm run tauri build                                 # installers under src-tauri/target/release/bundle/
```

`npm run dev` opens a browser-only preview at http://127.0.0.1:5173 with a clearly labelled **DEMO DATA** set. The desktop app never uses demo data.

**CI and releases.** [`.github/workflows/build.yml`](.github/workflows/build.yml) tests and builds on Windows, Linux and macOS for every push. Pushing a `v*` tag publishes a GitHub release with every platform's files, the checksums and [release notes](.github/release-notes.md):

```powershell
git tag v0.2.1
git push origin v0.2.1
```

**Icons.** After editing `design/bridge-icon.svg`, render it to `design/icon-1024.png` and run `npm run icons`. The hand-tuned small-size `icon.ico` lives in `src-tauri/icons/`.

## Project layout

```
index.html, src/        Vanilla JS + CSS (Vite). No framework, no CDN, no web fonts.
  main.js               Router, live telemetry, command palette, report export
  api.js                Tauri IPC bridge (demo fallback in a plain browser)
  ui.js                 Table, drawer, dialog, toast, SVG charts
  pages/*.js            One render function per module
src-tauri/src/
  main.rs               Tauri commands, UAC relaunch, tool launcher whitelist
  ps.rs                 PowerShell runner (-EncodedCommand, env-var arguments, timeouts) + validators
  providers.rs          Read-only inventory scripts (CIM/WMI, Storage, NetTCPIP, COM)
  actions.rs            Whitelisted state-changing actions
  audit.rs              JSONL audit log
  metrics.rs            Live CPU/memory/network/process telemetry (sysinfo)
  storage.rs            Native folder-size walker
```

## Known limitations

* Not yet tested by hand on physical Windows 10 and 11 machines. CI runs every read-only provider against a real Windows Server runner.
* On localized Windows (e.g. German or Turkish), the `net accounts`, `w32tm` and `powercfg /a` text panels show localized labels.
* Some reads need administrator rights (Security event log, TPM, BitLocker details, SMB configuration, restore points). The UI says so where relevant.
* Rollback exists for registry edits only. Service, device and task changes are audited but must be reverted by hand.
* Remote management is read-only inventory.

## Related tools

Bridge is part of a family of desktop system tools that share one design:

* **[Binnacle Resource Manager](https://github.com/smyrna-pergamum/binnacle-resource-manager)**: system and AI resource control center (Windows · Linux · macOS).

## License

[MIT](LICENSE) © 2026 smyrna-pergamum
