## Downloads

| Platform | File | Notes |
|---|---|---|
| **Windows 10 / 11 (x64)** | `Bridge Computer Management_*_x64-setup.exe` | Recommended installer (per-user or per-machine) |
| | `Bridge Computer Management_*_x64_en-US.msi` | MSI for managed / GPO deployment |
| | `Bridge-Computer-Management-portable.exe` | No installer; needs WebView2 (built into Windows 11 and Windows 10 21H2+) |
| **Linux (x64)** | `*.deb` (Debian/Ubuntu) · `*.rpm` (Fedora/openSUSE) | UI, live telemetry and storage analyzer only |
| **macOS (Apple silicon)** | `*.dmg` · `*.app.zip` | UI, live telemetry and storage analyzer only |

`SHA256SUMS.txt` lists the checksum of every file.

## Before you run it

* **Not code-signed yet.** Windows SmartScreen shows *"Windows protected your PC"* → **More info → Run anyway**. On macOS, right-click the app → **Open** (or `xattr -dr com.apple.quarantine "/Applications/Bridge Computer Management.app"`).
* **Windows is the target platform.** Device Manager, Services, Disks, Event Viewer, Task Scheduler, Users, Network, Security, Registry and Power modules use Windows PowerShell and CIM/WMI. On Linux and macOS those modules show an error.
* Admin-only actions ask to **Restart as administrator** through the normal UAC prompt. Nothing is elevated silently, and every change is written to the audit log.

See the [README](https://github.com/smyrna-pergamum/bridge-computer-management#readme) for the full module list and the safety model.
