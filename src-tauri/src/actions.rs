//! Whitelisted, audited, state-changing operations.
//!
//! Rules:
//! * Only the action kinds listed in `plan()` exist. Anything else is rejected.
//! * Each argument is validated, then passed to PowerShell via environment variables.
//! * Actions flagged `admin` refuse to run unless the process is elevated
//!   (the UI then offers "Restart as administrator" -> UAC prompt). The app
//!   never elevates silently.
//! * Every attempt (success or failure) is appended to the audit log.
//! * Registry writes always export a .reg backup first; the change is aborted
//!   if the backup fails.
//! * Destructive storage operations (format, delete partition, wipe) are
//!   intentionally NOT implemented; the UI routes those to the classic MMC tools.

use crate::ps::{self, validate};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Ctx<'a> {
    pub elevated: bool,
    pub data_dir: &'a Path,
}

struct Plan {
    admin: bool,
    script: &'static str,
    env: Vec<(&'static str, String)>,
    timeout: u64,
}

const WRAP_HEAD: &str = r#"$ErrorActionPreference = 'Stop'
$msg = 'Completed'
function N($o) { if ($LASTEXITCODE -ne 0) { throw (("$o" -replace '\s+', ' ').Trim()) } }
try {
"#;
const WRAP_TAIL: &str = r#"
J ([pscustomobject]@{ ok = $true; message = "$msg" })
} catch { J ([pscustomobject]@{ ok = $false; message = $_.Exception.Message }) }
"#;

pub fn run(kind: &str, args: &HashMap<String, String>, ctx: &Ctx) -> Result<Value, String> {
    let plan = plan(kind, args, ctx)?;
    if plan.admin && !ctx.elevated {
        return Err("ELEVATION_REQUIRED".into());
    }
    let script = format!("{WRAP_HEAD}{}{WRAP_TAIL}", plan.script);
    let env: Vec<(&str, &str)> = plan.env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let res = ps::run_json(&script, &env, Duration::from_secs(plan.timeout));
    let value = match res {
        Ok(v) => v,
        Err(e) => json!({ "ok": false, "message": e }),
    };
    crate::audit::append(ctx.data_dir, kind, args, &value, ctx.elevated);
    Ok(value)
}

fn arg<'a>(args: &'a HashMap<String, String>, k: &str) -> Result<&'a str, String> {
    args.get(k).map(String::as_str).filter(|s| !s.is_empty()).ok_or_else(|| format!("Missing argument: {k}"))
}

fn one_of<'a>(v: &'a str, allowed: &[&str]) -> Result<&'a str, String> {
    if allowed.contains(&v) { Ok(v) } else { Err(format!("Value not allowed: {v}")) }
}

fn plain_text(v: &str, max: usize) -> Result<(), String> {
    if v.len() <= max && !v.chars().any(|c| c.is_control() && c != '\n') { Ok(()) } else { Err("Invalid text".into()) }
}

pub fn backups_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("registry-backups")
}

fn plan(kind: &str, a: &HashMap<String, String>, ctx: &Ctx) -> Result<Plan, String> {
    let p = |admin, script, env: Vec<(&'static str, String)>| Ok(Plan { admin, script, env, timeout: 60 });
    match kind {
        // ── Services
        "service.start" | "service.stop" | "service.restart" => {
            let n = arg(a, "name")?;
            validate::name(n)?;
            let s = match kind {
                "service.start" => "Start-Service -Name $env:PB_NAME; $msg = \"Service $env:PB_NAME started\"",
                "service.stop" => "Stop-Service -Name $env:PB_NAME -Force; $msg = \"Service $env:PB_NAME stopped\"",
                _ => "Restart-Service -Name $env:PB_NAME -Force; $msg = \"Service $env:PB_NAME restarted\"",
            };
            p(true, s, vec![("NAME", n.into())])
        }
        "service.startup" => {
            let n = arg(a, "name")?;
            validate::name(n)?;
            let m = one_of(arg(a, "mode")?, &["auto", "delayed-auto", "demand", "disabled"])?;
            p(true, r#"$o = & sc.exe config $env:PB_NAME start= $env:PB_MODE 2>&1; N $o; $msg = "Startup type of $env:PB_NAME set to $env:PB_MODE""#,
              vec![("NAME", n.into()), ("MODE", m.into())])
        }
        // ── Devices
        "device.enable" | "device.disable" => {
            let id = arg(a, "id")?;
            validate::instance_id(id)?;
            let s = if kind == "device.enable" {
                "Enable-PnpDevice -InstanceId $env:PB_ID -Confirm:$false; $msg = 'Device enabled'"
            } else {
                "Disable-PnpDevice -InstanceId $env:PB_ID -Confirm:$false; $msg = 'Device disabled'"
            };
            p(true, s, vec![("ID", id.into())])
        }
        "device.rescan" => p(true, "$o = & pnputil.exe /scan-devices 2>&1; N $o; $msg = 'Hardware changes scanned'", vec![]),
        // ── Scheduled tasks
        "task.run" | "task.end" | "task.enable" | "task.disable" => {
            let f = arg(a, "folder")?;
            let n = arg(a, "name")?;
            validate::task_path(f)?;
            validate::name(n)?;
            let s = match kind {
                "task.run" => "$tp = $env:PB_FOLDER; if (-not $tp.EndsWith('\\')) { $tp += '\\' }; Start-ScheduledTask -TaskPath $tp -TaskName $env:PB_NAME; $msg = 'Task started'",
                "task.end" => "$tp = $env:PB_FOLDER; if (-not $tp.EndsWith('\\')) { $tp += '\\' }; Stop-ScheduledTask -TaskPath $tp -TaskName $env:PB_NAME; $msg = 'Task stopped'",
                "task.enable" => "$tp = $env:PB_FOLDER; if (-not $tp.EndsWith('\\')) { $tp += '\\' }; $null = Enable-ScheduledTask -TaskPath $tp -TaskName $env:PB_NAME; $msg = 'Task enabled'",
                _ => "$tp = $env:PB_FOLDER; if (-not $tp.EndsWith('\\')) { $tp += '\\' }; $null = Disable-ScheduledTask -TaskPath $tp -TaskName $env:PB_NAME; $msg = 'Task disabled'",
            };
            // Microsoft system tasks need elevation; user tasks do not. Let Windows decide.
            p(false, s, vec![("FOLDER", f.into()), ("NAME", n.into())])
        }
        // ── Users & groups
        "user.enable" | "user.disable" => {
            let n = arg(a, "name")?;
            validate::name(n)?;
            let s = if kind == "user.enable" {
                "Enable-LocalUser -Name $env:PB_NAME; $msg = \"Account $env:PB_NAME enabled\""
            } else {
                "if ($env:PB_NAME -eq $env:USERNAME) { throw 'Refusing to disable the account you are signed in with' }; Disable-LocalUser -Name $env:PB_NAME; $msg = \"Account $env:PB_NAME disabled\""
            };
            p(true, s, vec![("NAME", n.into())])
        }
        "group.add" | "group.remove" => {
            let g = arg(a, "group")?;
            let m = arg(a, "member")?;
            validate::name(g)?;
            if !m.chars().all(|c| c.is_alphanumeric() || " ._-$@\\".contains(c)) || m.len() > 256 {
                return Err("Invalid member name".into());
            }
            let s = if kind == "group.add" {
                "Add-LocalGroupMember -Group $env:PB_GROUP -Member $env:PB_MEMBER; $msg = \"$env:PB_MEMBER added to $env:PB_GROUP\""
            } else {
                "Remove-LocalGroupMember -Group $env:PB_GROUP -Member $env:PB_MEMBER; $msg = \"$env:PB_MEMBER removed from $env:PB_GROUP\""
            };
            p(true, s, vec![("GROUP", g.into()), ("MEMBER", m.into())])
        }
        // ── Network
        "adapter.enable" | "adapter.disable" => {
            let n = arg(a, "name")?;
            validate::name(n)?;
            let s = if kind == "adapter.enable" {
                "Enable-NetAdapter -Name $env:PB_NAME -Confirm:$false; $msg = 'Adapter enabled'"
            } else {
                "Disable-NetAdapter -Name $env:PB_NAME -Confirm:$false; $msg = 'Adapter disabled'"
            };
            p(true, s, vec![("NAME", n.into())])
        }
        "network.flushdns" => p(false, "$o = & ipconfig.exe /flushdns 2>&1; N $o; $msg = 'DNS resolver cache flushed'", vec![]),
        "network.renew" => p(true, "$o = & ipconfig.exe /renew 2>&1; N $o; $msg = 'DHCP leases renewed'", vec![]),
        "firewall.enable" => {
            let pr = one_of(arg(a, "profile")?, &["Domain", "Private", "Public"])?;
            // Turning the firewall OFF is deliberately not offered.
            p(true, "Set-NetFirewallProfile -Profile $env:PB_PROFILE -Enabled True; $msg = \"$env:PB_PROFILE firewall profile enabled\"", vec![("PROFILE", pr.into())])
        }
        // ── Power
        "power.activate" => {
            let g = arg(a, "guid")?;
            validate::guid(g)?;
            p(false, "$o = & powercfg.exe /setactive $env:PB_GUID 2>&1; N $o; $msg = 'Power plan activated'", vec![("GUID", g.into())])
        }
        "power.timeout" => {
            let s = one_of(arg(a, "setting")?, &["monitor", "standby", "hibernate", "disk"])?;
            let src = one_of(arg(a, "source")?, &["ac", "dc"])?;
            let m: u32 = arg(a, "minutes")?.parse().map_err(|_| "Invalid minutes")?;
            if m > 1440 { return Err("Minutes out of range".into()); }
            p(false, "$o = & powercfg.exe /change \"$($env:PB_SETTING)-timeout-$($env:PB_SOURCE)\" $env:PB_MINUTES 2>&1; N $o; $msg = 'Timeout updated'",
              vec![("SETTING", s.into()), ("SOURCE", src.into()), ("MINUTES", m.to_string())])
        }
        "power.hibernate" => {
            let on = one_of(arg(a, "state")?, &["on", "off"])?;
            p(true, "$o = & powercfg.exe /hibernate $env:PB_STATE 2>&1; N $o; $msg = \"Hibernation $env:PB_STATE\"", vec![("STATE", on.into())])
        }
        "power.batteryreport" => {
            let out = ctx.data_dir.join("reports").join("battery-report.html");
            let _ = std::fs::create_dir_all(out.parent().unwrap());
            Ok(Plan { admin: false, timeout: 60, env: vec![("OUT", out.display().to_string())],
                script: "$o = & powercfg.exe /batteryreport /output $env:PB_OUT 2>&1; N $o; Start-Process $env:PB_OUT; $msg = $env:PB_OUT" })
        }
        // ── Security
        "defender.quickscan" => Ok(Plan { admin: true, timeout: 1800, env: vec![], script: "Start-MpScan -ScanType QuickScan; $msg = 'Quick scan finished'" }),
        "defender.update" => Ok(Plan { admin: true, timeout: 600, env: vec![], script: "Update-MpSignature; $msg = 'Signatures updated'" }),
        // ── Volumes (non-destructive maintenance only)
        "volume.optimize" | "volume.scan" => {
            let l = arg(a, "letter")?;
            if l.len() != 1 || !l.chars().all(|c| c.is_ascii_alphabetic()) { return Err("Invalid drive letter".into()); }
            let s = if kind == "volume.optimize" {
                "Optimize-Volume -DriveLetter $env:PB_LETTER; $msg = \"Volume $($env:PB_LETTER): optimized\""
            } else {
                "$r = Repair-Volume -DriveLetter $env:PB_LETTER -Scan; $msg = \"Online scan of $($env:PB_LETTER): $r\""
            };
            Ok(Plan { admin: true, timeout: 3600, env: vec![("LETTER", l.to_uppercase())], script: s })
        }
        // ── Registry (guarded)
        "registry.set" | "registry.delete" => {
            let path = arg(a, "path")?;
            validate::reg_path(path)?;
            let upper = path.to_uppercase();
            for blocked in ["HKLM\\SAM", "HKLM\\SECURITY", "HKLM\\BCD00000000"] {
                if upper == blocked || upper.starts_with(&format!("{blocked}\\")) {
                    return Err(format!("Editing {blocked} is blocked by policy"));
                }
            }
            let name = a.get("name").cloned().unwrap_or_default();
            plain_text(&name, 255)?;
            let dir = backups_dir(ctx.data_dir);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let stamp = crate::audit::now_secs();
            let backup = dir.join(format!("{stamp}-{}.reg", sanitize(&path.replace('\\', "_"), 80)));
            let admin = !upper.starts_with("HKCU");
            let mut env = vec![("PATH", path.to_string()), ("NAME", name), ("BACKUP", backup.display().to_string())];
            if kind == "registry.set" {
                let t = one_of(arg(a, "type")?, &["String", "ExpandString", "DWord", "QWord", "MultiString"])?;
                let d = a.get("data").cloned().unwrap_or_default();
                plain_text(&d, 32_768)?;
                env.push(("TYPE", t.into()));
                env.push(("DATA", d));
                Ok(Plan { admin, timeout: 60, env, script: REG_SET })
            } else {
                Ok(Plan { admin, timeout: 60, env, script: REG_DELETE })
            }
        }
        "registry.restore" => {
            let file = arg(a, "file")?;
            let dir = backups_dir(ctx.data_dir);
            let fp = dir.join(file);
            if file.contains(['/', '\\']) || file.contains("..") || !file.ends_with(".reg") || !fp.exists() {
                return Err("Backup file not found".into());
            }
            Ok(Plan { admin: true, timeout: 120, env: vec![("FILE", fp.display().to_string())],
                script: "$o = & reg.exe import $env:PB_FILE 2>&1; N $o; $msg = 'Backup restored'" })
        }
        // ── Software
        "software.uninstall" => {
            let key = arg(a, "key")?;
            validate::reg_path(key)?;
            let allowed = [
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\",
                "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\",
                "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\",
            ];
            if !allowed.iter().any(|r| key.starts_with(r)) { return Err("Not an uninstall entry".into()); }
            // The command line is read from the registry inside the script, never supplied by the UI.
            p(false, UNINSTALL, vec![("KEY", key.into())])
        }
        // ── Computer configuration
        "config.rename" => {
            let n = arg(a, "name")?;
            if n.len() > 15 || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || n.starts_with('-') || n.chars().all(|c| c.is_ascii_digit()) {
                return Err("Computer name must be 1-15 letters, digits or hyphens".into());
            }
            p(true, "Rename-Computer -NewName $env:PB_NAME -Force; $msg = 'Computer will be renamed after restart'", vec![("NAME", n.into())])
        }
        "config.description" => {
            let d = a.get("text").cloned().unwrap_or_default();
            plain_text(&d, 256)?;
            p(true, "$os = Get-CimInstance Win32_OperatingSystem; Set-CimInstance -InputObject $os -Property @{ Description = $env:PB_TEXT }; $msg = 'Description updated'", vec![("TEXT", d)])
        }
        "config.restorepoint" => {
            let d = a.get("text").cloned().unwrap_or_else(|| "Bridge Computer Management checkpoint".into());
            plain_text(&d, 200)?;
            Ok(Plan { admin: true, timeout: 600, env: vec![("TEXT", d)], script: "Checkpoint-Computer -Description $env:PB_TEXT -RestorePointType MODIFY_SETTINGS; $msg = 'Restore point created'" })
        }
        "system.restart" => p(true, "$o = & shutdown.exe /r /t 120 /c \"Restart scheduled by Bridge Computer Management\" 2>&1; N $o; $msg = 'Restart scheduled in 2 minutes'", vec![]),
        "system.abort" => p(false, "$o = & shutdown.exe /a 2>&1; N $o; $msg = 'Scheduled restart cancelled'", vec![]),
        // ── Storage
        "storage.clean_temp" => p(false, CLEAN_TEMP, vec![]),
        "storage.empty_recycle" => p(false, "Clear-RecycleBin -Force; $msg = 'Recycle Bin emptied'", vec![]),
        _ => Err(format!("Unknown action: {kind}")),
    }
}

pub fn sanitize(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' }).take(max).collect()
}

const REG_SET: &str = r#"$map = @{ 'HKLM' = 'HKEY_LOCAL_MACHINE'; 'HKCU' = 'HKEY_CURRENT_USER'; 'HKCR' = 'HKEY_CLASSES_ROOT'; 'HKU' = 'HKEY_USERS'; 'HKCC' = 'HKEY_CURRENT_CONFIG' }
$parts = $env:PB_PATH -split '\\', 2; $full = 'Registry::' + $map[$parts[0]]; if ($parts.Count -gt 1 -and $parts[1]) { $full += '\' + $parts[1] }
if (-not (Test-Path -LiteralPath $full)) { throw 'Registry key not found' }
$o = & reg.exe export $env:PB_PATH $env:PB_BACKUP /y 2>&1; if ($LASTEXITCODE -ne 0) { throw "Backup failed, change aborted: $o" }
$d = $env:PB_DATA
switch ($env:PB_TYPE) {
  'DWord' { $u = if ($d -match '^0x') { [Convert]::ToUInt32($d.Substring(2), 16) } else { [uint32]$d }; $v = [BitConverter]::ToInt32([BitConverter]::GetBytes($u), 0) }
  'QWord' { $u = if ($d -match '^0x') { [Convert]::ToUInt64($d.Substring(2), 16) } else { [uint64]$d }; $v = [BitConverter]::ToInt64([BitConverter]::GetBytes($u), 0) }
  'MultiString' { $v = [string[]]($d -split "`r?`n") }
  default { $v = $d } }
$null = New-ItemProperty -LiteralPath $full -Name $env:PB_NAME -Value $v -PropertyType $env:PB_TYPE -Force
$msg = "Value saved · backup: $(Split-Path $env:PB_BACKUP -Leaf)"
"#;

const REG_DELETE: &str = r#"$map = @{ 'HKLM' = 'HKEY_LOCAL_MACHINE'; 'HKCU' = 'HKEY_CURRENT_USER'; 'HKCR' = 'HKEY_CLASSES_ROOT'; 'HKU' = 'HKEY_USERS'; 'HKCC' = 'HKEY_CURRENT_CONFIG' }
$parts = $env:PB_PATH -split '\\', 2; $full = 'Registry::' + $map[$parts[0]]; if ($parts.Count -gt 1 -and $parts[1]) { $full += '\' + $parts[1] }
if (-not (Test-Path -LiteralPath $full)) { throw 'Registry key not found' }
if (-not $env:PB_NAME) { throw 'Deleting the default value or whole keys is not supported' }
$o = & reg.exe export $env:PB_PATH $env:PB_BACKUP /y 2>&1; if ($LASTEXITCODE -ne 0) { throw "Backup failed, change aborted: $o" }
Remove-ItemProperty -LiteralPath $full -Name $env:PB_NAME
$msg = "Value deleted · backup: $(Split-Path $env:PB_BACKUP -Leaf)"
"#;

const UNINSTALL: &str = r#"$map = @{ 'HKLM' = 'HKEY_LOCAL_MACHINE'; 'HKCU' = 'HKEY_CURRENT_USER' }
$parts = $env:PB_KEY -split '\\', 2; $full = 'Registry::' + $map[$parts[0]] + '\' + $parts[1]
$v = Get-ItemProperty -LiteralPath $full
if (-not $v.UninstallString) { throw 'This entry has no uninstaller' }
if ($v.WindowsInstaller -eq 1 -and $parts[1] -match '\\(\{[0-9A-Fa-f-]{36}\})$') { Start-Process msiexec.exe -ArgumentList "/x $($Matches[1])" }
else { Start-Process cmd.exe -ArgumentList '/c', $v.UninstallString -WindowStyle Hidden }
$msg = "Uninstaller for $($v.DisplayName) launched"
"#;

const CLEAN_TEMP: &str = r#"$cut = (Get-Date).AddHours(-24); $n = 0; $bytes = 0
Get-ChildItem -LiteralPath $env:TEMP -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut } | ForEach-Object {
  $len = $_.Length; try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $n++; $bytes += $len } catch {} }
$msg = "Removed $n temporary file(s), freed $([math]::Round($bytes / 1MB, 1)) MB (files in use were skipped)"
"#;


#[cfg(test)]
mod tests {
    use super::*;
    fn args(p: &[(&str, &str)]) -> HashMap<String, String> {
        p.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }
    fn ctx(dir: &Path, elevated: bool) -> Ctx<'_> {
        Ctx { elevated, data_dir: dir }
    }

    #[test]
    fn unknown_actions_are_rejected() {
        let d = std::env::temp_dir();
        assert!(run("system.format_c", &args(&[]), &ctx(&d, true)).is_err());
    }

    #[test]
    fn admin_actions_require_elevation_before_anything_runs() {
        let d = std::env::temp_dir();
        let e = run("service.stop", &args(&[("name", "Spooler")]), &ctx(&d, false)).unwrap_err();
        assert_eq!(e, "ELEVATION_REQUIRED");
        let e = run("registry.set", &args(&[("path", "HKLM\\SOFTWARE\\X"), ("name", "a"), ("type", "String"), ("data", "b")]), &ctx(&d, false)).unwrap_err();
        assert_eq!(e, "ELEVATION_REQUIRED");
    }

    #[test]
    fn injection_attempts_are_rejected() {
        let d = std::env::temp_dir();
        let c = ctx(&d, true);
        assert!(run("service.start", &args(&[("name", "x; Remove-Item C:\\ -Recurse")]), &c).is_err());
        assert!(run("service.startup", &args(&[("name", "Spooler"), ("mode", "auto; calc")]), &c).is_err());
        assert!(run("device.disable", &args(&[("id", "PCI\\VEN'; calc")]), &c).is_err());
        assert!(run("power.activate", &args(&[("guid", "not-a-guid")]), &c).is_err());
        assert!(run("volume.optimize", &args(&[("letter", "C:")]), &c).is_err());
        assert!(run("config.rename", &args(&[("name", "THIS-NAME-IS-TOO-LONG")]), &c).is_err());
        assert!(run("registry.restore", &args(&[("file", "..\\..\\evil.reg")]), &c).is_err());
    }

    #[test]
    fn protected_registry_hives_are_blocked() {
        let d = std::env::temp_dir();
        let c = ctx(&d, true);
        for p in ["HKLM\\SAM", "HKLM\\SAM\\Domains", "HKLM\\SECURITY\\Policy", "hklm\\bcd00000000"] {
            let r = run("registry.set", &args(&[("path", p), ("name", "x"), ("type", "String"), ("data", "y")]), &c);
            assert!(r.is_err(), "{p} should be blocked");
        }
    }

    #[test]
    fn uninstall_only_accepts_uninstall_keys() {
        let d = std::env::temp_dir();
        let r = run("software.uninstall", &args(&[("key", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")]), &ctx(&d, true));
        assert!(r.is_err());
    }
}
