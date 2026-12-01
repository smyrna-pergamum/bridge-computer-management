#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Bridge Computer Management — for Windows 10/11.

mod actions;
mod audit;
mod metrics;
mod providers;
mod ps;
mod storage;

use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;
use tauri::{AppHandle, Manager, State};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

static ELEVATED: OnceLock<bool> = OnceLock::new();

fn elevated() -> bool {
    *ELEVATED.get_or_init(|| {
        if !cfg!(windows) {
            return false;
        }
        ps::run_raw(
            "(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
            &[],
            Duration::from_secs(20),
        )
        .map(|s| s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    })
}

fn data_dir(app: &AppHandle) -> PathBuf {
    let d = app.path().app_data_dir().unwrap_or_else(|_| std::env::temp_dir().join("bridge-computer-management"));
    let _ = std::fs::create_dir_all(&d);
    d
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn app_info(app: AppHandle) -> Result<Value, String> {
    let dir = data_dir(&app);
    let elev = blocking(elevated).await?;
    Ok(json!({
        "name": "Bridge Computer Management", "version": app.package_info().version.to_string(),
        "elevated": elev, "windows": cfg!(windows), "dataDir": dir.display().to_string(),
        "user": std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default(),
    }))
}

#[tauri::command]
fn live(state: State<'_, metrics::LiveState>, top: Option<usize>) -> Value {
    metrics::sample(&state, top.unwrap_or(40))
}

#[tauri::command]
fn volumes() -> Value {
    metrics::volumes()
}

#[tauri::command]
async fn query(module: String, args: Option<HashMap<String, String>>) -> Result<Value, String> {
    let args = args.unwrap_or_default();
    blocking(move || providers::query(&module, &args)).await?
}

#[tauri::command]
async fn action(app: AppHandle, kind: String, args: Option<HashMap<String, String>>) -> Result<Value, String> {
    let dir = data_dir(&app);
    let args = args.unwrap_or_default();
    blocking(move || {
        let ctx = actions::Ctx { elevated: elevated(), data_dir: &dir };
        actions::run(&kind, &args, &ctx)
    })
    .await?
}

#[tauri::command]
async fn storage_scan(path: String, budget: Option<u64>) -> Result<Value, String> {
    blocking(move || storage::scan(&path, budget.unwrap_or(25))).await?
}

#[tauri::command]
async fn cleanup_candidates() -> Result<Value, String> {
    blocking(storage::cleanup_candidates).await
}

#[tauri::command]
fn audit_log(app: AppHandle) -> Value {
    Value::Array(audit::read(&data_dir(&app), 500))
}

#[tauri::command]
fn registry_backups(app: AppHandle) -> Value {
    let dir = actions::backups_dir(&data_dir(&app));
    let mut v: Vec<Value> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().map(|x| x == "reg").unwrap_or(false))
                .map(|e| json!({ "file": e.file_name().to_string_lossy(), "size": e.metadata().map(|m| m.len()).unwrap_or(0) }))
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| b["file"].as_str().cmp(&a["file"].as_str()));
    Value::Array(v)
}

#[tauri::command]
fn save_report(app: AppHandle, name: String, content: String) -> Result<String, String> {
    let base = app
        .path()
        .document_dir()
        .map(|d| d.join("Bridge Computer Management").join("Reports"))
        .unwrap_or_else(|_| data_dir(&app).join("reports"));
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let file = base.join(actions::sanitize(&name, 120));
    std::fs::write(&file, content).map_err(|e| e.to_string())?;
    reveal(&file);
    Ok(file.display().to_string())
}

fn reveal(p: &std::path::Path) {
    #[cfg(windows)]
    {
        let _ = Command::new("explorer.exe").arg(format!("/select,{}", p.display())).spawn();
    }
    #[cfg(not(windows))]
    let _ = p;
}

#[tauri::command]
fn open_data_folder(app: AppHandle, sub: Option<String>) -> Result<(), String> {
    let mut d = data_dir(&app);
    if let Some(s) = sub {
        if !["registry-backups", "reports"].contains(&s.as_str()) {
            return Err("Unknown folder".into());
        }
        d = d.join(s);
        let _ = std::fs::create_dir_all(&d);
    }
    #[cfg(windows)]
    {
        Command::new("explorer.exe").arg(&d).spawn().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Launch a classic Windows management tool. Whitelist only.
#[tauri::command]
fn launch(tool: String, host: Option<String>) -> Result<(), String> {
    let (prog, args): (&str, Vec<String>) = match tool.as_str() {
        "compmgmt" | "devmgmt" | "diskmgmt" | "services" | "lusrmgr" | "eventvwr" | "taskschd" | "wf" | "gpedit" | "certmgr" | "secpol" | "fsmgmt" => {
            ("mmc.exe", vec![format!("{tool}.msc")])
        }
        "regedit" => ("regedit.exe", vec![]),
        "perfmon" => ("perfmon.exe", vec![]),
        "resmon" => ("resmon.exe", vec![]),
        "taskmgr" => ("taskmgr.exe", vec![]),
        "msinfo32" => ("msinfo32.exe", vec![]),
        "cleanmgr" => ("cleanmgr.exe", vec![]),
        "sysdm" | "ncpa" | "appwiz" | "powercfg" | "firewall" | "inetcpl" | "timedate" => ("control.exe", vec![format!("{tool}.cpl")]),
        "winsec" => ("explorer.exe", vec!["windowsdefender:".into()]),
        "settings-update" => ("explorer.exe", vec!["ms-settings:windowsupdate".into()]),
        "settings-apps" => ("explorer.exe", vec!["ms-settings:appsfeatures".into()]),
        "settings-storage" => ("explorer.exe", vec!["ms-settings:storagesense".into()]),
        "settings-power" => ("explorer.exe", vec!["ms-settings:powersleep".into()]),
        "settings-network" => ("explorer.exe", vec!["ms-settings:network-status".into()]),
        "settings-accounts" => ("explorer.exe", vec!["ms-settings:otherusers".into()]),
        "rdp" | "remote-compmgmt" | "remote-eventvwr" | "remote-services" => {
            let h = host.ok_or("Host required")?;
            ps::validate::host(&h)?;
            match tool.as_str() {
                "rdp" => ("mstsc.exe", vec![format!("/v:{h}")]),
                "remote-compmgmt" => ("mmc.exe", vec!["compmgmt.msc".into(), format!("/computer=\\\\{h}")]),
                "remote-eventvwr" => ("mmc.exe", vec!["eventvwr.msc".into(), format!("/computer={h}")]),
                _ => ("mmc.exe", vec!["services.msc".into(), format!("/computer={h}")]),
            }
        }
        _ => return Err(format!("Unknown tool: {tool}")),
    };
    let mut c = Command::new(prog);
    c.args(&args);
    #[cfg(windows)]
    c.creation_flags(0x0000_0008); // DETACHED_PROCESS
    c.spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Restart Bridge Computer Management through the standard UAC consent prompt.
#[tauri::command]
async fn relaunch_elevated(app: AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.display().to_string();
    let r = blocking(move || {
        ps::run_raw(
            "$ErrorActionPreference = 'Stop'; try { Start-Process -FilePath $env:PB_EXE -Verb RunAs; 'ok' } catch { 'cancelled' }",
            &[("EXE", &exe)],
            Duration::from_secs(120),
        )
    })
    .await??;
    if r.trim() == "ok" {
        app.exit(0);
        Ok(())
    } else {
        Err("Elevation was cancelled".into())
    }
}

#[tauri::command]
fn remote_hosts(app: AppHandle, set: Option<Vec<Value>>) -> Result<Value, String> {
    let file = data_dir(&app).join("remote-hosts.json");
    if let Some(list) = set {
        for h in &list {
            ps::validate::host(h["host"].as_str().unwrap_or(""))?;
        }
        std::fs::write(&file, serde_json::to_string_pretty(&list).unwrap()).map_err(|e| e.to_string())?;
        return Ok(Value::Array(list));
    }
    Ok(std::fs::read_to_string(&file).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!([])))
}

fn main() {
    // Warm the elevation check off the UI thread.
    std::thread::spawn(elevated);
    tauri::Builder::default()
        .manage(metrics::LiveState::new())
        .invoke_handler(tauri::generate_handler![
            app_info, live, volumes, query, action, storage_scan, cleanup_candidates, audit_log,
            registry_backups, save_report, open_data_folder, launch, relaunch_elevated, remote_hosts
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bridge Computer Management");
}
