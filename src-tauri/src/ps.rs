//! PowerShell / CIM execution layer.
//!
//! Security model:
//! * Scripts are compile-time constants. User-supplied values are NEVER
//!   interpolated into script text; they are passed through environment
//!   variables (`PB_*`) and read inside the script as `$env:PB_*`.
//! * Every argument is additionally validated by the caller (see `validate`).
//! * Output is always JSON (`ConvertTo-Json`), decoded as UTF-8.

use serde_json::Value;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const PRELUDE: &str = r#"$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function D($d) { if ($null -eq $d) { return $null }; try { $x = [datetime]$d; if ($x.Year -lt 1980) { return $null }; return $x.ToString('o') } catch { return $null } }
function J($o) { ConvertTo-Json -InputObject $o -Depth 6 -Compress }
function RegV($path, $name) { try { (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { $null } }
"#;

/// Run a PowerShell script and parse its stdout as JSON.
/// `args` become environment variables visible to the script.
pub fn run_json(script: &str, args: &[(&str, &str)], timeout: Duration) -> Result<Value, String> {
    let out = run_raw(script, args, timeout)?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(trimmed).map_err(|e| {
        let head: String = trimmed.chars().take(300).collect();
        format!("PowerShell returned non-JSON output ({e}): {head}")
    })
}

/// Run a PowerShell script and return stdout as text.
pub fn run_raw(script: &str, args: &[(&str, &str)], timeout: Duration) -> Result<String, String> {
    let full = format!("{PRELUDE}{script}");
    // -EncodedCommand expects UTF-16LE base64; avoids every quoting problem.
    let utf16: Vec<u8> = full.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64(&utf16);

    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        &encoded,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for (k, v) in args {
        cmd.env(format!("PB_{k}"), v);
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Could not start PowerShell: {e}"))?;

    // Drain stdout/stderr on threads so large outputs never block the child.
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = so.read_to_end(&mut b);
        b
    });
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        b
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    return Err(format!("Operation timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    let stdout = String::from_utf8_lossy(&t_out.join().unwrap_or_default()).to_string();
    let stderr = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).to_string();
    if !status.success() && stdout.trim().is_empty() {
        return Err(clean_stderr(&stderr));
    }
    Ok(stdout.trim_start_matches('\u{feff}').to_string())
}

/// PowerShell reports errors as CLIXML on stderr when output is redirected.
/// Extract the human-readable error lines.
fn clean_stderr(stderr: &str) -> String {
    if stderr.contains("#< CLIXML") {
        let mut parts = vec![];
        for seg in stderr.split("<S S=\"Error\">").skip(1) {
            if let Some(end) = seg.find("</S>") {
                let t = seg[..end].replace("_x000D_", "").replace("_x000A_", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
                let t = t.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
        }
        if !parts.is_empty() {
            let joined = parts.join(" ");
            return joined.split(" At line:").next().unwrap_or(&joined).trim().to_string();
        }
    }
    stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("unknown error").trim().to_string()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity((data.len() + 2) / 3 * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

/// Input validation helpers. Defence in depth on top of env-var passing.
pub mod validate {
    fn ok(s: &str, max: usize, f: impl Fn(char) -> bool) -> bool {
        !s.is_empty() && s.len() <= max && s.chars().all(f)
    }
    /// Service / task / user / group names.
    pub fn name(s: &str) -> Result<(), String> {
        if ok(s, 256, |c| c.is_alphanumeric() || " ._-$@{}()#+".contains(c)) {
            Ok(())
        } else {
            Err(format!("Invalid name: {s}"))
        }
    }
    /// Task Scheduler folder path like \Microsoft\Windows\Defrag\
    pub fn task_path(s: &str) -> Result<(), String> {
        if s.starts_with('\\') && ok(s, 512, |c| c.is_alphanumeric() || " ._-\\(){}".contains(c)) {
            Ok(())
        } else {
            Err(format!("Invalid task path: {s}"))
        }
    }
    /// PnP instance id like PCI\VEN_8086&DEV_...\3&11583659&0&10
    pub fn instance_id(s: &str) -> Result<(), String> {
        if ok(s, 512, |c| c.is_ascii_alphanumeric() || "\\&_-.{}#:".contains(c)) {
            Ok(())
        } else {
            Err(format!("Invalid device instance id: {s}"))
        }
    }
    pub fn guid(s: &str) -> Result<(), String> {
        let t = s.trim_matches(|c| c == '{' || c == '}');
        let parts: Vec<&str> = t.split('-').collect();
        let lens = [8, 4, 4, 4, 12];
        if parts.len() == 5
            && parts.iter().zip(lens).all(|(p, l)| p.len() == l && p.chars().all(|c| c.is_ascii_hexdigit()))
        {
            Ok(())
        } else {
            Err(format!("Invalid GUID: {s}"))
        }
    }
    /// Registry path: must start with an allowed hive.
    pub fn reg_path(s: &str) -> Result<(), String> {
        let roots = ["HKLM", "HKCU", "HKCR", "HKU", "HKCC"];
        let root = s.split('\\').next().unwrap_or("");
        if roots.contains(&root) && s.len() <= 1024 && !s.contains("..") && !s.chars().any(|c| c.is_control()) {
            Ok(())
        } else {
            Err(format!("Invalid registry path: {s}"))
        }
    }
    /// Host name / IPv4 / IPv6 for remote management.
    pub fn host(s: &str) -> Result<(), String> {
        if ok(s, 253, |c| c.is_ascii_alphanumeric() || ".-:".contains(c)) {
            Ok(())
        } else {
            Err(format!("Invalid host: {s}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b64() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }
    #[test]
    fn clixml_errors_are_readable() {
        let e = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">Access is denied._x000D__x000A_</S><S S=\"Error\">At line:5 char:1_x000D__x000A_</S></Objs>";
        assert_eq!(clean_stderr(e), "Access is denied.");
        assert_eq!(clean_stderr("\nplain error\n"), "plain error");
    }
    #[test]
    fn validation() {
        assert!(validate::name("wuauserv").is_ok());
        assert!(validate::name("a; rm -rf").is_err());
        assert!(validate::name("x`whoami`").is_err());
        assert!(validate::reg_path("HKLM\\SOFTWARE\\Microsoft").is_ok());
        assert!(validate::reg_path("C:\\Windows").is_err());
        assert!(validate::guid("381b4222-f694-41f0-9685-ff5bb260df2e").is_ok());
        assert!(validate::guid("381b4222").is_err());
        assert!(validate::instance_id("PCI\\VEN_8086&DEV_A0F0\\3&11583659&0&A3").is_ok());
        assert!(validate::instance_id("x'; Remove-Item").is_err());
    }
}
