//! Append-only JSON-lines audit log of every state-changing action.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn append(dir: &Path, action: &str, args: &HashMap<String, String>, result: &Value, elevated: bool) {
    let _ = std::fs::create_dir_all(dir);
    // Never log free-form registry data values in full.
    let mut safe = args.clone();
    if let Some(d) = safe.get_mut("data") {
        if d.len() > 120 {
            d.truncate(120);
            d.push('…');
        }
    }
    let line = json!({
        "ts": now_secs(),
        "action": action,
        "args": safe,
        "ok": result.get("ok").and_then(Value::as_bool).unwrap_or(false),
        "message": result.get("message").cloned().unwrap_or(Value::Null),
        "elevated": elevated,
        "user": std::env::var("USERNAME").unwrap_or_default(),
    });
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("audit.log")) {
        let _ = writeln!(f, "{line}");
    }
}

pub fn read(dir: &Path, limit: usize) -> Vec<Value> {
    let text = std::fs::read_to_string(dir.join("audit.log")).unwrap_or_default();
    let mut v: Vec<Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    v.reverse();
    v.truncate(limit);
    v
}
