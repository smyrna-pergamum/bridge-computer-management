//! Storage Analyzer: native, read-only directory walker with a time budget.
//! Reparse points (junctions/symlinks) are never followed.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Walk {
    deadline: Instant,
    files: u64,
    dirs: u64,
    errors: u64,
    truncated: bool,
    largest: Vec<(u64, PathBuf, u64)>, // size, path, modified
    ext: HashMap<String, (u64, u64)>,  // ext -> (bytes, count)
}

fn is_reparse(md: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if md.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    md.file_type().is_symlink()
}

impl Walk {
    fn size(&mut self, p: &Path) -> (u64, u64) {
        let mut total = 0u64;
        let mut count = 0u64;
        let rd = match fs::read_dir(p) {
            Ok(r) => r,
            Err(_) => {
                self.errors += 1;
                return (0, 0);
            }
        };
        self.dirs += 1;
        for e in rd.flatten() {
            if Instant::now() > self.deadline {
                self.truncated = true;
                break;
            }
            let md = match fs::symlink_metadata(e.path()) {
                Ok(m) => m,
                Err(_) => {
                    self.errors += 1;
                    continue;
                }
            };
            if is_reparse(&md) {
                continue;
            }
            if md.is_dir() {
                let (s, c) = self.size(&e.path());
                total += s;
                count += c;
            } else {
                let len = md.len();
                total += len;
                count += 1;
                self.files += 1;
                self.note_file(e.path(), len, &md);
            }
        }
        (total, count)
    }

    fn note_file(&mut self, path: PathBuf, len: u64, md: &fs::Metadata) {
        let ext = path.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_else(|| "(none)".into());
        let e = self.ext.entry(ext).or_insert((0, 0));
        e.0 += len;
        e.1 += 1;
        if self.largest.len() < 60 || len > self.largest.last().map(|x| x.0).unwrap_or(0) {
            let modified = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            self.largest.push((len, path, modified));
            self.largest.sort_by(|a, b| b.0.cmp(&a.0));
            self.largest.truncate(60);
        }
    }
}

pub fn scan(root: &str, budget_secs: u64) -> Result<Value, String> {
    let root_path = PathBuf::from(root);
    let md = fs::metadata(&root_path).map_err(|e| format!("Cannot open {root}: {e}"))?;
    if !md.is_dir() {
        return Err("Path is not a folder".into());
    }
    let start = Instant::now();
    let mut w = Walk {
        deadline: start + Duration::from_secs(budget_secs.clamp(3, 300)),
        files: 0,
        dirs: 0,
        errors: 0,
        truncated: false,
        largest: vec![],
        ext: HashMap::new(),
    };
    let mut children = vec![];
    for e in fs::read_dir(&root_path).map_err(|e| e.to_string())?.flatten() {
        let Ok(md) = fs::symlink_metadata(e.path()) else { w.errors += 1; continue };
        let name = e.file_name().to_string_lossy().to_string();
        if is_reparse(&md) {
            children.push(json!({ "name": name, "path": e.path().display().to_string(), "dir": true, "size": 0, "items": 0, "link": true }));
            continue;
        }
        if md.is_dir() {
            let (s, c) = w.size(&e.path());
            children.push(json!({ "name": name, "path": e.path().display().to_string(), "dir": true, "size": s, "items": c }));
        } else {
            w.files += 1;
            w.note_file(e.path(), md.len(), &md);
            children.push(json!({ "name": name, "path": e.path().display().to_string(), "dir": false, "size": md.len(), "items": 1 }));
        }
    }
    children.sort_by(|a, b| b["size"].as_u64().cmp(&a["size"].as_u64()));
    let total: u64 = children.iter().filter_map(|c| c["size"].as_u64()).sum();
    let mut ext: Vec<_> = w.ext.iter().map(|(k, v)| json!({ "ext": k, "size": v.0, "count": v.1 })).collect();
    ext.sort_by(|a, b| b["size"].as_u64().cmp(&a["size"].as_u64()));
    ext.truncate(16);
    Ok(json!({
        "root": root, "total": total, "files": w.files, "dirs": w.dirs, "errors": w.errors, "truncated": w.truncated,
        "elapsedMs": start.elapsed().as_millis() as u64, "children": children,
        "largest": w.largest.iter().map(|(s, p, m)| json!({ "size": s, "path": p.display().to_string(), "modified": m })).collect::<Vec<_>>(),
        "extensions": ext,
    }))
}

/// Well-known cleanup candidates with their current size (read-only).
pub fn cleanup_candidates() -> Value {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let local = env("LOCALAPPDATA");
    let win = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    let profile = env("USERPROFILE");
    let items = [
        ("User temporary files", env("TEMP"), "storage.clean_temp"),
        ("Windows temporary files", format!("{win}\\Temp"), ""),
        ("Windows Update download cache", format!("{win}\\SoftwareDistribution\\Download"), ""),
        ("Delivery Optimization cache", format!("{win}\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization"), ""),
        ("Crash dumps", format!("{local}\\CrashDumps"), ""),
        ("Windows Error Reporting", format!("{local}\\Microsoft\\Windows\\WER"), ""),
        ("Edge cache", format!("{local}\\Microsoft\\Edge\\User Data\\Default\\Cache"), ""),
        ("Chrome cache", format!("{local}\\Google\\Chrome\\User Data\\Default\\Cache"), ""),
        ("Thumbnail cache", format!("{local}\\Microsoft\\Windows\\Explorer"), ""),
        ("Downloads folder", format!("{profile}\\Downloads"), ""),
    ];
    let mut out = vec![];
    for (label, path, action) in items {
        if path.is_empty() || !Path::new(&path).exists() {
            continue;
        }
        let mut w = Walk { deadline: Instant::now() + Duration::from_secs(4), files: 0, dirs: 0, errors: 0, truncated: false, largest: vec![], ext: HashMap::new() };
        let (size, count) = w.size(Path::new(&path));
        out.push(json!({ "label": label, "path": path, "size": size, "files": count, "partial": w.truncated, "action": action }));
    }
    Value::Array(out)
}
