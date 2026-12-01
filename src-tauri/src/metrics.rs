//! Live telemetry (CPU, memory, network, processes) via sysinfo — no PowerShell,
//! cheap enough to poll every second or two.

use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Instant;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System};

pub struct Live {
    sys: System,
    nets: Networks,
    last: Instant,
}

pub struct LiveState(pub Mutex<Live>);

impl LiveState {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        LiveState(Mutex::new(Live { sys, nets: Networks::new_with_refreshed_list(), last: Instant::now() }))
    }
}

pub fn sample(state: &LiveState, top: usize) -> Value {
    let mut g = state.0.lock().unwrap();
    let elapsed = g.last.elapsed().as_secs_f64().max(0.2);
    g.last = Instant::now();
    g.sys.refresh_cpu_all();
    g.sys.refresh_memory();
    g.sys.refresh_processes(ProcessesToUpdate::All, true);
    g.nets.refresh(true);

    let cores: Vec<f32> = g.sys.cpus().iter().map(|c| c.cpu_usage()).collect();
    let freq = g.sys.cpus().first().map(|c| c.frequency()).unwrap_or(0);
    let (mut rx, mut tx) = (0u64, 0u64);
    let ifaces: Vec<Value> = g
        .nets
        .iter()
        .map(|(name, d)| {
            rx += d.received();
            tx += d.transmitted();
            json!({ "name": name, "rx": d.received() as f64 / elapsed, "tx": d.transmitted() as f64 / elapsed,
                    "totalRx": d.total_received(), "totalTx": d.total_transmitted() })
        })
        .collect();

    let ncpu = cores.len().max(1) as f32;
    let mut procs: Vec<_> = g.sys.processes().values().collect();
    let count = procs.len();
    procs.sort_by(|a, b| b.cpu_usage().partial_cmp(&a.cpu_usage()).unwrap_or(std::cmp::Ordering::Equal));
    let list: Vec<Value> = procs
        .iter()
        .take(top)
        .map(|p| {
            let du = p.disk_usage();
            json!({
                "name": p.name().to_string_lossy(), "pid": p.pid().as_u32(),
                "cpu": p.cpu_usage() / ncpu, "memory": p.memory(),
                "read": du.read_bytes as f64 / elapsed, "write": du.written_bytes as f64 / elapsed,
                "status": p.status().to_string(), "exe": p.exe().map(|e| e.display().to_string()),
                "parent": p.parent().map(|x| x.as_u32()), "start": p.start_time(),
            })
        })
        .collect();

    json!({
        "cpu": g.sys.global_cpu_usage(), "cores": cores, "frequency": freq,
        "memTotal": g.sys.total_memory(), "memUsed": g.sys.used_memory(), "memAvailable": g.sys.available_memory(),
        "swapTotal": g.sys.total_swap(), "swapUsed": g.sys.used_swap(),
        "rx": rx as f64 / elapsed, "tx": tx as f64 / elapsed, "interfaces": ifaces,
        "processCount": count, "processes": list,
        "uptime": System::uptime(), "bootTime": System::boot_time(),
        "hostname": System::host_name(), "osVersion": System::long_os_version(), "kernel": System::kernel_version(),
    })
}

pub fn volumes() -> Value {
    let disks = Disks::new_with_refreshed_list();
    Value::Array(
        disks
            .iter()
            .map(|d| json!({
                "mount": d.mount_point().display().to_string(), "name": d.name().to_string_lossy(),
                "fs": d.file_system().to_string_lossy(), "total": d.total_space(), "free": d.available_space(),
                "removable": d.is_removable(), "kind": format!("{:?}", d.kind()),
            }))
            .collect(),
    )
}
