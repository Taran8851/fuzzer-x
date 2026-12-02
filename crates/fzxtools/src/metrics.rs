//! `fzxtools metrics` -- assemble metrics.json from each campaign's stats.json
//! (written by the LibAFL fuzzer) + findings summary + host spec (C2/C3).
use crate::json::q;
use crate::util::{opt, req};
use std::fs;

fn read_or_null(path: Option<String>) -> String {
    path.and_then(|p| fs::read_to_string(&p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "null".into())
}

fn host() -> String {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    let mut ram = 0u64;
    if let Ok(s) = fs::read_to_string("/proc/meminfo") {
        for l in s.lines() {
            if l.starts_with("MemTotal") {
                ram = l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) / 1024;
                break;
            }
        }
    }
    let mut model = String::new();
    if let Ok(s) = fs::read_to_string("/proc/cpuinfo") {
        for l in s.lines() {
            if l.contains("model name") {
                model = l.split(':').nth(1).unwrap_or("").trim().to_string();
                break;
            }
        }
    }
    format!("{{\"cpu\":{},\"cores\":{},\"ram_mb\":{},\"gpu\":0}}", q(&model), cores, ram)
}

pub fn run(args: &[String]) -> i32 {
    let o = req(args, "--o");
    let base = opt(args, "--baseline").map(|d| format!("{d}/stats.json"));
    let nov = opt(args, "--novel").map(|d| format!("{d}/stats.json"));
    let find = opt(args, "--findings").map(|d| format!("{d}/summary.json"));
    let m = format!(
        "{{\"hardware\":{},\"campaigns\":{{\"baseline\":{},\"novel\":{}}},\"triage\":{}}}",
        host(),
        read_or_null(base),
        read_or_null(nov),
        read_or_null(find)
    );
    fs::write(&o, &m).ok();
    println!("[metrics] -> {o}  ({})", host());
    0
}
