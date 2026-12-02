//! `fzxtools metrics` -- assemble Section 4 & C2/C3 `metrics.json` from campaign
//! `stats.json`, optional stock AFL++ `afl_stats.json`, `findings/summary.json`,
//! and host hardware specifications for organizer throughput normalization.

use crate::json::q;
use crate::util::{opt, req};
use std::fs;

fn read_or_null(path: Option<String>) -> String {
    path.and_then(|p| fs::read_to_string(&p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "null".into())
}

/// Extract a raw JSON scalar/array token following `"key":` from compact JSON.
fn json_field(doc: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let start = doc.find(&pat)? + pat.len();
    let rest = doc[start..].trim_start();
    if rest.starts_with('[') {
        let end = rest.find(']')? + 1;
        Some(rest[..end].to_string())
    } else if rest.starts_with('"') {
        let mut i = 1;
        let bytes = rest.as_bytes();
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return Some(rest[..=i].to_string());
            }
            i += 1;
        }
        None
    } else {
        let end = rest
            .find(|c: char| matches!(c, ',' | '}' | ']' | ' ' | '\n' | '\r'))
            .unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

fn host_spec() -> String {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    let mut ram_mb = 0u64;
    if let Ok(s) = fs::read_to_string("/proc/meminfo") {
        for l in s.lines() {
            if l.starts_with("MemTotal") {
                ram_mb = l
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    / 1024;
                break;
            }
        }
    }
    let ram_gb = (ram_mb as f64) / 1024.0;
    let mut model = String::new();
    if let Ok(s) = fs::read_to_string("/proc/cpuinfo") {
        for l in s.lines() {
            if l.contains("model name") {
                model = l.split(':').nth(1).unwrap_or("").trim().to_string();
                break;
            }
        }
    }
    format!(
        "{{\"cpu\":{},\"cores\":{},\"ram_gb\":{:.1},\"ram_mb\":{},\"gpu\":0}}",
        q(&model),
        cores,
        ram_gb,
        ram_mb
    )
}

pub fn run(args: &[String]) -> i32 {
    let o = req(args, "--o");
    let mode = opt(args, "--mode").unwrap_or_else(|| "novel".into());
    let arch = opt(args, "--arch").unwrap_or_else(|| "armv7".into());
    let base_p = opt(args, "--baseline").map(|d| format!("{d}/stats.json"));
    let nov_p = opt(args, "--novel").map(|d| format!("{d}/stats.json"));
    let afl_p = opt(args, "--afl").map(|d| format!("{d}/afl_stats.json"));
    let find_p = opt(args, "--findings").map(|d| format!("{d}/summary.json"));

    let base_raw = read_or_null(base_p);
    let nov_raw = read_or_null(nov_p);
    let afl_raw = read_or_null(afl_p);
    let find_raw = read_or_null(find_p);

    // Primary campaign stats for top-level Section 4 contract fields
    let primary = if mode == "baseline" && base_raw != "null" {
        &base_raw
    } else if nov_raw != "null" {
        &nov_raw
    } else {
        &base_raw
    };

    let eps = json_field(primary, "execs_per_sec").unwrap_or_else(|| "0.0".into());
    let total_execs = json_field(primary, "execs_done").unwrap_or_else(|| "0".into());
    let edges = json_field(primary, "edges_covered").unwrap_or_else(|| "0".into());
    let peak_ram = json_field(primary, "peak_ram_mb").unwrap_or_else(|| "0.0".into());
    let ttff = json_field(primary, "time_to_first_finding_sec").unwrap_or_else(|| "null".into());
    let findings_count = json_field(&find_raw, "findings").unwrap_or_else(|| "0".into());
    let bug_classes =
        json_field(&find_raw, "bug_classes_found").unwrap_or_else(|| "[]".into());
    let hw = host_spec();

    let m = format!(
        "{{\"mode\":{},\"target_arch\":{},\"execs_per_sec\":{},\"total_execs\":{},\
         \"edges_covered\":{},\"peak_ram_mb\":{},\"time_to_first_finding_sec\":{},\
         \"findings_count\":{},\"bug_classes_found\":{},\"llm_used\":\"none\",\
         \"hardware\":{},\"campaigns\":{{\"baseline\":{},\"novel\":{},\"afl_sota\":{}}},\
         \"triage\":{}}}",
        q(&mode),
        q(&arch),
        eps,
        total_execs,
        edges,
        peak_ram,
        ttff,
        findings_count,
        bug_classes,
        hw,
        base_raw,
        nov_raw,
        afl_raw,
        find_raw
    );
    fs::write(&o, &m).ok();
    println!("[metrics] -> {o}  (edges={edges} eps={eps} findings={findings_count})");
    0
}
