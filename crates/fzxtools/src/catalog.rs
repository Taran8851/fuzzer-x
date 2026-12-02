//! `fzxtools catalog` -- offline attack-surface cataloging (PS Section 4).
//! Walks an extracted firmware rootfs, inspects ELF binaries under bin/sbin/usr,
//! ranks candidate network-facing and config-coupled services, and writes
//! `attack_surface.json`. Zero external dependencies (std-only, C4).

use crate::json::q;
use crate::util::{opt, req, walk};
use std::fs;
use std::path::Path;

const NET_SYMS: &[&str] = &[
    "socket", "bind", "listen", "accept", "accept4", "recv", "recvfrom",
];
const CFG_SYMS: &[&str] = &[
    "nvram_get", "bcm_nvram_get", "GetValue", "envram_get_value", "libnvram", "libCfm",
];
const SINK_SYMS: &[&str] = &["system", "popen", "execve", "doSystemCmd"];

struct Candidate {
    rel_path: String,
    size_bytes: u64,
    arch: String,
    dynamic: bool,
    score: u32,
    net_hits: Vec<String>,
    cfg_hits: Vec<String>,
    sink_hits: Vec<String>,
}

fn u16e(b: &[u8], off: usize, le: bool) -> u16 {
    if off + 2 > b.len() {
        return 0;
    }
    if le {
        u16::from_le_bytes([b[off], b[off + 1]])
    } else {
        u16::from_be_bytes([b[off], b[off + 1]])
    }
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn arch_name(e_machine: u16, ei_class: u8, le: bool) -> String {
    let end = if le { "le" } else { "be" };
    match e_machine {
        0x28 => format!("armv7-{end}"),
        0xb7 => format!("aarch64-{end}"),
        0x08 => format!("mips{}-{end}", if ei_class == 2 { "64" } else { "32" }),
        0x03 => "x86".into(),
        0x3e => "x86_64".into(),
        0x14 => format!("ppc32-{end}"),
        other => format!("machine_0x{other:x}"),
    }
}

pub fn run(args: &[String]) -> i32 {
    let rootfs = req(args, "--rootfs");
    let out = opt(args, "--o").unwrap_or_else(|| "attack_surface.json".to_string());
    let root = Path::new(&rootfs);

    let mut files = Vec::new();
    for sub in ["bin", "sbin", "usr/bin", "usr/sbin"] {
        let p = root.join(sub);
        if p.is_dir() {
            walk(&p, &mut files);
        }
    }
    files.sort();

    let mut cands: Vec<Candidate> = Vec::new();
    for f in files {
        // Skip symlinks (e.g. busybox applets) to avoid duplicate counting
        if let Ok(md) = fs::symlink_metadata(&f) {
            if md.file_type().is_symlink() || !md.is_file() {
                continue;
            }
        }
        let data = match fs::read(&f) {
            Ok(d) => d,
            Err(_) => continue,
        };
        if data.len() < 52 || &data[0..4] != b"\x7fELF" {
            continue;
        }
        let ei_class = data[4];
        let le = data[5] == 1;
        let e_type = u16e(&data, 16, le);
        let e_machine = u16e(&data, 18, le);
        // Only executables / PIEs (ET_EXEC=2, ET_DYN=3)
        if e_type != 2 && e_type != 3 {
            continue;
        }
        let dynamic = contains_bytes(&data, b"/lib/ld-");

        let mut net_hits = Vec::new();
        for &s in NET_SYMS {
            if contains_bytes(&data, s.as_bytes()) {
                net_hits.push(s.to_string());
            }
        }
        let mut cfg_hits = Vec::new();
        for &s in CFG_SYMS {
            if contains_bytes(&data, s.as_bytes()) {
                cfg_hits.push(s.to_string());
            }
        }
        let mut sink_hits = Vec::new();
        for &s in SINK_SYMS {
            if contains_bytes(&data, s.as_bytes()) {
                sink_hits.push(s.to_string());
            }
        }

        // Prioritize network-facing + config-coupled binaries with command sinks
        if net_hits.is_empty() && cfg_hits.is_empty() {
            continue;
        }
        let mut score = (net_hits.len() as u32) * 3
            + (cfg_hits.len() as u32) * 4
            + (sink_hits.len() as u32) * 5;
        if dynamic {
            score += 3;
        }
        if contains_bytes(&data, b"/goform/") || contains_bytes(&data, b"HTTP/1.") {
            score += 10;
        }

        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .into_owned();
        cands.push(Candidate {
            rel_path: rel,
            size_bytes: data.len() as u64,
            arch: arch_name(e_machine, ei_class, le),
            dynamic,
            score,
            net_hits,
            cfg_hits,
            sink_hits,
        });
    }

    cands.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(b.size_bytes.cmp(&a.size_bytes))
            .then(a.rel_path.cmp(&b.rel_path))
    });

    let items_json = cands
        .iter()
        .map(|c| {
            let nj = c.net_hits.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
            let cj = c.cfg_hits.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
            let sj = c.sink_hits.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
            format!(
                "{{\"path\":{},\"size_bytes\":{},\"arch\":{},\"dynamic\":{},\"score\":{},\
                 \"net_symbols\":[{}],\"config_symbols\":[{}],\"sink_symbols\":[{}]}}",
                q(&c.rel_path),
                c.size_bytes,
                q(&c.arch),
                c.dynamic,
                c.score,
                nj,
                cj,
                sj
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    let json = format!(
        "{{\"rootfs\":{},\"candidates_count\":{},\"candidates\":[{}]}}",
        q(&rootfs),
        cands.len(),
        items_json
    );
    if let Err(e) = fs::write(&out, &json) {
        eprintln!("[catalog] cannot write {out}: {e}");
        return 2;
    }

    println!(
        "[catalog] {} candidate attack-surface binaries in {} -> {}",
        cands.len(),
        rootfs,
        out
    );
    for c in cands.iter().take(10) {
        println!(
            "  score={:<3} {:<24} {:>7}B  arch={:<9} net={} cfg={} sinks={}",
            c.score,
            c.rel_path,
            c.size_bytes,
            c.arch,
            c.net_hits.len(),
            c.cfg_hits.len(),
            c.sink_hits.len()
        );
    }
    0
}
