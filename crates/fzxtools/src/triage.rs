//! `fzxtools triage` -- turn LibAFL solution inputs into confirmed, de-duped,
//! classified, reachability-assessed findings (C6):
//!   replay on a fresh qemu-arm -> dedup by (oracle tag, faulting PC) ->
//!   minimize (built-in, no afl-tmin) -> classify CWE -> reachability split ->
//!   emit findings/<id>/{min_input.bin, repro.sh, finding.json}.
use crate::json::q;
use crate::util::{flag, opt, req};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const PRELOAD: &str = "/lib/liboracle.so";

struct Ctx {
    aqt: String,
    target: String,
    rootfs: String,
    mode: String,
    desock: bool,
    replays: std::cell::Cell<u32>,
}

struct Outcome {
    reproduced: bool,
    kind: String, // crash | hang | none
    tag: Option<String>,
    pc: Option<String>,
    signal: i32,
}

fn guest_set_env(mode: &str, desock: bool) -> String {
    let mut v = vec![format!("LD_PRELOAD={PRELOAD}"), format!("ORACLE_MODE={mode}")];
    v.push(if desock { "ORACLE_DESOCK=1".into() } else { "ORACLE_STDIN_TARGET=1".into() });
    v.join(",")
}

fn parse_oracle(err: &str) -> (Option<String>, Option<String>) {
    if let Some(i) = err.find("[ORACLE:") {
        let rest = &err[i + 8..];
        if let Some(j) = rest.find(']') {
            let tag = rest[..j].to_string();
            let line_end = rest[j..].find('\n').map(|k| j + k).unwrap_or(rest.len());
            let line = &rest[j..line_end];
            let pc = line.find("pc=0x").map(|p| {
                let s = &line[p + 5..];
                let end = s.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(s.len());
                s[..end].to_string()
            });
            return (Some(tag), pc);
        }
    }
    (None, None)
}

fn replay(c: &Ctx, data: &[u8], timeout_s: u32) -> Outcome {
    c.replays.set(c.replays.get() + 1);
    let mut child = match Command::new("timeout")
        .args(["-s", "KILL", &timeout_s.to_string(), &c.aqt, &c.target])
        .env("QEMU_LD_PREFIX", &c.rootfs)
        .env("QEMU_SET_ENV", guest_set_env(&c.mode, c.desock))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(ch) => ch,
        Err(_) => return Outcome { reproduced: false, kind: "none".into(), tag: None, pc: None, signal: 0 },
    };
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(data);
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => return Outcome { reproduced: false, kind: "none".into(), tag: None, pc: None, signal: 0 },
    };
    let err = String::from_utf8_lossy(&out.stderr);
    let (mut tag, pc) = parse_oracle(&err);
    let code = out.status.code();
    match code {
        Some(124) => Outcome { reproduced: true, kind: "hang".into(), tag: Some("DOS".into()), pc: None, signal: 0 },
        Some(c) if c > 128 => {
            let sig = c - 128;
            if tag.is_none() {
                tag = Some(format!("SIG{sig}"));
            }
            Outcome { reproduced: true, kind: "crash".into(), tag, pc, signal: sig }
        }
        _ => {
            if tag.is_some() {
                Outcome { reproduced: true, kind: "crash".into(), tag, pc, signal: 0 }
            } else {
                Outcome { reproduced: false, kind: "none".into(), tag: None, pc: None, signal: 0 }
            }
        }
    }
}

fn same_tag(c: &Ctx, data: &[u8], want: &str) -> bool {
    if c.replays.get() > 400 {
        return false; // cap total replays so minimize stays bounded
    }
    let o = replay(c, data, 2);
    o.reproduced && o.tag.as_deref() == Some(want)
}

/// Delete-chunk minimizer preserving the same oracle tag.
fn minimize(c: &Ctx, data: &[u8], tag: &str) -> Vec<u8> {
    let mut cur = data.to_vec();
    let mut chunk = (cur.len() / 2).max(1);
    while chunk >= 1 {
        let mut i = 0;
        while i < cur.len() {
            let end = (i + chunk).min(cur.len());
            let mut cand = Vec::with_capacity(cur.len() - (end - i));
            cand.extend_from_slice(&cur[..i]);
            cand.extend_from_slice(&cur[end..]);
            if !cand.is_empty() && same_tag(c, &cand, tag) {
                cur = cand;
            } else {
                i += chunk;
            }
        }
        if chunk == 1 {
            break;
        }
        chunk /= 2;
    }
    cur
}

fn cwe(tag: &str) -> (&'static str, &'static str) {
    match tag {
        "CMD_INJECTION" => ("CWE-78", "OS Command Injection"),
        "SIGSEGV" | "SIG11" => ("CWE-787", "Out-of-bounds write / memory corruption"),
        "SIGBUS" | "SIG7" => ("CWE-787", "Misaligned / out-of-bounds access"),
        "SIGABRT" | "SIG6" => ("CWE-617", "Reachable assertion / abort"),
        "DOS" => ("CWE-835", "Loop with unreachable exit (DoS)"),
        _ => ("CWE-noinfo", "unclassified"),
    }
}

fn cfg_gated(data: &[u8], mode: &str) -> bool {
    if mode != "novel" || data.len() < 2 {
        return false;
    }
    let clen = ((data[0] as usize) << 8) | data[1] as usize;
    clen > 0 && 2 + clen <= data.len() && data[2..2 + clen].iter().any(|&b| b != 0)
}

pub fn run(args: &[String]) -> i32 {
    let out = req(args, "--out");
    let findings = req(args, "--findings");
    let ctx = Ctx {
        aqt: opt(args, "--aqt").unwrap_or_else(|| "third_party/AFLplusplus/afl-qemu-trace".into()),
        target: req(args, "--target"),
        rootfs: req(args, "--rootfs"),
        mode: opt(args, "--mode").unwrap_or_else(|| "novel".into()),
        desock: flag(args, "--desock"),
        replays: std::cell::Cell::new(0),
    };
    let auth = opt(args, "--auth-label").unwrap_or_else(|| "pre-auth".into());

    // LibAFL writes objective inputs (crashes + timeouts) under <out>/crashes.
    let crdir = Path::new(&out).join("crashes");
    let mut solutions: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&crdir) {
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if p.is_file() && !name.starts_with('.') && !name.ends_with(".metadata") {
                solutions.push(p);
            }
        }
    }
    solutions.sort();
    fs::create_dir_all(&findings).ok();

    // key -> (record-json, dupes)
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut items: Vec<(String, String)> = Vec::new();
    let raw = solutions.len();

    for path in &solutions {
        let data = match fs::read(path) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let o = replay(&ctx, &data, 5);
        if !o.reproduced {
            continue;
        }
        let tag = o.tag.clone().unwrap_or_else(|| "SIG".into());
        let key = format!("{}:{}", tag, o.pc.clone().unwrap_or_else(|| "?".into()));
        if let Some(cnt) = seen.get_mut(&key) {
            *cnt += 1;
            continue;
        }
        seen.insert(key.clone(), 1);

        // id from key
        let id: String = format!("{:08x}", fnv1a(key.as_bytes()));
        let fdir = Path::new(&findings).join(&id);
        fs::create_dir_all(&fdir).ok();

        let mindata = if o.kind == "hang" { data.clone() } else { minimize(&ctx, &data, &tag) };
        let did_min = mindata.len() < data.len();
        fs::write(fdir.join("min_input.bin"), &mindata).ok();

        let (cwe_id, desc) = cwe(&tag);
        let gated = cfg_gated(&mindata, &ctx.mode);

        // repro.sh
        let se = guest_set_env(&ctx.mode, ctx.desock);
        let repro = format!(
            "#!/usr/bin/env bash\n# reproduces finding {id} ({tag} / {cwe_id})\n\
             HERE=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n\
             export QEMU_LD_PREFIX=\"{rootfs}\"\n\
             export QEMU_SET_ENV=\"{se}\"\n\
             \"{aqt}\" \"{target}\" < \"$HERE/min_input.bin\"\n\
             echo \"exit: $? (expect signal death or [ORACLE:...] above)\"\n",
            rootfs = ctx.rootfs, aqt = ctx.aqt, target = ctx.target
        );
        let rp = fdir.join("repro.sh");
        fs::write(&rp, repro).ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(m) = fs::metadata(&rp) {
                let mut p = m.permissions();
                p.set_mode(0o755);
                let _ = fs::set_permissions(&rp, p);
            }
        }

        let rec = format!(
            "{{\"id\":{},\"key\":{},\"tag\":{},\"cwe\":{},\"description\":{},\
             \"kind\":{},\"pc\":{},\"signal\":{},\"minimized\":{},\"min_bytes\":{},\
             \"reachability\":{{\"vector\":\"network (HTTP request)\",\"auth\":{},\"config_gated\":{}}},\
             \"origin\":{}}}",
            q(&id), q(&key), q(&tag), q(cwe_id), q(desc),
            q(&o.kind),
            o.pc.as_ref().map(|p| q(&format!("0x{p}"))).unwrap_or_else(|| "null".into()),
            o.signal, did_min, mindata.len(),
            q(&auth), gated,
            q(&path.to_string_lossy())
        );
        fs::write(fdir.join("finding.json"), &rec).ok();
        items.push((id, rec));
    }

    // fix up dupe counts and write finding.json + summary
    let mut items2: Vec<String> = Vec::new();
    for (id, rec) in &items {
        let full = rec.trim_end_matches('}').to_string() + &format!(",\"dupes\":{}}}", dupe_for(&seen, rec));
        fs::write(Path::new(&findings).join(id).join("finding.json"), &full).ok();
        items2.push(full);
    }

    let summary = format!(
        "{{\"total_raw\":{},\"findings\":{},\"items\":[{}]}}",
        raw, items2.len(), items2.join(",")
    );
    fs::write(Path::new(&findings).join("summary.json"), &summary).ok();

    println!("[triage] raw={raw} solutions -> {} unique findings", items2.len());
    for rec in &items2 {
        println!("  {}", short_line(rec));
    }
    0
}

// the record carries "key":"TAG:pc"; count how many solutions mapped to it
fn dupe_for(seen: &BTreeMap<String, u32>, rec: &str) -> u32 {
    if let Some(k) = extract(rec, "\"key\":\"") {
        return *seen.get(&k).unwrap_or(&1);
    }
    1
}
fn extract(rec: &str, pat: &str) -> Option<String> {
    let i = rec.find(pat)? + pat.len();
    let rest = &rec[i..];
    let j = rest.find('"')?;
    Some(rest[..j].to_string())
}
fn short_line(rec: &str) -> String {
    let id = extract(rec, "\"id\":\"").unwrap_or_default();
    let tag = extract(rec, "\"tag\":\"").unwrap_or_default();
    let cwe = extract(rec, "\"cwe\":\"").unwrap_or_default();
    format!("{id}  {tag:<13} {cwe}")
}
fn fnv1a(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &x in b {
        h ^= x as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}
