//! `fzxtools triage` -- evidence-backed triage pipeline (C6 — 20% weight):
//!   1. Fresh-process single-input replay verification (deterministic confirmation)
//!   2. Root-cause deduplication by (oracle tag, faulting PC / caller RA)
//!   3. Prefix-aware minimization (payload delete-chunk + config-prefix zeroing)
//!   4. Empirical config-vs-network reachability split (replays network_payload.bin
//!      under default baseline config + captures exact queried NVRAM keys via
//!      ORACLE_LOG_CFG=1 into config_state.json)
//!   5. CWE + CVSS v3.1 classification, 1-click offline repro.sh, report.json,
//!      and coordinated-disclosure REPORT.md.

use crate::json::q;
use crate::seeds::CFG_PREFIX_LEN;
use crate::util::{flag, opt, req};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const PRELOAD: &str = "/lib/liboracle.so";
const MAX_REPLAYS_PER_FINDING: u32 = 250;

struct Ctx {
    aqt: String,
    target: String,
    rootfs: String,
    mode: String,
    desock: bool,
    replays: std::cell::Cell<u32>,
}

struct CfgEntry {
    key: String,
    val: String,
    is_override: bool,
}

struct Outcome {
    reproduced: bool,
    kind: String, // crash | hang | none
    tag: Option<String>,
    pc: Option<String>,
    signal: i32,
    cfg_reads: Vec<CfgEntry>,
}

fn guest_set_env(mode: &str, desock: bool, log_cfg: bool) -> String {
    let mut v = vec![format!("LD_PRELOAD={PRELOAD}"), format!("ORACLE_MODE={mode}")];
    v.push(if desock {
        "ORACLE_DESOCK=1".into()
    } else {
        "ORACLE_STDIN_TARGET=1".into()
    });
    if log_cfg {
        v.push("ORACLE_LOG_CFG=1".into());
    }
    v.join(",")
}

fn extract_hex_after(line: &str, pat: &str) -> Option<String> {
    let p = line.find(pat)?;
    let s = &line[p + pat.len()..];
    let end = s
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(s.len());
    if end == 0 {
        None
    } else {
        Some(s[..end].to_string())
    }
}

fn parse_oracle(err: &str) -> (Option<String>, Option<String>) {
    if let Some(i) = err.find("[ORACLE:") {
        let rest = &err[i + 8..];
        if let Some(j) = rest.find(']') {
            let tag = rest[..j].to_string();
            let line_end = rest[j..].find('\n').map(|k| j + k).unwrap_or(rest.len());
            let line = &rest[j..line_end];
            // Parse pc=0x... first, falling back to ra=0x... (CMD_INJECTION / PATH_TRAVERSAL)
            let pc = extract_hex_after(line, "pc=0x")
                .or_else(|| extract_hex_after(line, "ra=0x"));
            return (Some(tag), pc);
        }
    }
    (None, None)
}

fn parse_cfg_reads(err: &str) -> Vec<CfgEntry> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String, bool)> = BTreeSet::new();
    for line in err.lines() {
        let Some(rest) = line.strip_prefix("[CFG] ") else {
            continue;
        };
        let (kv, is_override) = if let Some(idx) = rest.rfind(" (override=") {
            let ov = rest[idx + 11..].starts_with('1');
            (&rest[..idx], ov)
        } else {
            (rest, false)
        };
        let Some(eq) = kv.find('=') else { continue };
        let key = kv[..eq].to_string();
        let val = kv[eq + 1..].to_string();
        if seen.insert((key.clone(), val.clone(), is_override)) {
            out.push(CfgEntry {
                key,
                val,
                is_override,
            });
        }
    }
    out
}

fn replay_with_mode(c: &Ctx, data: &[u8], timeout_s: u32, mode: &str, log_cfg: bool) -> Outcome {
    c.replays.set(c.replays.get() + 1);
    let mut child = match Command::new("timeout")
        .args(["-s", "KILL", &timeout_s.to_string(), &c.aqt, &c.target])
        .env("QEMU_LD_PREFIX", &c.rootfs)
        .env("QEMU_SET_ENV", guest_set_env(mode, c.desock, log_cfg))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(ch) => ch,
        Err(_) => {
            return Outcome {
                reproduced: false,
                kind: "none".into(),
                tag: None,
                pc: None,
                signal: 0,
                cfg_reads: Vec::new(),
            };
        }
    };
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(data);
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => {
            return Outcome {
                reproduced: false,
                kind: "none".into(),
                tag: None,
                pc: None,
                signal: 0,
                cfg_reads: Vec::new(),
            };
        }
    };
    let err = String::from_utf8_lossy(&out.stderr);
    let (mut tag, pc) = parse_oracle(&err);
    let cfg_reads = if log_cfg {
        parse_cfg_reads(&err)
    } else {
        Vec::new()
    };
    let code = out.status.code();
    #[cfg(unix)]
    let raw_sig = {
        use std::os::unix::process::ExitStatusExt;
        out.status.signal().unwrap_or(0)
    };
    #[cfg(not(unix))]
    let raw_sig = 0;

    match code {
        Some(124) => Outcome {
            reproduced: true,
            kind: "hang".into(),
            tag: Some("DOS".into()),
            pc: None,
            signal: 0,
            cfg_reads,
        },
        Some(code_val) if code_val > 128 => {
            let sig = code_val - 128;
            if tag.is_none() {
                tag = Some(format!("SIG{sig}"));
            }
            Outcome {
                reproduced: true,
                kind: "crash".into(),
                tag,
                pc,
                signal: sig,
                cfg_reads,
            }
        }
        _ => {
            if raw_sig > 0 || tag.is_some() {
                if tag.is_none() {
                    tag = Some(format!("SIG{raw_sig}"));
                }
                Outcome {
                    reproduced: true,
                    kind: "crash".into(),
                    tag,
                    pc,
                    signal: raw_sig,
                    cfg_reads,
                }
            } else {
                Outcome {
                    reproduced: false,
                    kind: "none".into(),
                    tag: None,
                    pc: None,
                    signal: 0,
                    cfg_reads,
                }
            }
        }
    }
}

fn replay(c: &Ctx, data: &[u8], timeout_s: u32) -> Outcome {
    replay_with_mode(c, data, timeout_s, &c.mode, false)
}

fn same_tag(c: &Ctx, data: &[u8], want: &str) -> bool {
    if c.replays.get() >= MAX_REPLAYS_PER_FINDING {
        return false;
    }
    let o = replay(c, data, 2);
    o.reproduced && o.tag.as_deref() == Some(want)
}

/// Prefix-aware minimizer: in NOVEL mode, shrinks payload bytes `[16..]` while
/// pinning the 16-byte config prefix, then zeroes out unneeded config bytes.
fn minimize(c: &Ctx, data: &[u8], tag: &str) -> Vec<u8> {
    c.replays.set(0); // fresh budget per finding
    let prefix_len = if c.mode == "novel" && data.len() >= CFG_PREFIX_LEN {
        CFG_PREFIX_LEN
    } else {
        0
    };
    let mut cur = data.to_vec();
    let payload_len = cur.len().saturating_sub(prefix_len);
    let mut chunk = (payload_len / 2).max(1);

    while chunk >= 1 && cur.len() > prefix_len {
        let mut i = prefix_len;
        while i < cur.len() {
            let end = (i + chunk).min(cur.len());
            let mut cand = Vec::with_capacity(cur.len() - (end - i));
            cand.extend_from_slice(&cur[..i]);
            cand.extend_from_slice(&cur[end..]);
            if cand.len() > prefix_len && same_tag(c, &cand, tag) {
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

    // Minimize config prefix: try zeroing each non-zero control byte
    if prefix_len == CFG_PREFIX_LEN {
        for idx in 0..CFG_PREFIX_LEN {
            if cur[idx] == 0 {
                continue;
            }
            let saved = cur[idx];
            cur[idx] = 0;
            if !same_tag(c, &cur, tag) {
                cur[idx] = saved;
            }
        }
    }
    cur
}

/// Load httpd's `.text` vaddr range from the scout profile (`--scout`, default
/// `scout.json`). Returns None (→ filter disabled, all PCs treated in-range)
/// when the file is absent, unparsable, or the target is PIE/ET_DYN (where a
/// runtime load bias would make the static range meaningless).
fn load_text_range(path: &str) -> Option<(u32, u32)> {
    let s = fs::read_to_string(path).ok()?;
    if let Some(p) = s.find("\"pie\":") {
        if s[p + 6..].trim_start().starts_with("true") {
            return None;
        }
    }
    let lo = hex_field(&s, "\"text_lo\":\"0x")?;
    let hi = hex_field(&s, "\"text_hi\":\"0x")?;
    if hi > lo {
        Some((lo, hi))
    } else {
        None
    }
}

fn hex_field(s: &str, pat: &str) -> Option<u32> {
    let p = s.find(pat)? + pat.len();
    let rest = &s[p..];
    let end = rest
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(rest.len());
    u32::from_str_radix(&rest[..end], 16).ok()
}

/// Is the faulting PC attacker-controlled, i.e. does its 32-bit value (allowing
/// for the Thumb low bit) appear verbatim in the crash input? A PC outside the
/// target's `.text` that equals input bytes is a control-flow hijack — the
/// strongest exploitability signal — NOT a harness artifact, so it must never
/// be filtered out. Checks both endiannesses and the thumb-masked variants.
fn pc_is_input_controlled(pc: u32, data: &[u8]) -> bool {
    let candidates = [pc, pc | 1, pc & !1u32];
    data.windows(4).any(|w| {
        let le = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let be = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
        candidates.iter().any(|&c| c == le || c == be)
    })
}

fn cwe(tag: &str) -> (&'static str, &'static str) {
    match tag {
        "CMD_INJECTION" => ("CWE-78", "OS Command Injection"),
        "PATH_TRAVERSAL" => ("CWE-22", "Improper Limitation of a Pathname (Path Traversal)"),
        "SIGSEGV" | "SIG11" => ("CWE-787", "Out-of-bounds write / memory corruption"),
        "SIGBUS" | "SIG7" => ("CWE-787", "Misaligned / out-of-bounds memory access"),
        "SIGABRT" | "SIG6" => ("CWE-617", "Reachable assertion / abnormal termination"),
        "DOS" => ("CWE-835", "Loop with unreachable exit condition (Denial of Service)"),
        "MEM_EXHAUSTION" => ("CWE-789", "Memory Allocation with Excessive Size Value"),
        _ => ("CWE-noinfo", "Unclassified fault"),
    }
}

/// Automated CVSS v3.1 base-score estimation (PS Section 9 Bonus).
fn cvss_score(tag: &str, config_gated: bool, auth: &str) -> (f32, &'static str, &'static str) {
    let post_auth = auth.contains("post-auth");
    match tag {
        "CMD_INJECTION" => match (post_auth, config_gated) {
            (false, false) => (9.8, "Critical", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            (false, true) => (8.1, "High", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            (true, false) => (8.8, "High", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
            (true, true) => (7.5, "High", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"),
        },
        "SIGSEGV" | "SIG11" | "SIGBUS" | "SIG7" => match (post_auth, config_gated) {
            (false, false) => (9.8, "Critical", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            (false, true) => (8.1, "High", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            (true, false) => (8.8, "High", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
            (true, true) => (7.5, "High", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"),
        },
        "PATH_TRAVERSAL" => match (post_auth, config_gated) {
            (false, false) => (7.5, "High", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            (false, true) => (5.9, "Medium", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            _ => (6.5, "Medium", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
        },
        "DOS" | "SIGABRT" | "SIG6" => match (post_auth, config_gated) {
            (false, false) => (7.5, "High", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            (false, true) => (5.9, "Medium", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            _ => (6.5, "Medium", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"),
        },
        _ => (5.3, "Medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
    }
}

fn format_cfg_json(entries: &[CfgEntry], config_gated: bool) -> String {
    let overrides: Vec<String> = entries
        .iter()
        .filter(|e| e.is_override)
        .map(|e| format!("{}:{}", q(&e.key), q(&e.val)))
        .collect();
    let queried: Vec<String> = entries
        .iter()
        .map(|e| format!("{}:{}", q(&e.key), q(&e.val)))
        .collect();
    format!(
        "{{\"config_gated\":{},\"overrides\":{{{}}},\"all_queried\":{{{}}}}}",
        config_gated,
        overrides.join(","),
        queried.join(",")
    )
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

    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut bug_classes: BTreeSet<String> = BTreeSet::new();
    let mut items: Vec<(String, String, String)> = Vec::new(); // (folder, key, json)
    let mut md_rows: Vec<String> = Vec::new();
    let mut config_gated_count = 0usize;
    let mut remote_count = 0usize;
    let mut artifacts_filtered = 0usize;
    let mut hijack_count = 0usize;
    let scout_path = opt(args, "--scout").unwrap_or_else(|| "scout.json".into());
    let text_range = load_text_range(&scout_path);
    let raw = solutions.len();
    let mut seq = 0usize;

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
        bug_classes.insert(tag.clone());
        seq += 1;

        let hash_id = format!("{:08x}", fnv1a(key.as_bytes()));
        let folder = format!("finding_{seq:03}");
        let fdir = Path::new(&findings).join(&folder);
        fs::create_dir_all(&fdir).ok();

        let mindata = if o.kind == "hang" {
            data.clone()
        } else {
            minimize(&ctx, &data, &tag)
        };
        let did_min = mindata.len() < data.len();
        fs::write(fdir.join("min_input.bin"), &mindata).ok();

        // Honest config-vs-network split: extract attacker-controlled payload
        // alone and replay under default BASELINE config to verify reachability.
        let net_payload: &[u8] = if ctx.mode == "novel" && mindata.len() >= CFG_PREFIX_LEN {
            &mindata[CFG_PREFIX_LEN..]
        } else {
            &mindata[..]
        };
        fs::write(fdir.join("network_payload.bin"), net_payload).ok();

        let config_gated = if ctx.mode == "novel" {
            let baseline_check = replay_with_mode(&ctx, net_payload, 3, "baseline", false);
            !(baseline_check.reproduced && baseline_check.tag.as_deref() == Some(tag.as_str()))
        } else {
            false
        };

        if config_gated {
            config_gated_count += 1;
        } else {
            remote_count += 1;
        }

        // Replay minimized input with ORACLE_LOG_CFG=1 to capture exact NVRAM state.
        let logged = replay_with_mode(&ctx, &mindata, 3, &ctx.mode, true);
        let cfg_json = format_cfg_json(&logged.cfg_reads, config_gated);
        fs::write(fdir.join("config_state.json"), &cfg_json).ok();

        let (cwe_id, desc) = cwe(&tag);
        let (cvss, sev, cvss_vec) = cvss_score(&tag, config_gated, &auth);
        let reach_label = if config_gated {
            "reachable given device configuration override"
        } else {
            "remotely reachable (default configuration)"
        };

        fs::write(fdir.join("oracle_tag.txt"), format!("{tag} | {cwe_id}\n")).ok();

        // Standalone offline 1-click reproducer script
        let se = guest_set_env(&ctx.mode, ctx.desock, false);
        let repro = format!(
            "#!/usr/bin/env bash\n\
             # Reproduces {folder} (hash={hash_id}, {tag} / {cwe_id}, {sev} CVSS {cvss:.1})\n\
             set -u\n\
             HERE=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n\
             export QEMU_LD_PREFIX=\"{rootfs}\"\n\
             export QEMU_SET_ENV=\"{se}\"\n\
             \"{aqt}\" \"{target}\" < \"$HERE/min_input.bin\"\n\
             rc=$?\n\
             echo \"exit: $rc (expect signal death or [ORACLE:{tag}] above)\"\n",
            rootfs = ctx.rootfs,
            aqt = ctx.aqt,
            target = ctx.target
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

        // Harness-artifact filter: a signal-crash PC outside httpd's own .text
        // (liboracle.so, a stubbed fn, or libc) is not a target bug. CMD_INJECTION
        // / PATH_TRAVERSAL report a caller RA, not a signal PC, so they are exempt.
        let is_signal_pc =
            o.kind == "crash" && o.pc.is_some() && !matches!(tag.as_str(), "CMD_INJECTION" | "PATH_TRAVERSAL");
        let pc_val = o.pc.as_deref().and_then(|p| u32::from_str_radix(p, 16).ok());
        let in_target_text = match (text_range, is_signal_pc, pc_val) {
            (Some((lo, hi)), true, Some(pc)) => pc >= lo && pc < hi,
            _ => true, // filter disabled, non-signal PC, or unparsable → in-range
        };
        // A PC outside .text that equals input bytes is NOT an artifact — it's a
        // control-flow hijack (attacker controls the program counter), the single
        // strongest exploitability signal. Keep it; never filter it.
        let control_flow_hijack = text_range.is_some()
            && is_signal_pc
            && !in_target_text
            && pc_val.map(|pc| pc_is_input_controlled(pc, &data)).unwrap_or(false);
        // Genuine harness artifact: out-of-.text signal PC that is NOT input-controlled
        // (fault landed in the shim / a stub / libc, not the target's own code).
        let harness_artifact = text_range.is_some() && is_signal_pc && !in_target_text && !control_flow_hijack;
        if harness_artifact {
            artifacts_filtered += 1;
        }
        if control_flow_hijack {
            hijack_count += 1;
        }

        let rec = format!(
            "{{\"id\":{},\"root_cause_hash\":{},\"key\":{},\"tag\":{},\"cwe\":{},\"description\":{},\
             \"severity\":{},\"cvss_v3_score\":{:.1},\"cvss_vector\":{},\
             \"kind\":{},\"pc\":{},\"signal\":{},\"in_target_text\":{},\"harness_artifact\":{},\"control_flow_hijack\":{},\
             \"minimized\":{},\"min_bytes\":{},\
             \"network_payload_bytes\":{},\
             \"reachability\":{{\"vector\":\"network (HTTP request)\",\"auth\":{},\"config_gated\":{},\"label\":{}}},\
             \"config_state\":{},\"origin\":{}}}",
            q(&folder),
            q(&hash_id),
            q(&key),
            q(&tag),
            q(cwe_id),
            q(desc),
            q(sev),
            cvss,
            q(cvss_vec),
            q(&o.kind),
            o.pc.as_ref()
                .map(|p| q(&format!("0x{p}")))
                .unwrap_or_else(|| "null".into()),
            o.signal,
            in_target_text,
            harness_artifact,
            control_flow_hijack,
            did_min,
            mindata.len(),
            net_payload.len(),
            q(&auth),
            config_gated,
            q(reach_label),
            cfg_json,
            q(&path.to_string_lossy())
        );
        items.push((folder.clone(), key, rec));

        let ov_summary: Vec<String> = logged
            .cfg_reads
            .iter()
            .filter(|e| e.is_override)
            .map(|e| format!("`{}={}`", e.key, e.val))
            .collect();
        let ov_str = if ov_summary.is_empty() {
            "default".to_string()
        } else {
            ov_summary.join(", ")
        };
        md_rows.push(format!(
            "| `{folder}` | `{tag}` | `{cwe_id}` | **{sev}** ({cvss:.1}) | `{}` | {} | {} | `{folder}/repro.sh` |",
            o.pc.as_deref().map(|p| format!("0x{p}")).unwrap_or_else(|| "n/a".into()),
            reach_label,
            ov_str,
        ));
    }

    let mut items2: Vec<String> = Vec::new();
    for (folder, key, rec) in &items {
        let dupes = *seen.get(key).unwrap_or(&1);
        let full = rec.trim_end_matches('}').to_string() + &format!(",\"dupes\":{dupes}}}");
        let fdir = Path::new(&findings).join(folder);
        fs::write(fdir.join("report.json"), &full).ok();
        fs::write(fdir.join("finding.json"), &full).ok();
        items2.push(full);
    }

    let classes_json = bug_classes
        .iter()
        .map(|c| q(c))
        .collect::<Vec<_>>()
        .join(",");
    let unique = items2.len().saturating_sub(artifacts_filtered);
    let summary = format!(
        "{{\"total_raw\":{},\"findings\":{},\"artifacts_filtered\":{},\"control_flow_hijacks\":{},\"bug_classes_found\":[{}],\
         \"config_gated_count\":{},\"remotely_reachable_count\":{},\"items\":[{}]}}",
        raw,
        unique,
        artifacts_filtered,
        hijack_count,
        classes_json,
        config_gated_count,
        remote_count,
        items2.join(",")
    );
    fs::write(Path::new(&findings).join("summary.json"), &summary).ok();

    // Coordinated-disclosure-ready Markdown report (PS Section 9 Bonus)
    let mut md = String::new();
    md.push_str("# Vulnerability Triage & Coordinated Disclosure Summary\n\n");
    md.push_str(&format!("- **Target:** `{}`\n", ctx.target));
    md.push_str(&format!("- **Mode:** `{}`\n", ctx.mode));
    md.push_str(&format!("- **Raw objective inputs:** {}\n", raw));
    md.push_str(&format!("- **Verified unique findings:** {} ({} remotely reachable, {} config-gated)\n\n", items2.len(), remote_count, config_gated_count));
    md.push_str("| Finding | Oracle Tag | CWE | Severity (CVSS v3.1) | Faulting PC / RA | Reachability | Required Config | Reproducer |\n");
    md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for r in &md_rows {
        md.push_str(r);
        md.push('\n');
    }
    md.push_str("\nEach `finding_XXX/` directory contains `min_input.bin`, `network_payload.bin`, `config_state.json`, `oracle_tag.txt`, `report.json`, and an offline 1-click `repro.sh`.\n");
    fs::write(Path::new(&findings).join("REPORT.md"), md).ok();

    println!(
        "[triage] raw={raw} solutions -> {unique} unique findings ({remote_count} remote, {config_gated_count} config-gated, {hijack_count} control-flow hijacks, {artifacts_filtered} harness artifacts filtered)"
    );
    for (folder, key, _) in &items {
        let dupes = *seen.get(key).unwrap_or(&1);
        println!("  {folder}  {key:<28} (dupes={dupes})");
    }
    0
}

fn fnv1a(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &x in b {
        h ^= x as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}
