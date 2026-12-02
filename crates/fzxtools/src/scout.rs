//! `fzxtools scout` -- offline static analysis of stripped firmware ELF binaries.
//! Supports ELF32 (little- and big-endian, e.g. ARMv7 and MIPS32) and gracefully
//! inspects ELF64 headers. Extracts architecture, float-ABI hint (`.ARM.attributes`),
//! `PT_INTERP`, `DT_NEEDED`, imported config/sink symbols, `.rodata` string clusters,
//! and optional `--tokens-out` dictionary for the LibAFL mutator.

use crate::json::q;
use crate::util::{opt, req, walk};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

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

fn u32e(b: &[u8], off: usize, le: bool) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    if le {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    } else {
        u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }
}

fn cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| off + p)
        .unwrap_or(b.len());
    String::from_utf8_lossy(&b[off..end]).into_owned()
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const DT_NULL: u32 = 0;
const DT_NEEDED: u32 = 1;
const DT_STRTAB: u32 = 5;

const SHT_DYNSYM: u32 = 11;
const STT_FUNC: u8 = 2;
const SHN_UNDEF: u16 = 0;

const KEYWORDS: &[&str] = &[
    "nvram",
    "getvalue",
    "envram",
    "getcfg",
    "cfm",
    "system",
    "popen",
    "execve",
    "dosystemcmd",
    "fork",
    "login",
    "auth",
    "session",
    "cgi",
    "form",
    "tpi_",
    "chipapi",
    "get_link_status",
];

fn is_flagged(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    KEYWORDS.iter().any(|k| low.contains(k))
}

fn vaddr_to_off(
    b: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    vaddr: u32,
    le: bool,
) -> Option<usize> {
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if u32e(b, p, le) != PT_LOAD {
            continue;
        }
        let p_off = u32e(b, p + 4, le);
        let p_vaddr = u32e(b, p + 8, le);
        let p_filesz = u32e(b, p + 16, le);
        if vaddr >= p_vaddr && vaddr < p_vaddr.saturating_add(p_filesz) {
            return Some((p_off + (vaddr - p_vaddr)) as usize);
        }
    }
    None
}

fn extract_strings(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &c in b {
        if (0x20..0x7f).contains(&c) {
            cur.push(c);
        } else {
            if cur.len() >= 4 {
                out.push(String::from_utf8_lossy(&cur).into_owned());
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        out.push(String::from_utf8_lossy(&cur).into_owned());
    }
    out
}

fn cluster_key(s: &str) -> String {
    if s.starts_with("/goform/") {
        return "/goform/".to_string();
    }
    let token: String = s
        .chars()
        .take_while(|&c| c != '/' && c != '_' && c != '.')
        .collect();
    if token.is_empty() {
        s.chars()
            .next()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "<misc>".into())
    } else {
        token
    }
}

/// Inspect `.ARM.attributes` (if present) for Tag_ABI_VFP_args (tag 28 = 0x1c).
fn detect_arm_float_abi(arm_attr: &[u8], e_flags: u32) -> &'static str {
    // EF_ARM_ABI_FLOAT_HARD = 0x00000400, EF_ARM_ABI_FLOAT_SOFT = 0x00000200
    if (e_flags & 0x400) != 0 {
        return "hard-float";
    }
    if (e_flags & 0x200) != 0 {
        return "soft-float";
    }
    // Check Tag_ABI_VFP_args (28) inside "aeabi" file attributes subsection
    if let Some(pos) = arm_attr.windows(6).position(|w| w == b"aeabi\0") {
        let sub = &arm_attr[pos + 6..];
        if sub.windows(2).any(|w| w == [28, 1]) {
            return "hard-float";
        }
        return "soft-float";
    }
    "unknown"
}

fn mine_webroot_fields(rootfs: &str, tokens: &mut BTreeSet<String>) {
    let webroot = Path::new(rootfs).join("webroot_ro");
    let mut files = Vec::new();
    walk(&webroot, &mut files);
    for f in files {
        let Ok(buf) = fs::read(&f) else { continue };
        // Mine relative and absolute goform/<name> endpoints
        let gpat = b"goform/";
        let mut gi = 0;
        while gi + gpat.len() <= buf.len() {
            if &buf[gi..gi + gpat.len()] == gpat {
                let start = gi + gpat.len();
                let mut gj = start;
                while gj < buf.len() && (buf[gj].is_ascii_alphanumeric() || buf[gj] == b'_') {
                    gj += 1;
                }
                if gj > start && gj - start <= 48 {
                    if let Ok(s) = std::str::from_utf8(&buf[start..gj]) {
                        tokens.insert(format!("/goform/{s}"));
                    }
                }
                gi = gj;
            } else {
                gi += 1;
            }
        }
        for pat in [b"name=\"".as_slice(), b"name='".as_slice()] {
            let mut i = 0;
            while i + pat.len() <= buf.len() {
                if &buf[i..i + pat.len()] == pat {
                    let start = i + pat.len();
                    let mut j = start;
                    while j < buf.len() && (buf[j].is_ascii_alphanumeric() || buf[j] == b'_') {
                        j += 1;
                    }
                    if j > start && j - start >= 2 && j - start <= 24 {
                        if let Ok(s) = std::str::from_utf8(&buf[start..j]) {
                            tokens.insert(s.to_string());
                        }
                    }
                    i = j;
                } else {
                    i += 1;
                }
            }
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let target = req(args, "--target");
    let out = opt(args, "--o").unwrap_or_else(|| "scout_profile.json".to_string());
    let tokens_out = opt(args, "--tokens-out");
    let rootfs = opt(args, "--rootfs");

    let b = match fs::read(&target) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[scout] cannot read {target}: {e}");
            return 2;
        }
    };
    if b.len() < 64 || &b[0..4] != b"\x7fELF" {
        eprintln!("[scout] not an ELF: {target}");
        return 2;
    }

    let ei_class = b[4]; // 1=ELF32, 2=ELF64
    let ei_data = b[5]; // 1=LE, 2=BE
    let le = ei_data == 1;

    let class_str = match ei_class {
        1 => "ELF32",
        2 => "ELF64",
        _ => "unknown",
    };
    let endian_str = match ei_data {
        1 => "little",
        2 => "big",
        _ => "unknown",
    };

    let e_type = u16e(&b, 16, le);
    let e_machine = u16e(&b, 18, le);
    let type_str = match e_type {
        1 => "REL",
        2 => "EXEC",
        3 => "DYN",
        4 => "CORE",
        _ => "other",
    };
    let arch_label = match e_machine {
        0x28 => "armv7",
        0xb7 => "aarch64",
        0x08 => "mips",
        0x03 => "x86",
        0x3e => "x86_64",
        _ => "other",
    };
    let is_arm = e_machine == 0x28;

    let mut interp = String::new();
    let mut needed: Vec<String> = Vec::new();
    let mut imports: Vec<String> = Vec::new();
    let mut rodata_off = 0usize;
    let mut rodata_size = 0usize;
    let mut float_abi = "n/a";
    // httpd's own executable .text virtual-address range (from the exec PT_LOAD
    // segment). Valid as-is for ET_EXEC (runtime vaddr == static vaddr); for
    // ET_DYN/PIE a load bias would apply at runtime, so we emit "pie":true and
    // triage skips the in-text check. Tenda httpd is typically ET_EXEC.
    let mut text_lo: u32 = 0;
    let mut text_hi: u32 = 0;

    if ei_class == 1 {
        let e_phoff = u32e(&b, 28, le) as usize;
        let e_shoff = u32e(&b, 32, le) as usize;
        let e_flags = u32e(&b, 36, le);
        let e_phentsize = u16e(&b, 42, le) as usize;
        let e_phnum = u16e(&b, 44, le) as usize;
        let e_shentsize = u16e(&b, 46, le) as usize;
        let e_shnum = u16e(&b, 48, le) as usize;
        let e_shstrndx = u16e(&b, 50, le) as usize;

        let mut dyn_off = 0usize;
        let mut dyn_size = 0usize;
        for i in 0..e_phnum {
            let p = e_phoff + i * e_phentsize;
            let p_type = u32e(&b, p, le);
            let p_offset = u32e(&b, p + 4, le) as usize;
            let p_filesz = u32e(&b, p + 16, le) as usize;
            if p_type == PT_INTERP {
                interp = cstr(&b, p_offset);
            } else if p_type == PT_DYNAMIC {
                dyn_off = p_offset;
                dyn_size = p_filesz;
            } else if p_type == PT_LOAD && text_hi == 0 {
                // PF_X = 0x1: first loadable executable segment = httpd's own code.
                let p_flags = u32e(&b, p + 24, le);
                if p_flags & 0x1 != 0 {
                    let p_vaddr = u32e(&b, p + 8, le);
                    let p_memsz = u32e(&b, p + 20, le);
                    text_lo = p_vaddr;
                    text_hi = p_vaddr.saturating_add(p_memsz);
                }
            }
        }

        let mut dt_strtab_vaddr = 0u32;
        let mut needed_offs: Vec<u32> = Vec::new();
        if dyn_off != 0 {
            let mut p = dyn_off;
            let end = dyn_off.saturating_add(dyn_size).min(b.len());
            while p + 8 <= end {
                let d_tag = u32e(&b, p, le);
                let d_val = u32e(&b, p + 4, le);
                match d_tag {
                    DT_NULL => break,
                    DT_NEEDED => needed_offs.push(d_val),
                    DT_STRTAB => dt_strtab_vaddr = d_val,
                    _ => {}
                }
                p += 8;
            }
        }
        if let Some(strtab_off) =
            vaddr_to_off(&b, e_phoff, e_phentsize, e_phnum, dt_strtab_vaddr, le)
        {
            for o in &needed_offs {
                let name = cstr(&b, strtab_off + *o as usize);
                if !name.is_empty() {
                    needed.push(name);
                }
            }
        }

        let shstr_off = if e_shstrndx < e_shnum && e_shentsize >= 40 {
            u32e(&b, e_shoff + e_shstrndx * e_shentsize + 16, le) as usize
        } else {
            0
        };
        let sh_name = |i: usize| -> String {
            let name_idx = u32e(&b, e_shoff + i * e_shentsize, le) as usize;
            cstr(&b, shstr_off + name_idx)
        };

        let mut arm_attr_slice: &[u8] = &[];
        for i in 0..e_shnum {
            if e_shentsize < 40 {
                break;
            }
            let s = e_shoff + i * e_shentsize;
            let sh_type = u32e(&b, s + 4, le);
            let sh_offset = u32e(&b, s + 16, le) as usize;
            let sh_size = u32e(&b, s + 20, le) as usize;
            let sh_link = u32e(&b, s + 24, le) as usize;
            let sh_entsize = u32e(&b, s + 36, le) as usize;

            if sh_type == SHT_DYNSYM && sh_entsize == 16 {
                let str_off = if sh_link < e_shnum {
                    u32e(&b, e_shoff + sh_link * e_shentsize + 16, le) as usize
                } else {
                    0
                };
                let count = sh_size / 16;
                for k in 0..count {
                    let sym = sh_offset + k * 16;
                    let st_name = u32e(&b, sym, le) as usize;
                    let st_info = b.get(sym + 12).copied().unwrap_or(0);
                    let st_shndx = u16e(&b, sym + 14, le);
                    let st_type = st_info & 0xf;
                    if st_shndx == SHN_UNDEF && st_type == STT_FUNC && st_name != 0 {
                        let name = cstr(&b, str_off + st_name);
                        if !name.is_empty() {
                            imports.push(name);
                        }
                    }
                }
            }
            let sname = sh_name(i);
            if sname == ".rodata" {
                rodata_off = sh_offset;
                rodata_size = sh_size;
            } else if sname == ".ARM.attributes" && sh_offset + sh_size <= b.len() {
                arm_attr_slice = &b[sh_offset..sh_offset + sh_size];
            }
        }
        if is_arm {
            float_abi = detect_arm_float_abi(arm_attr_slice, e_flags);
        }
    }

    imports.sort();
    imports.dedup();
    let flagged: Vec<String> = imports.iter().filter(|n| is_flagged(n)).cloned().collect();

    let rodata = if rodata_off + rodata_size <= b.len() && rodata_size > 0 {
        &b[rodata_off..rodata_off + rodata_size]
    } else {
        &b[..]
    };
    let strings = extract_strings(rodata);

    let mut clusters: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    let mut goform_endpoints: BTreeSet<String> = BTreeSet::new();
    for s in &strings {
        if let Some(pos) = s.find("/goform/") {
            let tail = &s[pos + 8..];
            let ep_end: usize = tail
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count();
            if ep_end > 0 {
                goform_endpoints.insert(format!("/goform/{}", &tail[..ep_end]));
            }
        }
        let key = cluster_key(s);
        let e = clusters.entry(key).or_insert((0, Vec::new()));
        e.0 += 1;
        if e.1.len() < 3 {
            e.1.push(s.clone());
        }
    }

    let mut top: Vec<(String, usize, Vec<String>)> =
        clusters.into_iter().map(|(k, (c, ex))| (k, c, ex)).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(20);

    // Optional offline token dictionary generation for fzxfuzz --tokens
    if let Some(tok_path) = tokens_out {
        let mut toks: BTreeSet<String> = BTreeSet::new();
        for base in [
            "GET",
            "POST",
            "Host:",
            "Content-Length:",
            "HTTP/1.1",
            "&",
            "=",
        ] {
            toks.insert(base.to_string());
        }
        for ep in &goform_endpoints {
            toks.insert(ep.clone());
        }
        if let Some(ref rf) = rootfs {
            mine_webroot_fields(rf, &mut toks);
        }
        let body = toks.into_iter().collect::<Vec<_>>().join("\n") + "\n";
        let _ = fs::write(&tok_path, body);
    }

    let needed_json = needed.iter().map(|n| q(n)).collect::<Vec<_>>().join(",");
    let imports_json = imports.iter().map(|n| q(n)).collect::<Vec<_>>().join(",");
    let flagged_json = flagged.iter().map(|n| q(n)).collect::<Vec<_>>().join(",");
    let clusters_json = top
        .iter()
        .map(|(k, c, ex)| {
            let exj = ex.iter().map(|e| q(e)).collect::<Vec<_>>().join(",");
            format!(
                "{{\"prefix\":{},\"count\":{},\"examples\":[{}]}}",
                q(k),
                c,
                exj
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    let json = format!(
        "{{\"target\":{},\"arch\":{{\"name\":{},\"class\":{},\"endian\":{},\"machine\":\"0x{:x}\",\
         \"is_arm\":{},\"float_abi\":{},\"type\":{},\"interp\":{},\
         \"text_lo\":\"0x{:x}\",\"text_hi\":\"0x{:x}\",\"pie\":{}}},\"needed\":[{}],\
         \"imports\":{{\"count\":{},\"names\":[{}]}},\"flagged\":[{}],\
         \"goform_endpoints_count\":{},\"rodata_clusters\":[{}]}}",
        q(&target),
        q(arch_label),
        q(class_str),
        q(endian_str),
        e_machine,
        is_arm,
        q(float_abi),
        q(type_str),
        q(&interp),
        text_lo,
        text_hi,
        e_type == 3,
        needed_json,
        imports.len(),
        imports_json,
        flagged_json,
        goform_endpoints.len(),
        clusters_json,
    );
    if let Err(e) = fs::write(&out, &json) {
        eprintln!("[scout] cannot write {out}: {e}");
        return 2;
    }

    println!(
        "[scout] {} -- {} {}-endian {} (0x{:x}) float_abi={} type={}",
        target, class_str, endian_str, arch_label, e_machine, float_abi, type_str
    );
    println!(
        "  interp: {}",
        if interp.is_empty() { "<none>" } else { &interp }
    );
    println!("  DT_NEEDED ({}): {}", needed.len(), needed.join(", "));
    println!(
        "  imported funcs: {} (flagged config/sink symbols: {})",
        imports.len(),
        flagged.len()
    );
    println!("[scout] -> {out}");
    0
}
