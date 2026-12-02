//! `fzxtools scout` -- static-analysis of the target ARM firmware binary (M3).
//! Parses the stripped ELF32 by hand (std-only, C4: no goblin/object/capstone)
//! to surface: arch/format facts + PT_INTERP, DT_NEEDED shared libs, imported
//! dynamic symbols (flagging the config/attack-surface ones), and .rodata
//! string clusters (endpoint/parameter families). This auto-discovers the
//! config channel the co-fuzzer shims.
use crate::json::q;
use crate::util::{opt, req};
use std::collections::BTreeMap;
use std::fs;

// --- little-endian readers over the raw ELF bytes ------------------------

fn u16le(b: &[u8], off: usize) -> u16 {
    if off + 2 > b.len() {
        return 0;
    }
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32le(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Read a NUL-terminated string at `off` in `b`.
fn cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..].iter().position(|&c| c == 0).map(|p| off + p).unwrap_or(b.len());
    String::from_utf8_lossy(&b[off..end]).into_owned()
}

// --- ELF32 program/section header layout (constants from the task spec) --

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const DT_NULL: u32 = 0;
const DT_NEEDED: u32 = 1;
const DT_STRTAB: u32 = 5;

const SHT_DYNSYM: u32 = 11;
const STT_FUNC: u8 = 2;
const SHN_UNDEF: u16 = 0;

/// Config/attack-surface keyword set. A dynamic symbol whose name contains any
/// of these (case-insensitive) is flagged: these are the config-channel and
/// command-exec hooks the fuzzer shims and targets.
const KEYWORDS: &[&str] = &[
    "nvram", "getvalue", "envram", "getcfg", "cfm", "system", "popen", "execve",
    "dosystemcmd", "fork", "login", "auth", "session", "cgi", "form",
];

fn is_flagged(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    KEYWORDS.iter().any(|k| low.contains(k))
}

/// Translate a virtual address to a file offset using the PT_LOAD segments.
fn vaddr_to_off(b: &[u8], phoff: usize, phentsize: usize, phnum: usize, vaddr: u32) -> Option<usize> {
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if u32le(b, p) != PT_LOAD {
            continue;
        }
        let p_off = u32le(b, p + 4);
        let p_vaddr = u32le(b, p + 8);
        let p_filesz = u32le(b, p + 16);
        if vaddr >= p_vaddr && vaddr < p_vaddr + p_filesz {
            return Some((p_off + (vaddr - p_vaddr)) as usize);
        }
    }
    None
}

// --- .rodata string extraction + clustering ------------------------------

/// Extract printable-ASCII strings (len >= 4) from a byte slice.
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

/// Cluster key: the "/goform/" family, else the leading token up to the first
/// '/', '_' or '.' delimiter. Groups endpoint/parameter name families.
fn cluster_key(s: &str) -> String {
    if s.starts_with("/goform/") {
        return "/goform/".to_string();
    }
    let token: String = s.chars().take_while(|&c| c != '/' && c != '_' && c != '.').collect();
    if token.is_empty() {
        // string begins with a delimiter; key on that first char
        s.chars().next().map(|c| c.to_string()).unwrap_or_else(|| "<misc>".into())
    } else {
        token
    }
}

pub fn run(args: &[String]) -> i32 {
    let target = req(args, "--target");
    let out = opt(args, "--o").unwrap_or_else(|| "scout.json".to_string());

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

    // --- ELF header (ELF32-LE offsets from the task spec) ---
    let ei_class = b[4]; // 1=32, 2=64
    let ei_data = b[5]; // 1=LE, 2=BE
    let e_type = u16le(&b, 16);
    let e_machine = u16le(&b, 18);
    let e_phoff = u32le(&b, 28) as usize;
    let e_shoff = u32le(&b, 32) as usize;
    let e_phentsize = u16le(&b, 42) as usize;
    let e_phnum = u16le(&b, 44) as usize;
    // NOTE: the ELF32 section-table fields live at 46/48/50 (the 58/60/62 in
    // the spec are the ELF64 offsets); verified against readelf on the target.
    let e_shentsize = u16le(&b, 46) as usize;
    let e_shnum = u16le(&b, 48) as usize;
    let e_shstrndx = u16le(&b, 50) as usize;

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
    let type_str = match e_type {
        1 => "REL",
        2 => "EXEC",
        3 => "DYN",
        4 => "CORE",
        _ => "other",
    };
    let is_arm = e_machine == 0x28;

    // --- program headers: PT_INTERP string + PT_DYNAMIC location ---
    let mut interp = String::new();
    let mut dyn_off = 0usize;
    let mut dyn_size = 0usize;
    for i in 0..e_phnum {
        let p = e_phoff + i * e_phentsize;
        let p_type = u32le(&b, p);
        let p_offset = u32le(&b, p + 4) as usize;
        let p_filesz = u32le(&b, p + 16) as usize;
        if p_type == PT_INTERP {
            interp = cstr(&b, p_offset);
        } else if p_type == PT_DYNAMIC {
            dyn_off = p_offset;
            dyn_size = p_filesz;
        }
    }

    // --- PT_DYNAMIC walk: locate DT_STRTAB, collect DT_NEEDED name offsets ---
    let mut dt_strtab_vaddr = 0u32;
    let mut needed_offs: Vec<u32> = Vec::new();
    if dyn_off != 0 {
        let mut p = dyn_off;
        let end = dyn_off + dyn_size;
        while p + 8 <= end && p + 8 <= b.len() {
            let d_tag = u32le(&b, p);
            let d_val = u32le(&b, p + 4);
            match d_tag {
                DT_NULL => break,
                DT_NEEDED => needed_offs.push(d_val),
                DT_STRTAB => dt_strtab_vaddr = d_val,
                _ => {}
            }
            p += 8;
        }
    }
    // Resolve DT_NEEDED name offsets through the dynamic string table.
    let mut needed: Vec<String> = Vec::new();
    if let Some(strtab_off) = vaddr_to_off(&b, e_phoff, e_phentsize, e_phnum, dt_strtab_vaddr) {
        for o in &needed_offs {
            let name = cstr(&b, strtab_off + *o as usize);
            if !name.is_empty() {
                needed.push(name);
            }
        }
    }

    // --- section headers: shstrtab for names, .dynsym/.dynstr, .rodata ---
    let shstr_off = if e_shstrndx < e_shnum {
        u32le(&b, e_shoff + e_shstrndx * e_shentsize + 16) as usize
    } else {
        0
    };
    let sh_name = |i: usize| -> String {
        let name_idx = u32le(&b, e_shoff + i * e_shentsize) as usize;
        cstr(&b, shstr_off + name_idx)
    };

    // Collect imported (undefined) function symbols from .dynsym.
    let mut imports: Vec<String> = Vec::new();
    let mut rodata_off = 0usize;
    let mut rodata_size = 0usize;
    for i in 0..e_shnum {
        let s = e_shoff + i * e_shentsize;
        let sh_type = u32le(&b, s + 4);
        let sh_offset = u32le(&b, s + 16) as usize;
        let sh_size = u32le(&b, s + 20) as usize;
        let sh_link = u32le(&b, s + 24) as usize;
        let sh_entsize = u32le(&b, s + 36) as usize;

        if sh_type == SHT_DYNSYM && sh_entsize == 16 {
            // sh_link -> associated .dynstr section
            let str_off = if sh_link < e_shnum {
                u32le(&b, e_shoff + sh_link * e_shentsize + 16) as usize
            } else {
                0
            };
            let count = sh_size / 16;
            for k in 0..count {
                let sym = sh_offset + k * 16;
                let st_name = u32le(&b, sym) as usize;
                let st_info = b.get(sym + 12).copied().unwrap_or(0);
                let st_shndx = u16le(&b, sym + 14);
                let st_type = st_info & 0xf;
                // imported function: undefined section + STT_FUNC
                if st_shndx == SHN_UNDEF && st_type == STT_FUNC && st_name != 0 {
                    let name = cstr(&b, str_off + st_name);
                    if !name.is_empty() {
                        imports.push(name);
                    }
                }
            }
        }
        if sh_name(i) == ".rodata" {
            rodata_off = sh_offset;
            rodata_size = sh_size;
        }
    }
    imports.sort();
    imports.dedup();
    let flagged: Vec<String> = imports.iter().filter(|n| is_flagged(n)).cloned().collect();

    // --- .rodata string clustering ---
    let rodata = if rodata_off + rodata_size <= b.len() {
        &b[rodata_off..rodata_off + rodata_size]
    } else {
        &b[0..0]
    };
    let strings = extract_strings(rodata);
    // key -> (count, up-to-3 examples)
    let mut clusters: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    for s in &strings {
        let key = cluster_key(s);
        let e = clusters.entry(key).or_insert((0, Vec::new()));
        e.0 += 1;
        if e.1.len() < 3 {
            e.1.push(s.clone());
        }
    }
    // top ~20 clusters by count
    let mut top: Vec<(String, usize, Vec<String>)> =
        clusters.into_iter().map(|(k, (c, ex))| (k, c, ex)).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(20);

    // --- emit JSON ---
    let needed_json = needed.iter().map(|n| q(n)).collect::<Vec<_>>().join(",");
    let imports_json = imports.iter().map(|n| q(n)).collect::<Vec<_>>().join(",");
    let flagged_json = flagged.iter().map(|n| q(n)).collect::<Vec<_>>().join(",");
    let clusters_json = top
        .iter()
        .map(|(k, c, ex)| {
            let exj = ex.iter().map(|e| q(e)).collect::<Vec<_>>().join(",");
            format!("{{\"prefix\":{},\"count\":{},\"examples\":[{}]}}", q(k), c, exj)
        })
        .collect::<Vec<_>>()
        .join(",");

    let json = format!(
        "{{\"target\":{},\"arch\":{{\"class\":{},\"endian\":{},\"machine\":\"0x{:x}\",\"is_arm\":{},\"type\":{},\"interp\":{}}},\"needed\":[{}],\"imports\":{{\"count\":{},\"names\":[{}]}},\"flagged\":[{}],\"rodata_clusters\":[{}]}}",
        q(&target),
        q(class_str),
        q(endian_str),
        e_machine,
        is_arm,
        q(type_str),
        q(&interp),
        needed_json,
        imports.len(),
        imports_json,
        flagged_json,
        clusters_json,
    );
    if let Err(e) = fs::write(&out, &json) {
        eprintln!("[scout] cannot write {out}: {e}");
        return 2;
    }

    // --- human-readable summary to stdout ---
    println!(
        "[scout] {} -- {} {}-endian machine=0x{:x} ({}) type={}",
        target,
        class_str,
        endian_str,
        e_machine,
        if is_arm { "ARM" } else { "non-ARM" },
        type_str
    );
    println!("  interp: {}", if interp.is_empty() { "<none>" } else { &interp });
    println!("  DT_NEEDED ({}): {}", needed.len(), needed.join(", "));
    println!("  imported funcs: {}", imports.len());
    println!("  flagged config/attack-surface symbols ({}):", flagged.len());
    for n in &flagged {
        println!("    * {n}");
    }
    println!("  .rodata string clusters (top {}):", top.len());
    for (k, c, ex) in &top {
        let sample = ex.first().cloned().unwrap_or_default();
        println!("    {:>5}  {:<16} e.g. {}", c, k, sample);
    }
    println!("[scout] -> {out}");
    0
}
