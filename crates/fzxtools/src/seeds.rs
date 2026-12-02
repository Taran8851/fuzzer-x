//! `fzxtools seeds` -- derive seeds OFFLINE from the firmware image (C4):
//! endpoint paths baked into httpd + /goform paths and form-field names from
//! the shipped web UI. NOVEL seeds carry the config-control prefix
//! [cfg_len:2 BE][cfg] consumed by liboracle's co-fuzzing seam.
use crate::util::{req, flag, walk};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn scan_goform(buf: &[u8], out: &mut BTreeSet<String>) {
    let pat = b"/goform/";
    let mut i = 0;
    while i + pat.len() <= buf.len() {
        if &buf[i..i + pat.len()] == pat {
            let mut j = i + pat.len();
            while j < buf.len() && (buf[j].is_ascii_alphanumeric() || buf[j] == b'_') {
                j += 1;
            }
            if j > i + pat.len() {
                if let Ok(s) = std::str::from_utf8(&buf[i..j]) {
                    out.insert(s.to_string());
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

fn scan_fields(buf: &[u8], out: &mut BTreeSet<String>) {
    for pat in [b"name=\"".as_slice(), b"name='".as_slice()] {
        let mut i = 0;
        while i + pat.len() <= buf.len() {
            if &buf[i..i + pat.len()] == pat {
                let start = i + pat.len();
                let mut j = start;
                while j < buf.len() && (buf[j].is_ascii_alphanumeric() || buf[j] == b'_') {
                    j += 1;
                }
                if j > start && j - start <= 24 {
                    if let Ok(s) = std::str::from_utf8(&buf[start..j]) {
                        out.insert(s.to_string());
                    }
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let rootfs = req(args, "--rootfs");
    let out = req(args, "--out");
    let novel = flag(args, "--novel");

    let mut paths = BTreeSet::new();
    let mut fields = BTreeSet::new();

    let httpd = Path::new(&rootfs).join("bin").join("httpd");
    if let Ok(b) = fs::read(&httpd) {
        scan_goform(&b, &mut paths);
    }
    let webroot = Path::new(&rootfs).join("webroot_ro");
    let mut files = Vec::new();
    walk(&webroot, &mut files);
    for f in files {
        if let Ok(b) = fs::read(&f) {
            scan_goform(&b, &mut paths);
            scan_fields(&b, &mut fields);
        }
    }
    if paths.is_empty() {
        paths.insert("/goform/getProduct".to_string());
    }
    let fields: Vec<String> = fields.into_iter().take(6).collect();
    let body = if fields.is_empty() {
        "a=1".to_string()
    } else {
        fields.iter().map(|k| format!("{k}=1")).collect::<Vec<_>>().join("&")
    };

    fs::create_dir_all(&out).ok();
    let mut n = 0;
    for p in &paths {
        let get = format!("GET {p} HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n");
        let post = format!(
            "POST {p} HTTP/1.1\r\nHost: 192.168.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        for payload in [get.into_bytes(), post.into_bytes()] {
            let mut bytes = payload;
            if novel {
                // 4-byte config-control prefix (zeroed start); the fuzzer
                // mutates these to explore config-gated code paths.
                let cfg = [0u8; 4];
                let mut wrapped = Vec::with_capacity(2 + cfg.len() + bytes.len());
                wrapped.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
                wrapped.extend_from_slice(&cfg);
                wrapped.extend_from_slice(&bytes);
                bytes = wrapped;
            }
            fs::write(Path::new(&out).join(format!("seed_{n:03}")), &bytes).ok();
            n += 1;
        }
    }
    println!(
        "[seeds] {n} seeds from {} endpoints, {} fields -> {out} (novel={novel})",
        paths.len(),
        fields.len()
    );
    0
}
