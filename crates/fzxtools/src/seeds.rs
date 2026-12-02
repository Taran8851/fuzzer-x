//! `fzxtools seeds` -- derive seeds OFFLINE from the firmware image (C4):
//! endpoint paths baked into httpd + /goform paths and form-field names from
//! the shipped web UI. NOVEL seeds carry the fixed 16-byte config-control prefix
//! `[16 zero bytes | HTTP payload]` consumed by liboracle's co-fuzzing seam.

use crate::util::{flag, req, walk};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Fixed config-control prefix length (must match `CFG_PREFIX_LEN` in liboracle.c & mutator.rs).
pub const CFG_PREFIX_LEN: usize = 16;

fn scan_goform(buf: &[u8], out: &mut BTreeSet<String>) {
    let pat = b"goform/";
    let mut i = 0;
    while i + pat.len() <= buf.len() {
        if &buf[i..i + pat.len()] == pat {
            let mut j = i + pat.len();
            while j < buf.len() && (buf[j].is_ascii_alphanumeric() || buf[j] == b'_') {
                j += 1;
            }
            if j > i + pat.len() {
                if let Ok(s) = std::str::from_utf8(&buf[i + pat.len()..j]) {
                    out.insert(format!("/goform/{s}"));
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

fn wrap_novel(payload: &[u8], novel: bool) -> Vec<u8> {
    if !novel {
        return payload.to_vec();
    }
    let mut wrapped = Vec::with_capacity(CFG_PREFIX_LEN + payload.len());
    wrapped.extend_from_slice(&[0u8; CFG_PREFIX_LEN]);
    wrapped.extend_from_slice(payload);
    wrapped
}

pub fn run(args: &[String]) -> i32 {
    let out = req(args, "--out");
    let novel = flag(args, "--novel");
    let dummy = flag(args, "--dummy");
    fs::create_dir_all(&out).ok();

    if dummy {
        let payloads: &[&[u8]] = &[
            b"GET /goform/sys?name=A&host=localhost&mode=1&diag=0\r\n\r\n",
            b"POST /goform/setSys?x=1&y=2&diag=0\r\n\r\n",
        ];
        for (i, p) in payloads.iter().enumerate() {
            let bytes = wrap_novel(p, novel);
            fs::write(Path::new(&out).join(format!("s{}", i + 1)), &bytes).ok();
        }
        println!(
            "[seeds] {} dummy seeds -> {out} (novel={novel}, prefix_len={})",
            payloads.len(),
            if novel { CFG_PREFIX_LEN } else { 0 }
        );
        return 0;
    }

    let rootfs = req(args, "--rootfs");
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
        fields
            .iter()
            .map(|k| format!("{k}=1"))
            .collect::<Vec<_>>()
            .join("&")
    };

    let mut n = 0;
    for p in &paths {
        let get = format!("GET {p} HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n");
        let post = format!(
            "POST {p} HTTP/1.1\r\nHost: 192.168.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        for payload in [get.into_bytes(), post.into_bytes()] {
            let bytes = wrap_novel(&payload, novel);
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
