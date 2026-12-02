//! `fzxtools seeds` -- derive structure-aware HTTP seeds OFFLINE from the firmware image (C4):
//! - Mines all `goform/<name>` endpoints from `httpd` and `webroot_ro/`.
//! - Pairs each endpoint with the actual form/query parameter names found in the
//!   same `webroot_ro/` HTML/JS file (`name="..."`, `<ident>=`, `"<ident>":`).
//! - Emits `Content-Type: application/x-www-form-urlencoded` on POST seeds so
//!   GoAhead `httpd` parses POST body parameters into `websGetVar()`.
//! - NOVEL seeds carry the fixed 16-byte config-control prefix `[16 zero bytes | HTTP payload]`.

use crate::util::{flag, req, walk};
use std::collections::{BTreeMap, BTreeSet};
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

fn is_valid_param(s: &str) -> bool {
    if s.len() < 2 || s.len() > 28 {
        return false;
    }
    let first = s.as_bytes()[0];
    if !first.is_ascii_alphabetic() {
        return false;
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    !matches!(
        s,
        "var"
            | "function"
            | "return"
            | "true"
            | "false"
            | "null"
            | "http"
            | "https"
            | "type"
            | "class"
            | "style"
            | "href"
            | "src"
            | "id"
            | "name"
            | "value"
            | "width"
            | "height"
            | "charset"
            | "content"
            | "rel"
            | "lang"
            | "text"
            | "data"
            | "html"
            | "body"
            | "head"
    )
}

/// Extract form/query parameter names from HTML/JS files:
/// - `name="param"` / `name='param'`
/// - `"param=` / `&param=` (JS POST/query string builders like `subData = "dhcpEn=" + ... + "&startIp="`)
fn scan_fields(buf: &[u8], out: &mut BTreeSet<String>) {
    // Pattern 1: name="foo" or name='foo'
    for pat in [b"name=\"".as_slice(), b"name='".as_slice()] {
        let mut i = 0;
        while i + pat.len() <= buf.len() {
            if &buf[i..i + pat.len()] == pat {
                let start = i + pat.len();
                let mut j = start;
                while j < buf.len() && (buf[j].is_ascii_alphanumeric() || buf[j] == b'_') {
                    j += 1;
                }
                if j > start {
                    if let Ok(s) = std::str::from_utf8(&buf[start..j]) {
                        if is_valid_param(s) {
                            out.insert(s.to_string());
                        }
                    }
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    // Pattern 2: `"foo=` or `'foo=` or `&foo=` or `?foo=`
    let mut i = 0;
    while i + 3 < buf.len() {
        let c = buf[i];
        if c == b'"' || c == b'\'' || c == b'&' || c == b'?' {
            let start = i + 1;
            let mut j = start;
            while j < buf.len() && (buf[j].is_ascii_alphanumeric() || buf[j] == b'_') {
                j += 1;
            }
            if j > start && j < buf.len() && buf[j] == b'=' {
                // Reject `==` comparisons
                let next_eq = j + 1 < buf.len() && buf[j + 1] == b'=';
                if !next_eq {
                    if let Ok(s) = std::str::from_utf8(&buf[start..j]) {
                        if is_valid_param(s) {
                            out.insert(s.to_string());
                        }
                    }
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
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
    let mut global_fields = BTreeSet::new();
    let mut per_endpoint_fields: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let httpd = Path::new(&rootfs).join("bin").join("httpd");
    if let Ok(b) = fs::read(&httpd) {
        scan_goform(&b, &mut paths);
    }

    let webroot = Path::new(&rootfs).join("webroot_ro");
    let mut files = Vec::new();
    walk(&webroot, &mut files);
    for f in files {
        let Ok(b) = fs::read(&f) else { continue };
        let mut file_paths = BTreeSet::new();
        let mut file_fields = BTreeSet::new();
        scan_goform(&b, &mut file_paths);
        scan_fields(&b, &mut file_fields);
        for fp in &file_paths {
            paths.insert(fp.clone());
            let entry = per_endpoint_fields.entry(fp.clone()).or_default();
            for fld in &file_fields {
                entry.insert(fld.clone());
            }
        }
        for fld in file_fields {
            global_fields.insert(fld);
        }
    }

    if paths.is_empty() {
        paths.insert("/goform/getProduct".to_string());
    }

    let fallback_fields: Vec<String> = global_fields.iter().take(6).cloned().collect();
    let fallback_body = if fallback_fields.is_empty() {
        "a=1".to_string()
    } else {
        fallback_fields
            .iter()
            .map(|k| format!("{k}=1"))
            .collect::<Vec<_>>()
            .join("&")
    };

    let mut n = 0;
    for p in &paths {
        let body = match per_endpoint_fields.get(p) {
            Some(fset) if !fset.is_empty() => fset
                .iter()
                .take(12)
                .map(|k| format!("{k}=1"))
                .collect::<Vec<_>>()
                .join("&"),
            _ => fallback_body.clone(),
        };
        let get = format!("GET {p}?{body} HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n");
        let post = format!(
            "POST {p} HTTP/1.1\r\nHost: 192.168.0.1\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{}",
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
        "[seeds] {n} seeds from {} endpoints, {} paired endpoints, {} total fields -> {out} (novel={novel})",
        paths.len(),
        per_endpoint_fields.len(),
        global_fields.len()
    );
    0
}
