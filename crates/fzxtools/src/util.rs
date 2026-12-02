//! Tiny CLI-arg helpers + a recursive file walk.
use std::path::{Path, PathBuf};

pub fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}
pub fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}
pub fn req(args: &[String], name: &str) -> String {
    opt(args, name).unwrap_or_else(|| {
        eprintln!("missing required argument {name}");
        std::process::exit(2);
    })
}

pub fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}
