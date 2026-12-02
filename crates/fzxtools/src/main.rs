//! fzxtools -- host-side tooling for the sovereign firmware fuzzer, in Rust.
//! Subcommands:
//!   - `catalog`: scan extracted rootfs and rank candidate attack-surface ELFs
//!   - `scout`:   static ELF inspection + offline token dictionary extraction
//!   - `seeds`:   derive HTTP + config-prefix seeds offline from firmware image
//!   - `triage`:  replay, root-cause dedup, minimize, reachability split, CWE/CVSS
//!   - `metrics`: assemble Section 4 & C2/C3 metrics.json with hardware specs
//! std-only so it builds offline with zero external crates (C4).

mod catalog;
mod json;
mod metrics;
mod scout;
mod seeds;
mod triage;
mod util;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(String::as_str).unwrap_or("");
    let rest: Vec<String> = args.iter().skip(2).cloned().collect();
    let rc = match sub {
        "catalog" => catalog::run(&rest),
        "seeds" => seeds::run(&rest),
        "triage" => triage::run(&rest),
        "metrics" => metrics::run(&rest),
        "scout" => scout::run(&rest),
        _ => {
            eprintln!("usage: fzxtools <catalog|scout|seeds|triage|metrics> [options]");
            2
        }
    };
    std::process::exit(rc);
}
