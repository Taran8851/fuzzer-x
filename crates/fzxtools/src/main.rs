//! fzxtools -- host-side tooling for the sovereign firmware fuzzer, in Rust.
//! Subcommands: `seeds` (derive seeds from the image), `triage` (replay/dedup/
//! minimize/classify crashes -> findings), `metrics` (assemble metrics.json).
//! std-only so it builds offline with no vendored crates.

mod util;
mod json;
mod seeds;
mod triage;
mod metrics;
mod scout;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(String::as_str).unwrap_or("");
    let rest: Vec<String> = args.iter().skip(2).cloned().collect();
    let rc = match sub {
        "seeds" => seeds::run(&rest),
        "triage" => triage::run(&rest),
        "metrics" => metrics::run(&rest),
        "scout" => scout::run(&rest),
        _ => {
            eprintln!("usage: fzxtools <seeds|triage|metrics|scout> [options]");
            2
        }
    };
    std::process::exit(rc);
}
