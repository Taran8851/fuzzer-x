//! fzxfuzz -- LibAFL forkserver fuzzer for closed-source ARMv7 uClibc firmware.
//!
//! Engine: LibAFL `ForkserverExecutor` -> `afl-qemu-trace` (ARM user-mode QEMU)
//! with `liboracle.so` preloaded into the guest via `QEMU_SET_ENV`.
//!
//! Key capabilities:
//! - Coverage-guided co-fuzzing (C1): `CoFuzzMutator` preserves the fixed
//!   16-byte config-control prefix in `NOVEL` mode and drives both the config
//!   channel and HTTP payload jointly under shared edge coverage.
//! - Length/time-minimizing corpus scheduling (`IndexesLenTimeMinimizerScheduler`).
//! - Exact `edges_covered` extraction from `MapFeedbackMetadata<u8>` and
//!   child-inclusive `peak_ram_mb` sampling (parent + QEMU processes) for fair
//!   C2/C3 reporting.

mod mutator;

use core::time::Duration;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use libafl::{
    common::HasNamedMetadata,
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
    events::SimpleEventManager,
    executors::forkserver::ForkserverExecutor,
    feedback_or, feedback_or_fast,
    feedbacks::{
        map::MapFeedbackMetadata, CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback,
    },
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::BytesInput,
    monitors::SimpleMonitor,
    mutators::{havoc_mutations, tokens_mutations, StdScheduledMutator, Tokens},
    observers::{CanTrack, ConstMapObserver, HitcountsMapObserver, TimeObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::mutational::StdMutationalStage,
    state::{HasCorpus, HasExecutions, HasSolutions, StdState},
    HasMetadata,
};
use libafl_bolts::{
    current_nanos,
    rands::StdRand,
    shmem::{ShMem, ShMemProvider, UnixShMemProvider},
    tuples::{tuple_list, Merge},
    AsSliceMut,
};

use crate::mutator::CoFuzzMutator;

const MAP_SIZE: usize = 65536;

fn opt(a: &[String], n: &str) -> Option<String> {
    a.iter().position(|x| x == n).and_then(|i| a.get(i + 1)).cloned()
}
fn flag(a: &[String], n: &str) -> bool {
    a.iter().any(|x| x == n)
}
fn req(a: &[String], n: &str) -> String {
    opt(a, n).unwrap_or_else(|| {
        eprintln!("missing {n}");
        std::process::exit(2);
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = opt(&args, "--mode").unwrap_or_else(|| "novel".into());
    let is_novel = mode == "novel";
    let target = req(&args, "--target");
    let rootfs = req(&args, "--rootfs");
    let seeds = req(&args, "--seeds");
    let out = req(&args, "--out");
    let secs: u64 = opt(&args, "--time").and_then(|s| s.parse().ok()).unwrap_or(60);
    let hang: u64 = opt(&args, "--hang").and_then(|s| s.parse().ok()).unwrap_or(2000);
    let desock = flag(&args, "--desock");
    let aqt = opt(&args, "--aqt")
        .unwrap_or_else(|| "third_party/AFLplusplus/afl-qemu-trace".into());
    let entrypoint = opt(&args, "--entrypoint");
    let persistent = opt(&args, "--persistent-addr");

    // Guest environment passed cleanly to afl-qemu-trace via ForkserverExecutorBuilder.
    let mut guest = format!("LD_PRELOAD=/lib/liboracle.so,ORACLE_MODE={mode}");
    guest.push_str(if desock { ",ORACLE_DESOCK=1" } else { ",ORACLE_STDIN_TARGET=1" });
    if persistent.is_some() { guest.push_str(",ORACLE_PERSISTENT=1"); }

    std::fs::create_dir_all(&out).ok();
    let queue_dir = PathBuf::from(&out).join("queue");
    let crashes_dir = PathBuf::from(&out).join("crashes");

    // --- coverage shared memory for the forkserver ---
    let mut shmem_provider = UnixShMemProvider::new().expect("shmem");
    let mut shmem = shmem_provider.new_shmem(MAP_SIZE).expect("new_shmem");
    shmem.write_to_env("__AFL_SHM_ID").unwrap();
    let shmem_buf = shmem.as_slice_mut();
    let edges_observer = HitcountsMapObserver::new(ConstMapObserver::<_, MAP_SIZE>::new(
        "shared_mem",
        shmem_buf,
    ))
    .track_indices();
    let time_observer = TimeObserver::new("time");

    let mut feedback = feedback_or!(
        MaxMapFeedback::new(&edges_observer),
        TimeFeedback::new(&time_observer)
    );
    let mut objective = feedback_or_fast!(CrashFeedback::new(), TimeoutFeedback::new());

    let mut state = StdState::new(
        StdRand::with_seed(current_nanos()),
        InMemoryOnDiskCorpus::<BytesInput>::new(&queue_dir).unwrap(),
        OnDiskCorpus::<BytesInput>::new(&crashes_dir).unwrap(),
        &mut feedback,
        &mut objective,
    )
    .unwrap();

    // Load offline firmware-mined tokens into both LibAFL Tokens metadata and
    // our HTTP structure-aware CoFuzzMutator (endpoints + parameter fields).
    let mut endpoints: Vec<Vec<u8>> = Vec::new();
    let mut fields: Vec<Vec<u8>> = Vec::new();
    if let Some(tp) = opt(&args, "--tokens") {
        let mut toks = Tokens::new();
        let mut n = 0usize;
        if let Ok(txt) = std::fs::read_to_string(&tp) {
            for line in txt.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let bytes = t.as_bytes().to_vec();
                if toks.add_token(&bytes) {
                    n += 1;
                }
                if t.starts_with("/goform/") {
                    endpoints.push(bytes);
                } else if t.len() >= 2
                    && t.len() <= 24
                    && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !matches!(t, "GET" | "POST" | "HTTP")
                {
                    fields.push(bytes);
                }
            }
        }
        let _ = state.add_metadata(toks);
        eprintln!(
            "[fzxfuzz] loaded {n} tokens ({} endpoints, {} fields) from {tp}",
            endpoints.len(),
            fields.len()
        );
    }

    let scheduler = IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let monitor = SimpleMonitor::new(|s| println!("{s}"));
    let mut mgr = SimpleEventManager::new(monitor);

    let mut builder = ForkserverExecutor::builder()
        .program(&aqt)
        .arg(&target)
        .env("QEMU_LD_PREFIX", &rootfs)
        .env("QEMU_SET_ENV", &guest)
        // Instrument library code too so config-branch coverage feeds back into LibAFL.
        .env("AFL_INST_LIBS", "1")
        .env("AFL_MAP_SIZE", MAP_SIZE.to_string())
        .debug_child(false)
        .timeout(Duration::from_millis(hang))
        .shmem_provider(&mut shmem_provider);

    if let Some(ref pa) = persistent {
        // QEMU persistent loop (HSPFuzzer-style connection reuse): snapshot at
        // the serve-function entry, restore GPRs, loop it -- skips httpd's init
        // on every exec. Same input is reused per iteration in this smoke test.
        eprintln!("[fzxfuzz] QEMU persistent loop AFL_QEMU_PERSISTENT_ADDR={pa}");
        builder = builder
            .is_persistent(true)
            .env("AFL_QEMU_PERSISTENT_ADDR", pa)
            .env("AFL_QEMU_PERSISTENT_GPR", "1");
    } else {
        builder = builder.is_persistent(false);
        if let Some(ref ep) = entrypoint {
            eprintln!("[fzxfuzz] deferred forkserver AFL_ENTRYPOINT={ep}");
            builder = builder.env("AFL_ENTRYPOINT", ep).is_deferred_frksrv(false);
        }
    }

    let mut executor = builder
        .build(tuple_list!(edges_observer, time_observer))
        .expect("forkserver build");

    if state.must_load_initial_inputs() {
        state
            .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &[PathBuf::from(&seeds)])
            .unwrap_or_else(|e| {
                eprintln!("load seeds failed: {e:?}");
                std::process::exit(1);
            });
    }

    let inner_mutator = StdScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
    let mutator = CoFuzzMutator::new(inner_mutator, is_novel, endpoints, fields);
    let mut stages = tuple_list!(StdMutationalStage::new(mutator));

    // --- time-bounded loop with periodic child-inclusive RAM sampling ---
    let proc_start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let start = Instant::now();
    let budget = Duration::from_secs(secs);
    let mut peak_kb = sample_tree_rss_kb();
    let mut last_sample = Instant::now();

    while start.elapsed() < budget {
        if let Err(e) = fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr) {
            eprintln!("fuzz_one error (continuing): {e:?}");
        }
        if last_sample.elapsed() >= Duration::from_secs(1) {
            peak_kb = peak_kb.max(sample_tree_rss_kb());
            last_sample = Instant::now();
        }
    }
    peak_kb = peak_kb.max(sample_tree_rss_kb());

    // --- write stats.json with real edges_covered and child-inclusive peak RAM ---
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    let execs = *state.executions();
    let corpus = state.corpus().count();
    let sols = state.solutions().count();
    let edges_covered = state
        .named_metadata::<MapFeedbackMetadata<u8>>("shared_mem")
        .map(|m| m.num_covered_map_indexes)
        .unwrap_or(0);
    let ttf = earliest_mtime(&crashes_dir).map(|m| m.saturating_sub(proc_start));
    let peak_ram_mb = (peak_kb as f64) / 1024.0;

    let stats = format!(
        "{{\"mode\":\"{}\",\"execs_done\":{},\"execs_per_sec\":{:.2},\"elapsed_sec\":{:.1},\
         \"edges_covered\":{},\"corpus_entries\":{},\"solutions\":{},\
         \"time_to_first_finding_sec\":{},\"peak_ram_mb\":{:.1}}}",
        mode,
        execs,
        execs as f64 / elapsed,
        elapsed,
        edges_covered,
        corpus,
        sols,
        ttf.map(|t| t.to_string()).unwrap_or_else(|| "null".into()),
        peak_ram_mb
    );
    std::fs::write(PathBuf::from(&out).join("stats.json"), &stats).ok();
    println!(
        "[fzxfuzz:{mode}] execs={execs} eps={:.1} edges={edges_covered} corpus={corpus} solutions={sols} peak_ram={peak_ram_mb:.1}MB",
        execs as f64 / elapsed
    );
    // Cleanly reap forkserver children (e.g., httpd installs signal handlers that
    // ignore SIGTERM during ForkserverExecutor::drop, causing waitpid hangs).
    terminate_direct_children();
    std::process::exit(0);
}

fn terminate_direct_children() {
    let my_pid = std::process::id();
    let task_dir = format!("/proc/{my_pid}/task");
    if let Ok(rd) = std::fs::read_dir(task_dir) {
        for entry in rd.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(txt) = std::fs::read_to_string(children_path) {
                for tok in txt.split_whitespace() {
                    let _ = std::process::Command::new("kill")
                        .args(["-9", tok])
                        .status();
                }
            }
        }
    }
}

/// Measure combined RSS (in KiB) of this fuzzer process AND its active
/// descendant QEMU/forkserver processes using `/proc` (safe Linux-native).
fn sample_tree_rss_kb() -> u64 {
    let my_pid = std::process::id();
    let mut visited = BTreeSet::new();
    let mut stack = vec![my_pid];
    let mut total_kb = 0u64;

    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) {
            continue;
        }
        total_kb = total_kb.saturating_add(read_proc_mem_kb(pid));
        let task_dir = format!("/proc/{pid}/task");
        if let Ok(rd) = std::fs::read_dir(task_dir) {
            for entry in rd.flatten() {
                let children_path = entry.path().join("children");
                if let Ok(txt) = std::fs::read_to_string(children_path) {
                    for tok in txt.split_whitespace() {
                        if let Ok(cpid) = tok.parse::<u32>() {
                            stack.push(cpid);
                        }
                    }
                }
            }
        }
    }
    total_kb
}

fn read_proc_mem_kb(pid: u32) -> u64 {
    let status = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let mut hwm = 0u64;
    let mut rss = 0u64;
    for line in status.lines() {
        if line.starts_with("VmHWM:") {
            hwm = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        } else if line.starts_with("VmRSS:") {
            rss = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    if hwm > 0 { hwm } else { rss }
}

fn earliest_mtime(dir: &std::path::Path) -> Option<u64> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut best: Option<u64> = None;
    for e in rd.flatten() {
        let name = e.file_name();
        let n = name.to_string_lossy();
        if n.starts_with('.') || n.ends_with(".metadata") {
            continue;
        }
        if let Ok(md) = e.metadata() {
            if let Ok(mt) = md.modified() {
                if let Ok(d) = mt.duration_since(UNIX_EPOCH) {
                    let s = d.as_secs();
                    best = Some(best.map_or(s, |b| b.min(s)));
                }
            }
        }
    }
    best
}
