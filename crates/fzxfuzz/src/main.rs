//! fzxfuzz -- LibAFL forkserver fuzzer for the ARM uClibc target.
//!
//! Engine: LibAFL `ForkserverExecutor` -> afl-qemu-trace (ARM user-mode qemu),
//! with the C `liboracle.so` preloaded into the GUEST via QEMU_SET_ENV. The
//! novel config-channel seam and the oracles live in that shim; this binary is
//! the coverage-guided loop that mutates the `[cfg-prefix | HTTP payload]`
//! input. BASELINE vs NOVEL differ only by ORACLE_MODE in the guest env.
use core::time::Duration;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
    events::SimpleEventManager,
    executors::forkserver::ForkserverExecutor,
    feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::BytesInput,
    monitors::SimpleMonitor,
    mutators::{havoc_mutations, tokens_mutations, StdScheduledMutator, Tokens},
    observers::{ConstMapObserver, HitcountsMapObserver, TimeObserver},
    schedulers::QueueScheduler,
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
    let target = req(&args, "--target");
    let rootfs = req(&args, "--rootfs");
    let seeds = req(&args, "--seeds");
    let out = req(&args, "--out");
    let secs: u64 = opt(&args, "--time").and_then(|s| s.parse().ok()).unwrap_or(60);
    let hang: u64 = opt(&args, "--hang").and_then(|s| s.parse().ok()).unwrap_or(2000);
    let desock = flag(&args, "--desock");
    let aqt = opt(&args, "--aqt")
        .unwrap_or_else(|| "third_party/AFLplusplus/afl-qemu-trace".into());

    // --- guest environment: afl-qemu-trace + target inherit this process env.
    std::env::set_var("QEMU_LD_PREFIX", &rootfs);
    let mut guest = format!("LD_PRELOAD=/lib/liboracle.so,ORACLE_MODE={mode}");
    guest.push_str(if desock { ",ORACLE_DESOCK=1" } else { ",ORACLE_STDIN_TARGET=1" });
    std::env::set_var("QEMU_SET_ENV", &guest);
    // instrument library code too, so the config-branch coverage inside
    // liboracle.so feeds the scheduler (the whole point of the novel seam).
    std::env::set_var("AFL_INST_LIBS", "1");
    std::env::set_var("AFL_MAP_SIZE", MAP_SIZE.to_string());
    // Deferred forkserver: snapshot AFTER httpd's (slow) init at the top of its
    // serve loop, so each exec only runs request handling. The address is
    // httpd's PC right after listen() returns (liboracle logs it under
    // ORACLE_DEBUG); huge throughput win on the real daemon.
    if let Some(ep) = opt(&args, "--entrypoint") {
        std::env::set_var("AFL_ENTRYPOINT", &ep);
        eprintln!("[fzxfuzz] deferred forkserver AFL_ENTRYPOINT={ep}");
    }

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
    ));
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

    // Structure-aware mutation: load an AFL-style token dictionary (real
    // endpoint paths + field names mined from the firmware) so havoc splices
    // in meaningful tokens and reaches /goform handlers faster. One token per
    // line in the --tokens file; '#' comments ignored.
    if let Some(tp) = opt(&args, "--tokens") {
        let mut toks = Tokens::new();
        let mut n = 0usize;
        if let Ok(txt) = std::fs::read_to_string(&tp) {
            for line in txt.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') { continue; }
                if toks.add_token(&t.as_bytes().to_vec()) { n += 1; }
            }
        }
        let _ = state.add_metadata(toks);
        eprintln!("[fzxfuzz] loaded {n} structure tokens from {tp}");
    }

    let scheduler = QueueScheduler::new();
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let monitor = SimpleMonitor::new(|s| println!("{s}"));
    let mut mgr = SimpleEventManager::new(monitor);

    let mut executor = ForkserverExecutor::builder()
        .program(&aqt)
        .arg(&target)
        .debug_child(false)
        .is_persistent(false)
        .timeout(Duration::from_millis(hang))
        .shmem_provider(&mut shmem_provider)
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

    let mutator = StdScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
    let mut stages = tuple_list!(StdMutationalStage::new(mutator));

    // --- time-bounded loop (fair equal-time baseline vs novel) ---
    let proc_start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let start = Instant::now();
    let budget = Duration::from_secs(secs);
    while start.elapsed() < budget {
        if let Err(e) = fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr) {
            eprintln!("fuzz_one error (continuing): {e:?}");
        }
    }

    // --- write stats.json for metrics.py-equivalent aggregation ---
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    let execs = *state.executions();
    let corpus = state.corpus().count();
    let sols = state.solutions().count();
    let ttf = earliest_mtime(&crashes_dir).map(|m| m.saturating_sub(proc_start));
    let stats = format!(
        "{{\"execs_done\":{},\"execs_per_sec\":{:.2},\"elapsed_sec\":{:.1},\
         \"corpus_entries\":{},\"solutions\":{},\"time_to_first_finding_sec\":{},\
         \"peak_ram_mb\":{}}}",
        execs,
        execs as f64 / elapsed,
        elapsed,
        corpus,
        sols,
        ttf.map(|t| t.to_string()).unwrap_or_else(|| "null".into()),
        peak_ram_mb()
    );
    std::fs::write(PathBuf::from(&out).join("stats.json"), &stats).ok();
    println!("[fzxfuzz:{mode}] execs={execs} eps={:.0} corpus={corpus} solutions={sols}",
             execs as f64 / elapsed);
}

fn peak_ram_mb() -> u64 {
    // orchestrator peak RSS (VmHWM); the qemu children run separately.
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for l in s.lines() {
            if l.starts_with("VmHWM") {
                if let Some(kb) = l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()) {
                    return kb / 1024;
                }
            }
        }
    }
    0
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
