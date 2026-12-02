#!/usr/bin/env python3
"""
metrics.py -- collect the C2/C3 numbers AFL++ leaves behind into metrics.json:
execs/sec, edges covered, time-to-first-finding, and host spec for organizer
throughput normalization. Reads each campaign's fuzzer_stats + crash mtimes.
"""
import os, json, glob, argparse, multiprocessing

def host():
    mem = 0
    try:
        for l in open("/proc/meminfo"):
            if l.startswith("MemTotal"):
                mem = int(l.split()[1]) // 1024
                break
    except Exception:
        pass
    model = ""
    try:
        for l in open("/proc/cpuinfo"):
            if "model name" in l:
                model = l.split(":", 1)[1].strip(); break
    except Exception:
        pass
    return dict(cpu=model, cores=multiprocessing.cpu_count(),
                ram_mb=mem, gpu=0)

def stats(out):
    fs = glob.glob(os.path.join(out, "*", "fuzzer_stats"))
    if not fs:
        return None
    d = {}
    for l in open(fs[0]):
        if ":" in l:
            k, v = l.split(":", 1); d[k.strip()] = v.strip()
    start = int(d.get("start_time", "0") or 0)
    # earliest saved crash/hang mtime -> time to first finding
    items = glob.glob(os.path.join(out, "*", "crashes", "id:*")) + \
            glob.glob(os.path.join(out, "*", "hangs", "id:*"))
    ttf = None
    if items and start:
        ttf = int(min(os.path.getmtime(p) for p in items) - start)
    return dict(
        execs_per_sec=float(d.get("execs_per_sec", 0) or 0),
        execs_done=int(d.get("execs_done", 0) or 0),
        edges_covered=int(d.get("edges_found", d.get("bitmap_cvg", "0").rstrip("%") or 0) or 0),
        saved_crashes=int(d.get("saved_crashes", 0) or 0),
        saved_hangs=int(d.get("saved_hangs", 0) or 0),
        time_to_first_finding_sec=ttf)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline")
    ap.add_argument("--novel")
    ap.add_argument("--peak-ram-mb-baseline", type=int, default=None)
    ap.add_argument("--peak-ram-mb-novel", type=int, default=None)
    ap.add_argument("--findings")
    ap.add_argument("--o", required=True)
    a = ap.parse_args()

    m = dict(hardware=host(), campaigns={})
    if a.baseline and (s := stats(a.baseline)):
        s["peak_ram_mb"] = a.peak_ram_mb_baseline
        m["campaigns"]["baseline"] = s
    if a.novel and (s := stats(a.novel)):
        s["peak_ram_mb"] = a.peak_ram_mb_novel
        m["campaigns"]["novel"] = s
    if a.findings and os.path.exists(os.path.join(a.findings, "summary.json")):
        m["triage"] = json.load(open(os.path.join(a.findings, "summary.json")))
    json.dump(m, open(a.o, "w"), indent=2)
    print(json.dumps(m["campaigns"], indent=2))
    print(f"[metrics] -> {a.o}  host={m['hardware']['cores']}c/"
          f"{m['hardware']['ram_mb']}MB gpu=0")

if __name__ == "__main__":
    main()
