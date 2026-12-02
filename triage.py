#!/usr/bin/env python3
"""
triage.py -- turn raw AFL++ crashes/hangs into confirmed, de-duplicated,
classified, reachability-assessed findings (constraint C6).

For each saved crash/hang we:
  1. REPLAY on a fresh qemu-arm process (no fuzzer state) and confirm it still
     faults -- unreproducible noise is dropped.
  2. ROOT-CAUSE DE-DUP by (oracle tag, faulting PC) so N inputs hitting one bug
     collapse to a single finding.
  3. MINIMIZE with afl-tmin (preserving the fault), falling back to the raw
     input if tmin cannot.
  4. CLASSIFY to a CWE and split REACHABILITY (config-gated? network? and, for
     httpd, pre/post-auth per the harness label).
  5. EMIT findings/<id>/ { min_input.bin, repro.sh, finding.json }.

Offline, stdlib only. Usage: see run.sh.
"""
import argparse, os, re, json, glob, subprocess, shutil, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
AQT  = os.path.join(HERE, "third_party/AFLplusplus/afl-qemu-trace")
TMIN = os.path.join(HERE, "third_party/AFLplusplus/afl-tmin")
PRELOAD = "/lib/liboracle.so"

ORACLE_RE = re.compile(r"\[ORACLE:([A-Z_]+)\](?:.*?pc=0x([0-9a-fA-F]+))?", re.S)

CWE = {
    "CMD_INJECTION": ("CWE-78",  "OS Command Injection"),
    "SIGSEGV":       ("CWE-787", "Out-of-bounds Write / memory corruption"),
    "SIGBUS":        ("CWE-787", "Misaligned / out-of-bounds access"),
    "SIGABRT":       ("CWE-617", "Reachable assertion / abort"),
    "DOS":           ("CWE-835", "Loop with unreachable exit (DoS)"),
}

def guest_env(mode, desock):
    se = [f"LD_PRELOAD={PRELOAD}", f"ORACLE_MODE={mode}"]
    se.append("ORACLE_DESOCK=1" if desock else "ORACLE_STDIN_TARGET=1")
    env = dict(os.environ)
    env["QEMU_LD_PREFIX"] = ROOTFS
    env["QEMU_SET_ENV"] = ",".join(se)
    return env

def replay(target, data, mode, desock, timeout):
    """Return dict: reproduced, kind, tag, pc, signal, timed_out."""
    try:
        p = subprocess.run([AQT, target], input=data,
                           env=guest_env(mode, desock),
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           timeout=timeout)
        err = p.stderr.decode("latin1", "replace")
        m = ORACLE_RE.search(err)
        tag = m.group(1) if m else None
        pc  = m.group(2) if (m and m.group(2)) else None
        sig = -p.returncode if p.returncode < 0 else 0
        crashed = sig != 0 or tag not in (None,)
        return dict(reproduced=crashed, kind="crash" if crashed else "none",
                    tag=tag, pc=pc, signal=sig, timed_out=False)
    except subprocess.TimeoutExpired:
        return dict(reproduced=True, kind="hang", tag="DOS", pc=None,
                    signal=0, timed_out=True)

def minimize(target, src, dst, mode, desock, timeout):
    env = dict(os.environ)
    env.update(QEMU_LD_PREFIX=ROOTFS, AFL_PRELOAD=PRELOAD, ORACLE_MODE=mode,
               AFL_SKIP_BIN_CHECK="1", AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1")
    env["ORACLE_DESOCK" if desock else "ORACLE_STDIN_TARGET"] = "1"
    try:
        subprocess.run([TMIN, "-Q", "-i", src, "-o", dst, "--", target],
                       env=env, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=timeout)
        if os.path.exists(dst) and os.path.getsize(dst) > 0:
            return True
    except Exception:
        pass
    shutil.copyfile(src, dst)   # fall back to the raw input
    return False

def cfg_gated(data, mode):
    """NOVEL layout [cfg_len:2 BE][cfg][payload]: gated if a non-zero steering
    prefix is present (the bug needed a specific config state)."""
    if mode != "novel" or len(data) < 2:
        return False
    clen = (data[0] << 8) | data[1]
    return 0 < clen <= len(data) - 2 and any(b != 0 for b in data[2:2+clen])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--mode", default="novel")
    ap.add_argument("--desock", action="store_true")
    ap.add_argument("--findings", required=True)
    ap.add_argument("--auth-label", default="pre-auth",
                    help="reachability label for behind-auth targets")
    ap.add_argument("--tmin-timeout", type=int, default=60)
    a = ap.parse_args()
    global ROOTFS; ROOTFS = a.rootfs

    crashes = sorted(glob.glob(os.path.join(a.out, "*", "crashes", "id:*")))
    hangs   = sorted(glob.glob(os.path.join(a.out, "*", "hangs",   "id:*")))
    os.makedirs(a.findings, exist_ok=True)

    seen, findings = {}, []
    for path, is_hang in [(c, False) for c in crashes] + [(h, True) for h in hangs]:
        data = open(path, "rb").read()
        r = replay(a.target, data, a.mode, a.desock,
                   timeout=2 if is_hang else 5)
        if not r["reproduced"]:
            continue
        key = f'{r["tag"] or "SIG"+str(r["signal"])}:{r["pc"] or "?"}'
        if key in seen:                         # root-cause de-dup
            seen[key]["dupes"] += 1
            continue

        fid = hashlib.sha1(key.encode()).hexdigest()[:10]
        fdir = os.path.join(a.findings, fid)
        os.makedirs(fdir, exist_ok=True)
        minp = os.path.join(fdir, "min_input.bin")
        did_min = False if is_hang else minimize(
            a.target, path, minp, a.mode, a.desock, a.tmin_timeout)
        if is_hang or not os.path.exists(minp):
            shutil.copyfile(path, minp)
        mdata = open(minp, "rb").read()

        cwe, desc = CWE.get(r["tag"] or "DOS", ("CWE-noinfo", "unclassified"))
        rec = dict(id=fid, key=key, tag=r["tag"], cwe=cwe, description=desc,
                   kind=r["kind"], pc=r["pc"], signal=r["signal"],
                   minimized=did_min, min_bytes=len(mdata), dupes=1,
                   reachability=dict(
                       vector="network (HTTP request)",
                       auth=a.auth_label,
                       config_gated=cfg_gated(mdata, a.mode)),
                   origin=os.path.relpath(path, HERE))
        seen[key] = rec
        findings.append(rec)

        # self-contained reproducer
        se = f"LD_PRELOAD={PRELOAD},ORACLE_MODE={a.mode}," + \
             ("ORACLE_DESOCK=1" if a.desock else "ORACLE_STDIN_TARGET=1")
        with open(os.path.join(fdir, "repro.sh"), "w") as f:
            f.write("#!/usr/bin/env bash\n# reproduces finding %s (%s / %s)\n"
                    % (fid, r["tag"], cwe))
            f.write('HERE="$(cd "$(dirname "$0")" && pwd)"\n')
            f.write(f'export QEMU_LD_PREFIX="{a.rootfs}"\n')
            f.write(f'export QEMU_SET_ENV="{se}"\n')
            f.write(f'"{AQT}" "{a.target}" < "$HERE/min_input.bin"\n')
            f.write('echo "exit: $? (expect signal death or [ORACLE:...] above)"\n')
        os.chmod(os.path.join(fdir, "repro.sh"), 0o755)
        json.dump(rec, open(os.path.join(fdir, "finding.json"), "w"), indent=2)

    # keep dupe counts fresh
    for rec in findings:
        rec["dupes"] = seen[rec["key"]]["dupes"]
        json.dump(rec, open(os.path.join(a.findings, rec["id"],
                  "finding.json"), "w"), indent=2)

    summary = dict(total_raw=len(crashes)+len(hangs), findings=len(findings),
                   items=findings)
    json.dump(summary, open(os.path.join(a.findings, "summary.json"), "w"),
              indent=2)
    print(f"[triage] raw={len(crashes)} crashes + {len(hangs)} hangs "
          f"-> {len(findings)} unique findings")
    for r in findings:
        print(f"  {r['id']}  {r['tag']:<13} {r['cwe']:<9} "
              f"pc={r['pc']}  min={r['min_bytes']}B  "
              f"cfg_gated={r['reachability']['config_gated']}  x{r['dupes']}")

if __name__ == "__main__":
    main()
