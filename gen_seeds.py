#!/usr/bin/env python3
"""
gen_seeds.py -- derive fuzzing seeds OFFLINE from the firmware itself (C4):
the web UI under webroot_ro and the endpoint strings baked into httpd. We do
NOT ship random seeds -- real endpoint paths + field names let the mutator get
past the first parser into handler logic quickly.

NOVEL seeds are wrapped with the config-control prefix [cfg_len:2 BE][cfg]
consumed by liboracle's co-fuzzing seam; BASELINE seeds are the raw payloads.
"""
import os, re, sys, glob, argparse

def discover(rootfs):
    paths, fields = set(), set()
    # endpoints baked into the httpd binary
    httpd = os.path.join(rootfs, "bin", "httpd")
    if os.path.exists(httpd):
        blob = open(httpd, "rb").read()
        for m in re.findall(rb"/goform/[A-Za-z0-9_]+", blob):
            paths.add(m.decode())
        for m in re.findall(rb"\b[a-z][a-zA-Z0-9_]{2,18}\b", blob):
            pass  # too noisy from the binary; fields come from the UI below
    # endpoints + field names from the shipped UI
    for f in glob.glob(os.path.join(rootfs, "webroot_ro", "**", "*"), recursive=True):
        if not os.path.isfile(f):
            continue
        try:
            t = open(f, "rb").read().decode("latin1", "replace")
        except Exception:
            continue
        for m in re.findall(r"/goform/[A-Za-z0-9_]+", t):
            paths.add(m)
        for m in re.findall(r'name=["\']([A-Za-z0-9_]{2,24})["\']', t):
            fields.add(m)
    return sorted(paths) or ["/goform/getProduct"], sorted(fields)[:12] or ["mac", "time"]

def payloads(paths, fields):
    body = "&".join(f"{k}=1" for k in fields[:6]) or "a=1"
    for p in paths:
        yield f"GET {p} HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n".encode()
        yield (f"POST {p} HTTP/1.1\r\nHost: 192.168.0.1\r\n"
               f"Content-Length: {len(body)}\r\n\r\n{body}").encode()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--novel", action="store_true",
                    help="wrap seeds with the config-control prefix")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    paths, fields = discover(a.rootfs)
    n = 0
    for pl in payloads(paths, fields):
        if a.novel:
            # 4-byte config-control prefix, zeroed = 'use sane defaults' start;
            # the fuzzer mutates these bytes to explore config-gated paths.
            cfg = b"\x00\x00\x00\x00"
            pl = len(cfg).to_bytes(2, "big") + cfg + pl
        open(os.path.join(a.out, f"seed_{n:03d}"), "wb").write(pl)
        n += 1
    print(f"[seeds] {n} seeds from {len(paths)} endpoints, "
          f"{len(fields)} fields -> {a.out} (novel={a.novel})")

if __name__ == "__main__":
    main()
