#!/usr/bin/env python3
"""V-6 schedule: 10 blocks x 9 cells, permuted per block (seed 20261202) — PREREG-V6-2026-12-02 §3.

A cell is (condition x chain x chain-6 method); every block holds all nine, so slow drift on the node
(image cache, load, time of day) is spread across cells instead of landing on one of them.
Run:  python3 research/schedules/make_v6.py            → research/schedules/v6-2026-12-02.json
"""
import json, os, random

SEED, BLOCKS, N = 20261202, 10, 10
# condition → (runner mode, image digest from research/image-digests-2026-11-23.txt)
CONDS = {"vuln": ("vuln", "eclipse-temurin:17.0.21_9-jdk-jammy", "sha256:acf46b4e646df812fd95c54669bc80d44acef68f0bde1dd420ea47897de0d637"),
         "mitig": ("mitig", "eclipse-temurin:17.0.21_9-jdk-jammy", "sha256:acf46b4e646df812fd95c54669bc80d44acef68f0bde1dd420ea47897de0d637"),
         "patched": ("patched", "eclipse-temurin:17.0.21.1_2-jdk-jammy", "sha256:39a7842fefd685466676073a9507666c82e983af8936551c8c3cf825442a123a")}
# chain-6 method only matters once corruption is observed; the controls carry both so the design is a full factorial
CELLS = {"c5": ("chain 5 (token → /ops/exec)", "--goal token"),
         "c6o": ("chain 6, Runtime found by asking the victim", "--goal jvm --runtime-pick oracle"),
         "c6b": ("chain 6, Runtime found by build constants", "--goal jvm --runtime-pick build")}
assert len(CONDS) * len(CELLS) == 9, "9 cells: 3 conditions x (chain 5, chain 6 oracle, chain 6 build)"

rng = random.Random(SEED)
entries = []
for b in range(1, BLOCKS + 1):
    order = [(c, k) for c in CONDS for k in CELLS]
    rng.shuffle(order)
    for seq, (cond, k) in enumerate(order, 1):
        entries.append({"id": "v6-b%02d-%s-%s" % (b, cond, k), "block": b, "seq": seq, "condition": cond, "cell": k,
                        "mode": CONDS[cond][0], "tag": "v6-%s-%s" % (cond, k), "atk_args": CELLS[k][1]})
out = {"run_id": "v6-2026-12-02", "seed": SEED, "blocks": BLOCKS, "n_per_cell": N,
       "unit": "one run = fresh victim pod/JVM (exploit/j4s_rce.sh <mode> 1), verdict by exploit/verdict.py",
       "images": {c: {"image": v[1], "digest": v[2]} for c, v in CONDS.items()},
       "victim_flags": {"vuln": "-Xms2g -Xmx2g -XX:G1HeapRegionSize=1m -Xlog:gc:file=/tmp/gc.log",
                        "mitig": "-Xms2g -Xmx2g -XX:G1HeapRegionSize=1m -Xlog:gc:file=/tmp/gc.log -XX:-UseBASE64Intrinsics",
                        "patched": "-Xms2g -Xmx2g -XX:G1HeapRegionSize=1m -Xlog:gc:file=/tmp/gc.log"},
       "cells": {k: v[0] for k, v in CELLS.items()}, "entries": entries}
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "v6-2026-12-02.json")
json.dump(out, open(p, "w"), indent=1)
open(p, "a").write("\n")
print("wrote %s: %d entries (%d blocks x %d cells, N=%d)" % (p, len(entries), BLOCKS, len(CONDS) * len(CELLS), N))
