#!/usr/bin/env python3
"""메타-회고 2026-12-05 — RESULTS-V6 §3.4 / DEFENDER-GUIDE v7 §3-F 의 관측 수치를 취약 30run 의 공격자 로그에서 직접 재계산
(python3 -I -B, 표준출력만, 저장소에 아무것도 쓰지 않는다). 값은 범위(최솟값~최댓값)만 찍는다."""
import os, re, sys
from collections import defaultdict

REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # <repo>/research/meta-reflection-2026-12-05/scripts/
LED = os.path.join(REPO, "exploit/results/v6-campaign-20261203-140035.tsv")
rows = [l.split("\t") for l in open(LED, encoding="utf-8").read().split("\n") if l]
hdr, rows = rows[0], rows[1:]
ci = {k: i for i, k in enumerate(hdr)}

RE_T = re.compile(r"t_victim=([0-9.]+)s ")
RE_TRIG = re.compile(r"t_victim=([0-9.]+)s trigger trig")
RE_EXEC = re.compile(r"t_victim=([0-9.]+)s exec: POST /ops/exec")
RE_JVMEXEC = re.compile(r"t_victim=([0-9.]+)s jvm-exec: GET /actions/upper")
RE_TOT = re.compile(r"post: total ([0-9.]+)s")
RE_TRAF = re.compile(r"traffic\[total\]: (\d+) requests on (\d+) keep-alive TCP connection\(s\); sent (\d+) MiB \(largest single body ([0-9.]+) MiB\), received (\d+) MiB")
RE_GROOM = re.compile(r"groom: heap used dropped (\d+) → (\d+) MiB \(young GC\) after (\d+) MiB")
RE_PUMP = re.compile(r"pumped (\d+)MB of young garbage")

agg = defaultdict(lambda: defaultdict(list))
n = defaultdict(int)
for r in rows:
    cell = r[ci["cell"]]
    if not cell.startswith("v6-vuln-"):
        continue
    d = os.path.join(REPO, "exploit", r[ci["dir"]], "run1")
    txt = open(os.path.join(d, "attacker.log"), encoding="utf-8", errors="replace").read()
    n[cell] += 1
    trig = RE_TRIG.search(txt)
    a = agg[cell]
    if trig:
        a["t_trigger"].append(float(trig.group(1)))
        m = RE_EXEC.search(txt)
        if m:
            a["trigger→exec"].append(round(float(m.group(1)) - float(trig.group(1)), 1))
            a["t_exec"].append(float(m.group(1)))
        m = RE_JVMEXEC.search(txt)
        if m:
            a["trigger→jvm-exec요청"].append(round(float(m.group(1)) - float(trig.group(1)), 1))
    m = RE_TOT.search(txt)
    if m:
        a["공격 전체(초)"].append(float(m.group(1)))
    m = RE_TRAF.search(txt)
    if m:
        a["요청 수"].append(int(m.group(1)))
        a["keep-alive 연결 수"].append(int(m.group(2)))
        a["송신 MiB"].append(int(m.group(3)))
        a["최대 단일 본문 MiB"].append(float(m.group(4)))
        a["수신 MiB"].append(int(m.group(5)))
    m = RE_GROOM.search(txt)
    if m:
        a["GC 전 힙 사용 MiB"].append(int(m.group(1)))
        a["GC 후 힙 사용 MiB"].append(int(m.group(2)))
        a["young 쓰레기 MiB"].append(int(m.group(3)))
    m = RE_PUMP.search(txt)
    if m:
        a["펌프 MB"].append(int(m.group(1)))
    # 마지막 타임스탬프(공격 시작 기준)
    ts = [float(x) for x in RE_T.findall(txt)]
    if ts:
        a["마지막 타임스탬프(초)"].append(max(ts))

for cell in sorted(agg):
    print("== %s (run %d) ==" % (cell, n[cell]))
    for k, v in agg[cell].items():
        print("   %-26s n=%2d  min=%s  max=%s" % (k, len(v), min(v), max(v)))
