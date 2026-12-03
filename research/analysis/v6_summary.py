#!/usr/bin/env python3
"""트랙 V-6 결과 집계 — research/PREREG-V6-2026-12-02.md §5 그대로 (칸별, 합산 없음).

입력은 `exploit/results/rce-v6-<조건>-<칸>-<시각>/run*/` 의 `verdict.json`·`evidence.tsv` 와 스케줄 JSON.
칸(조건 × 체인 × 체인 6 방식)은 디렉터리 이름이 아니라 **증거에 기록된 실제 실행 조건**(mode·victim_opts·attacker_args)에서
읽고, 둘이 다르면 `LABEL-MISMATCH` 로 표시한다.

1차 지표: k = 그 칸의 체인이 PASS 인 유효 run 수, n = 그 칸의 유효 run(`overall` 이 INVALID 인 run 제외) 전체.
NOT_TESTED 는 통과 아님으로 분모에 들어간다. 95% Wilson 구간. 2차 지표는 보고용이며 1차 판정을 바꾸지 않는다.
하네스 실패 run(공격자 미시작·출력 스트림 절단 — 피해자가 살아 있을 때; 구동 스크립트가 재실행한다)은 어느 분모에도
들어가지 않고 건수만 적는다. 피해자가 죽은 INVALID run은 기록만 하고 분모에서 빠진다(사전등록 §6, 한도 3).

usage: python3 research/analysis/v6_summary.py [--results exploit/results] [--schedule research/schedules/v6-2026-12-02.json] [--all]
"""
import argparse, base64, glob, json, math, os, re, sys
from collections import OrderedDict

DIR = re.compile(r"rce-v6-(vuln|mitig|patched)-(c5|c6o|c6b)-\d{8}-\d{6}(?:-\d+)?$")
CELL_ORDER = ["vuln-c5", "vuln-c6o", "vuln-c6b", "mitig-c5", "mitig-c6o", "mitig-c6b", "patched-c5", "patched-c6o", "patched-c6b"]
COND_KO = {"vuln": "취약 · 17.0.21+9", "mitig": "완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics", "patched": "패치 · 17.0.21.1+2"}
CELL_KO = {"c5": "체인 5", "c6o": "체인 6 · oracle", "c6b": "체인 6 · 빌드 상수"}
AXIS = {"c5": "CHAIN5_TOKEN_EXEC", "c6o": "CHAIN6_JVM_EXEC", "c6b": "CHAIN6_JVM_EXEC"}
CHAIN_AXES = ("CHAIN5_TOKEN_EXEC", "CHAIN6_JVM_EXEC", "CROSS_OBJECT_WRITE")
VERDICTS = ("PASS", "FAIL", "INVALID", "NOT_TESTED")
NODE = "dfirtx-worker-dev03"                       # 사전등록 §1 — 단일 노드


def load_tsv(path):
    e = {}
    with open(path, "rb") as f:
        for line in f.read().split(b"\n"):
            if line:
                k, _, v = line.partition(b"\t")
                try:
                    e[k.decode()] = base64.b64decode(v).decode("utf-8", "replace") if v else ""
                except Exception:
                    e[k.decode()] = None
    return e


def cell_from_evidence(ev):
    """증거에 기록된 실행 조건 → 칸. 인식 못 하면 None."""
    mode = ev.get("mode")
    args = ev.get("attacker_args") or ""
    opts = ev.get("victim_opts") or ""
    if mode not in COND_KO or (mode == "mitig") != ("-XX:-UseBASE64Intrinsics" in opts):
        return None
    if "--goal token" in args:
        return "%s-c5" % mode
    if "--goal jvm" in args and "--runtime-pick oracle" in args:
        return "%s-c6o" % mode
    if "--goal jvm" in args and ("--runtime-pick build" in args or "--runtime-pick" not in args):
        return "%s-c6b" % mode
    return None


def norm(s):
    return " ".join((s or "").split())             # 플래그 묶음 비교용(끝의 빈칸 등을 무시)


def chains(r):
    """run 의 네 축 상태. 러너 폴백 판정(`chains` 없음)이어도 죽지 않는다."""
    return r["v"].get("chains") or {}


def is_harness(r):
    """구동 스크립트가 재실행한 run: 공격자 미시작(attacker.log 없음 또는 META 없음)·출력 스트림 절단 — 피해자가 살아 있을 때.
    피해자가 죽은 채 끊긴 run은 재실행하지 않고 INVALID·사망으로 기록한다(사전등록 §6)."""
    return (bool(r["v"].get("harness_failure")) or not r["attacker_log"]) and chains(r).get("VICTIM_ALIVE") != "FAIL"


def axis_reasons(v, axis):
    for r in v.get("reasons", []):
        if r.startswith(axis + ":"):
            return r[len(axis) + 2:]
    return ""


def wilson(k, n, z=1.959964):
    """Wilson score 95% 구간. n=0 이면 None."""
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def pct(k, n):
    return "–" if not n else "%d/%d (%.0f%%)" % (k, n, 100.0 * k / n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="exploit/results")
    ap.add_argument("--schedule", default="research/schedules/v6-2026-12-02.json")
    ap.add_argument("--all", action="store_true", help="run 단위 목록도 출력")
    a = ap.parse_args()
    sched = json.load(open(a.schedule, encoding="utf-8")) if os.path.exists(a.schedule) else None
    runs, problems = [], []
    for d in sorted(glob.glob(os.path.join(a.results, "rce-v6-*"))):
        name = os.path.basename(d)
        m = DIR.match(name)
        if not m:
            if os.path.isdir(d):
                problems.append("%s: 등록된 이름 형식(rce-v6-<조건>-<칸>-<시각>)이 아님 — 집계하지 않았다" % name)
            continue
        for rd in sorted(glob.glob(os.path.join(d, "run*"))):
            if not os.path.isdir(rd):
                continue
            vp = os.path.join(rd, "verdict.json")
            if not os.path.exists(vp):
                problems.append("%s: verdict.json 없음" % os.path.relpath(rd, a.results))
                continue
            v = json.load(open(vp, encoding="utf-8"))
            ev = load_tsv(os.path.join(rd, "evidence.tsv")) if os.path.exists(os.path.join(rd, "evidence.tsv")) else {}
            labelled = "%s-%s" % (m.group(1), m.group(2))
            started = os.path.exists(os.path.join(rd, "attacker.log"))
            actual = cell_from_evidence(ev) if started else None       # 공격 전 하네스 실패 run에는 증거가 없다
            runs.append({"dir": os.path.relpath(rd, a.results), "cell": actual or labelled, "labelled": labelled,
                         "actual": actual, "label_ok": (not started) or actual == labelled, "v": v, "ev": ev,
                         "attacker_log": started})
    for r in runs:
        r["harness"] = is_harness(r)
    # ── 무결성 확인 (하네스 실패 run은 재실행되므로 대조 대상이 아니다) ──
    ids = [r["ev"].get("run_id") for r in runs if r["ev"].get("run_id") and not r["harness"]]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        problems.append("run ID 중복: %s" % ", ".join(dup))
    for r in runs:
        if r["harness"]:
            continue
        if not r["ev"]:
            problems.append("%s: 증거 파일 없음 — 러너 또는 판정기 실패" % r["dir"])
            continue
        if not r["label_ok"]:
            problems.append("%s: LABEL-MISMATCH (이름 %s, 증거 %s)" % (r["dir"], r["labelled"], r["actual"] or "인식 실패"))
        if sched and r["cell"] in CELL_ORDER:
            cond = r["cell"].split("-")[0]
            img = (r["ev"].get("image") or "").split("@")[0].replace("docker.io/library/", "")
            want = sched["images"].get(cond, {})
            got_id = (r["ev"].get("image_id") or "").split("@")[-1]     # 증거: docker.io/library/<repo>@sha256:… → sha256:…
            if got_id and want.get("digest") and got_id != want["digest"]:
                problems.append("%s: 이미지 digest 불일치 %s" % (r["dir"], got_id))
            if want.get("image") and img and want["image"] != img:
                problems.append("%s: 이미지 불일치 %s" % (r["dir"], img))
            if sched.get("victim_flags", {}).get(cond) and norm(r["ev"].get("victim_opts")) != norm(sched["victim_flags"][cond]):
                problems.append("%s: 피해자 플래그 불일치 '%s' ≠ '%s'" % (r["dir"], r["ev"].get("victim_opts"), sched["victim_flags"][cond]))
            if r["ev"].get("node") and r["ev"]["node"] != NODE:
                problems.append("%s: 노드 불일치 %s" % (r["dir"], r["ev"]["node"]))
            if r["ev"].get("remote") not in (None, "", "0"):
                problems.append("%s: 원격 모드로 실행됨(remote=%s)" % (r["dir"], r["ev"]["remote"]))
    n_attack = sum(1 for r in runs if r["attacker_log"])
    harness = [r for r in runs if r["harness"]]
    cells = OrderedDict((c, []) for c in CELL_ORDER)
    for r in runs:
        cells.setdefault(r["cell"], []).append(r)
    unexpected = [c for c in cells if c not in CELL_ORDER]

    print("| 칸 | 유효 run | PASS k | FAIL | NOT_TESTED | INVALID | **k/n (1차)** | 95% Wilson | PASS/손상 관측 (보고용) | 생존 PASS/FAIL | 쓰기 증명 PASS |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    ctrl_rows = []
    for c in CELL_ORDER:
        rs = [r for r in cells.get(c, []) if not r["harness"]]           # 하네스 실패 run은 어느 열에도 세지 않는다
        if not rs and sched is None:
            continue
        ax = AXIS[c.split("-")[1]]
        valid_rs = [r for r in rs if r["v"].get("overall") != "INVALID"]     # 사전등록 §5·§6: 유효 run = INVALID 아닌 run
        valid = len(valid_rs)
        st = [chains(r).get(ax) for r in valid_rs]
        cnt = {s: st.count(s) for s in VERDICTS}
        k = cnt["PASS"]
        n_inv = len(rs) - valid                                    # INVALID run(하네스 실패는 이미 제외) — 분모에서 빠진다
        corrupt = [r for r in valid_rs if r["v"].get("corruption") == "observed"]
        kc = sum(1 for r in corrupt if chains(r).get(ax) == "PASS")
        alive = [chains(r).get("VICTIM_ALIVE") for r in valid_rs]
        wr = [chains(r).get("CROSS_OBJECT_WRITE") for r in valid_rs]
        w = wilson(k, valid)
        ws = "[%.2f, %.2f]" % w if w else "–"
        if ax == "CHAIN5_TOKEN_EXEC":                      # 쓰기 증명은 --goal token run에서만 시도된다
            wrc = pct(wr.count("PASS"), sum(1 for x in wr if x in ("PASS", "FAIL")))
        else:
            wrc = "–"
        print("| %s · %s | %d | %d | %d | %d | %d | **%s** | %s | %s | %s | %s |" % (
            COND_KO[c.split("-")[0]], CELL_KO[c.split("-")[1]], valid, k, cnt["FAIL"], cnt["NOT_TESTED"], n_inv,
            pct(k, valid), ws, pct(kc, len(corrupt)),
            "%s/%s" % (alive.count("PASS"), alive.count("FAIL")), wrc))
        if c.split("-")[0] != "vuln":                      # 사전등록 §5.3: 세 체인 축이 모두 NOT_TESTED 인 run 수(기대 10)
            ctrl_rows.append("%s: 세 축 NOT_TESTED %d / 유효 %d, 손상 없음 %d" % (
                c, sum(1 for r in valid_rs if all(chains(r).get(x) == "NOT_TESTED" for x in CHAIN_AXES)), valid,
                sum(1 for r in valid_rs if r["v"].get("corruption") == "none")))
    for c in unexpected:
        print("| (등록 밖 칸) %s | %d | | | | | | | | | |" % (c, len(cells[c])))

    print()
    print("run %d개(공격 시작 %d, 하네스 실패 %d)%s%s" % (
        len(runs), n_attack, len(harness),
        ", 스케줄 %d항목" % len(sched["entries"]) if sched else "",
        ("; **문제: %s**" % "; ".join(problems)) if problems else ""))
    if sched:
        done = {c: sum(1 for r in cells.get(c, []) if not r["harness"]) for c in CELL_ORDER}     # 하네스 실패(재실행됨)는 세지 않는다
        short = [(c, done[c] - sched["n_per_cell"]) for c in CELL_ORDER if done[c] != sched["n_per_cell"]]
        if short:
            print("등록 분량과 다른 칸: " + ", ".join("%s %d%s" % (c, abs(x), "초과" if x > 0 else "부족") for c, x in short))
    if ctrl_rows:
        print("대조 칸(사전등록 §5.3): " + "; ".join(ctrl_rows))

    # ── 보고용 ①: 사유 분해(유효 run 만) · ⑤: 공격자 ok 주장을 피해자 증거가 뒤집은 run ──
    print("\n사유 분해 (칸 · 축 · 상태 → 사유: 건수):")
    reasons = OrderedDict()
    for c in CELL_ORDER:
        ax = AXIS[c.split("-")[1]]
        for r in cells.get(c, []):
            if r["harness"] or r["v"].get("overall") == "INVALID":
                continue
            s = chains(r).get(ax)
            if s in ("FAIL", "NOT_TESTED"):
                key = (c, s, axis_reasons(r["v"], ax) or "(사유 없음)")
                reasons[key] = reasons.get(key, 0) + 1
    for (c, s, why), n in reasons.items():
        print("  %-11s %-10s %s: %d" % (c, s, why, n))
    if not reasons:
        print("  (없음 — 모든 유효 run이 PASS)")
    flipped = [(r["cell"], ax) for c in CELL_ORDER for ax in (AXIS[c.split("-")[1]],)
               for r in cells.get(c, []) if not r["harness"] and r["v"].get("attacker_claims", {}).get(
                   {"CHAIN5_TOKEN_EXEC": "ops", "CHAIN6_JVM_EXEC": "jvm"}[ax]) == "ok" and chains(r).get(ax) != "PASS"]
    print("공격자가 ok 를 주장했는데 피해자 증거가 PASS 를 내주지 않은 run: %d건%s" % (
        len(flipped), " — " + ", ".join("%s/%s" % f for f in flipped) if flipped else ""))
    print("피해자 사망(VICTIM_ALIVE FAIL) run: %d건, 그중 체인 PASS: %d건" % (
        sum(1 for r in runs if not r["harness"] and chains(r).get("VICTIM_ALIVE") == "FAIL"),
        sum(1 for r in runs if not r["harness"] and chains(r).get("VICTIM_ALIVE") == "FAIL"
            and any(chains(r).get(ax) == "PASS" for ax in AXIS.values()))))
    over = [r["dir"] for r in runs if any(n.startswith("CHAIN") for n in r["v"].get("notes", []))]
    print("피해자 증거로 PASS(공격자는 FAILED 를 주장)한 run: %d건%s" % (len(over), " — " + ", ".join(over) if over else ""))
    inv_alive = [r["dir"] for r in runs if not r["harness"] and r["v"].get("overall") == "INVALID"
                 and chains(r).get("VICTIM_ALIVE") != "FAIL"]
    inv_dead = [r["dir"] for r in runs if not r["harness"] and r["v"].get("overall") == "INVALID"
                and chains(r).get("VICTIM_ALIVE") == "FAIL"]
    if harness:
        print("하네스 실패(공격자 미시작 또는 출력 스트림 절단 — 구동이 재실행, 분모 제외) %d건%s" % (
            len(harness), " — " + ", ".join(r["dir"] for r in harness) if len(harness) <= 10 else ""))
    if inv_alive:
        print("**INVALID(피해자 생존) %d건 — 사전등록 §6: 캠페인은 여기서 멈춰야 한다(HOLD)**" % len(inv_alive))
    if inv_dead:
        print("INVALID(피해자 사망) %d건 — 사전등록 §6: 기록되고 분모에서 빠진다(한도 3) — %s" % (len(inv_dead), ", ".join(inv_dead)))

    if a.all:
        print("\nrun 단위:")
        for r in runs:
            ch = chains(r)
            print("  %-52s %-11s %s" % (r["dir"], r["cell"], " ".join("%s=%s" % (k.replace("_TOKEN_EXEC", "").replace("_JVM_EXEC", ""), v)
                                                                      for k, v in ch.items()) + " corruption=%s%s" % (
                r["v"].get("corruption"), "  HARNESS-FAILURE" if r["harness"] else "")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
