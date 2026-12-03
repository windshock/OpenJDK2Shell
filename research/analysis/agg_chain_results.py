#!/usr/bin/env python3
"""체인 5·6 실행 결과를 조건별로 집계한다 — RESEARCH-PLAN v2.2 §3 V-6 (조건이 다른 run을 합산하지 않는다).

입력은 `exploit/results/rce-*/` 의 run 기록. 판정 원천이 둘이고, 둘은 **다른 표**로 나온다 (한 행에 섞지 않는다).
  표 1  구형 요약   `summary.txt` 의 필드로 분류한 11/24~25 실행 — 오라클 보강 전 수치. 형식·숫자는 종전 그대로.
  표 2  verdict.*   run 디렉터리에 `verdict.json` 이 있는 실행 (exploit/verdict.py). 조건은 `evidence.tsv` 에서 읽는다
        (증거가 없는 하네스 실패 run은 디렉터리 이름에서).
        run 차원 INVALID(valid_run=false)는 체인 결과로 세지 않는다 — `harness`(공격이 끝까지 이루어지지 않음) 또는
        `invalid` 꼬리표로 두 체인 열에 함께 적힌다.
        체인 상태: PASS→ok, FAIL+생존 FAIL→crashed, FAIL→failed, NOT_TESTED+사망→crash_before_chain,
        NOT_TESTED(나머지)→not_reached, INVALID→invalid. "goal excludes"로 빠진 체인(분리 실행의 설계상 제외)은 세지 않는다.
  `rce-shake*` (계측 시동 실행)는 기본 제외, `--shakedown` 으로 포함 — 측정이 아니다.

조건은 JDK 빌드·CDS·대조구분·원격 여부에 더해, 체인 6이 Runtime 미러를 찾는 방식(빌드 상수 / oracle)으로 나눈다.

usage: python3 research/analysis/agg_chain_results.py [results_dir] [--all] [--shakedown]
"""
import argparse, base64, glob, json, os, re, sys
from collections import OrderedDict

BUILDS = {"vuln": "17.0.21+9", "1708": "17.0.8+7", "17019": "17.0.19+10", "17018": "17.0.18+8"}
NAME = re.compile(r"rce-(vuln-nocds|vuln-remote|vuln|1708|17019|17018|mitig|patched)-\d{8}-\d{6}$")
ORDER = ["17.0.21+9 · CDS 기본", "17.0.21+9 · CDS 기본 · 원격", "17.0.8+7 · CDS 기본", "17.0.19+10 · CDS 기본",
         "17.0.18+8 · CDS 기본", "17.0.21+9 · CDS 끔 (-Xshare:off)",
         "완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics", "패치 · 17.0.21.1+2"]
MITIG = "완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics"
PATCHED = "패치 · 17.0.21.1+2"
CHAIN5, CHAIN6_BUILD, CHAIN6_ORACLE = "c5", "c6b", "c6o"
COLS = (CHAIN5, CHAIN6_BUILD, CHAIN6_ORACLE)


def condition(name):
    """구형 결과 디렉터리 이름에서 조건을 읽는다."""
    m = NAME.match(name)
    if not m:
        return None
    k = m.group(1)
    if k == "mitig":
        return MITIG
    if k == "patched":
        return PATCHED
    if k == "vuln-nocds":
        return "17.0.21+9 · CDS 끔 (-Xshare:off)"
    if k == "vuln-remote":                     # 공격자를 작업 PC에서 NodePort로 실행한 회차
        return "17.0.21+9 · CDS 기본 · 원격"
    return "%s · CDS 기본" % BUILDS[k]


# ───────────────────────── 구형 분류 (summary.txt 필드) ─────────────────────────

def parse(path):
    t = open(path, encoding="utf-8", errors="replace").read()
    att = {}                                    # 완화·패치는 "attacker summary: none" — 시도한 목표 없음
    for kv in ((re.search(r"attacker summary: (.*)", t) or [None, ""])[1]).split():
        if "=" in kv:
            k, v = kv.split("=", 1)
            att[k] = v
    args = (re.search(r"attacker_args='([^']*)'", t) or [None, ""])[1]
    return {
        "exit": (re.search(r"attacker_exit=(\S+)", t) or [None, None])[1],
        "att": att,
        "oracle": "--runtime-pick oracle" in args,     # attacker_args 줄이 없는 옛 요약은 빌드 상수 방식
        "canary": bool(re.search(r"canary_file_in_victim_container='[^']+'", t)),
        "token_match": bool(re.search(r"leaked=\w+ → MATCH", t)),
        "ops_exec": (re.search(r"victim ops exec count=(\d+)", t) or [None, None])[1],
        "marker": "marker file (no token, no privileged endpoint): present" in t,
        "hs_err": (re.search(r"hs_err files: (\d+)", t) or [None, "0"])[1],
        "run": (re.search(r"run=(\S+)", t) or [None, "-"])[1],
    }


def classify_legacy(r):
    """(chain5, chain6) — chain6은 실행된 방식의 열에만 값을 둔다.
    공격자 종료코드 42는 두 체인을 합친 판정이라 체인별로 쓰지 않는다. 구형 요약(공격자 요약 줄 없음)에서만 쓴다."""
    if r["exit"] == "1" and r["hs_err"] not in ("0", None):   # 체인 완결 전 사망 — 요약 줄 유무와 무관
        col = CHAIN6_ORACLE if r["oracle"] else CHAIN6_BUILD
        return "victim_crash", (col, "victim_crash")
    side5 = r["canary"] and r["token_match"] and r["ops_exec"] == "1"
    if r["att"].get("ops_token_exec") == "ok" and side5:
        c5 = "ok"
    elif not r["att"] and r["exit"] == "42" and side5:        # 11/24 체인 5 단독 배치
        c5 = "ok"
    else:
        c5 = "failed" if r["att"].get("ops_token_exec") == "FAILED" else "not_attempted"
    col = CHAIN6_ORACLE if r["oracle"] else CHAIN6_BUILD
    if r["att"].get("jvm_exec") == "ok" and r["marker"]:
        c6 = "ok"
    elif r["att"].get("jvm_exec") == "FAILED":
        c6 = "failed"
    else:
        c6 = "not_attempted"
    return c5, (col, c6)


def legacy_cell(dc):
    attempted = sum(v for k, v in dc.items() if k != "not_attempted")
    if not attempted:
        return "–"
    parts = ["%s %d" % (k, v) for k, v in sorted(dc.items(), key=lambda kv: (-kv[1], kv[0])) if k != "not_attempted"]
    s = ", ".join(parts)
    if dc.get("not_attempted") and len(dc) > 1:
        s += " (미시도 %d)" % dc["not_attempted"]
    return s


# ───────────────────────── verdict.json + evidence.tsv ─────────────────────────

def load_tsv(path):
    e = {}
    with open(path, "rb") as f:
        for line in f.read().split(b"\n"):
            if not line:
                continue
            k, _, v = line.partition(b"\t")
            try:
                e[k.decode()] = base64.b64decode(v).decode("utf-8", "replace") if v else ""
            except Exception:
                e[k.decode()] = None
    return e


def key_from_name(name):
    """결과 디렉터리 이름에서 조건 키. 증거 파일이 없는 run(공격 전 하네스 실패)에서도 조건을 읽기 위한 것이다."""
    for k in ("vuln-nocds", "vuln-remote"):
        if "-%s-" % k in name:
            return k
    for k in ("vuln", "1708", "17019", "17018", "mitig", "patched"):
        if "-%s-" % k in name:
            return k
    return None


def condition_from_evidence(name, ev):
    mode, image, opts = ev.get("mode") or "", ev.get("image") or "", ev.get("victim_opts") or ""
    k = key_from_name(name)
    if not mode:                                              # 증거가 없다(하네스 실패 run): 디렉터리 이름에서
        return condition("rce-%s-00000000-000000" % k) if k else None
    if mode == "mitig":
        return MITIG
    if mode == "patched":
        return PATCHED
    build = BUILDS.get(mode)
    if not build:                                            # img 모드: TAG(rce-<TAG>-…)가 빌드 키, 아니면 이미지 태그
        m = re.match(r"rce-([A-Za-z0-9]+)-\d{8}-\d{6}", name)
        build = BUILDS.get(m.group(1)) if m else None
        if not build:
            tag = image.split(":")[-1].replace("-jdk-jammy", "").replace("_", "+")
            build = tag if re.match(r"17\.0\.\d+(\.\d+)?\+\d+$", tag) else "(빌드 미상)"
    cds = "CDS 끔 (-Xshare:off)" if "-Xshare:off" in opts else "CDS 기본"
    if ev.get("remote") == "1":
        cds += " · 원격"
    return "%s · %s" % (build, cds)


def classify_verdict(v, axis):
    """한 run의 한 체인 축 → 집계 꼬리표. None 은 그 열에 세지 않는다(설계상 제외)."""
    if v.get("valid_run") is False or v.get("overall") == "INVALID":
        return "harness" if (v.get("attacker_exit") is None or v.get("harness_failure")) else "invalid"
    s = (v.get("chains") or {}).get(axis)
    alive = (v.get("chains") or {}).get("VICTIM_ALIVE")
    if s == "PASS":
        return "ok"
    if s == "FAIL":
        return "crashed" if alive == "FAIL" else "failed"
    if s == "INVALID":
        return "invalid"
    if any(r.startswith(axis + ": goal excludes") for r in v.get("reasons", [])):
        return None
    if v.get("victim_crashed"):
        return "crash_before_chain"
    return "not_reached"


def verdict_cell(dc):
    order = ["ok", "failed", "crashed", "crash_before_chain", "not_reached", "invalid", "harness"]
    return ", ".join("%s %d" % (k, dc[k]) for k in order if dc.get(k)) or "–"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results_dir", nargs="?", default="exploit/results")
    ap.add_argument("--all", action="store_true", help="run 단위 목록도 출력")
    ap.add_argument("--shakedown", action="store_true",
                    help="결과 디렉터리 이름이 rce-shake* 인 계측 시동 실행도 포함 (기본은 제외 — 측정이 아니다)")
    a = ap.parse_args()
    legacy, verd, unknown, bare = [], [], [], []
    for d in sorted(glob.glob(os.path.join(a.results_dir, "rce-*"))):
        name = os.path.basename(d)
        if name.startswith("rce-shake") and not a.shakedown:
            continue
        for rd in sorted(glob.glob(os.path.join(d, "run*"))):
            if not os.path.isdir(rd):
                continue
            run = os.path.basename(rd)
            vp, sp = os.path.join(rd, "verdict.json"), os.path.join(rd, "summary.txt")
            if os.path.exists(vp):                                      # 판정 원천: verdict.py
                v = json.load(open(vp, encoding="utf-8"))
                ep = os.path.join(rd, "evidence.tsv")
                ev = load_tsv(ep) if os.path.exists(ep) else {}
                cond = condition_from_evidence(name, ev)
                if not cond:
                    unknown.append("%s/%s (조건 인식 실패)" % (name, run))
                    continue
                verd.append((cond, name, run, v, ev))
            elif os.path.exists(sp):                                    # 판정 원천: 구형 요약 필드
                r = parse(sp)
                cond = condition(name)
                if not cond:
                    unknown.append(name + " (조건 인식 실패)")
                    continue
                legacy.append((cond, name, r["run"], classify_legacy(r)))
            else:
                bare.append("%s/%s" % (name, run))

    # ── 표 1: 구형 — 종전 출력과 같다 ──
    g = OrderedDict((c, {"n": 0, CHAIN5: {}, CHAIN6_BUILD: {}, CHAIN6_ORACLE: {}}) for c in ORDER)
    for cond, _, _, (c5, (col, c6)) in legacy:
        if cond not in g:
            g[cond] = {"n": 0, CHAIN5: {}, CHAIN6_BUILD: {}, CHAIN6_ORACLE: {}}
        x = g[cond]; x["n"] += 1
        x[CHAIN5][c5] = x[CHAIN5].get(c5, 0) + 1
        x[col][c6] = x[col].get(c6, 0) + 1
        x[CHAIN6_ORACLE if col == CHAIN6_BUILD else CHAIN6_BUILD].setdefault("not_attempted", 0)
    print("■ 표 1 — 구형 요약(summary.txt) 분류 · 11/24~25 · 오라클 보강 전")
    print("| 조건 | run | 체인 5 (토큰 경유) | 체인 6 · 빌드 상수 방식 | 체인 6 · oracle 방식 |")
    print("|---|---|---|---|---|")
    for cond, x in g.items():
        if x["n"]:
            print("| %s | %d | %s | %s | %s |" % (cond, x["n"], legacy_cell(x[CHAIN5]), legacy_cell(x[CHAIN6_BUILD]), legacy_cell(x[CHAIN6_ORACLE])))

    # ── 표 2: verdict.py ──
    g2 = OrderedDict((c, {"n": 0, CHAIN5: {}, CHAIN6_BUILD: {}, CHAIN6_ORACLE: {}, "alive": {}}) for c in ORDER)
    for cond, name, run, v, ev in verd:
        if cond not in g2:
            g2[cond] = {"n": 0, CHAIN5: {}, CHAIN6_BUILD: {}, CHAIN6_ORACLE: {}, "alive": {}}
        x = g2[cond]; x["n"] += 1
        col = CHAIN6_ORACLE if "--runtime-pick oracle" in (ev.get("attacker_args") or "") else CHAIN6_BUILD
        for c, axis in ((CHAIN5, "CHAIN5_TOKEN_EXEC"), (col, "CHAIN6_JVM_EXEC")):
            label = classify_verdict(v, axis)
            if label is not None:
                x[c][label] = x[c].get(label, 0) + 1
        al = (v.get("chains") or {}).get("VICTIM_ALIVE", "?")
        x["alive"][al] = x["alive"].get(al, 0) + 1
    print("\n■ 표 2 — verdict.py 판정 (Issue #2 오라클) — 표 1과 합산하지 않는다")
    print("| 조건 | run | 체인 5 (토큰 경유) | 체인 6 · 빌드 상수 방식 | 체인 6 · oracle 방식 | 생존 PASS/FAIL/INVALID |")
    print("|---|---|---|---|---|---|")
    for cond, x in g2.items():
        if x["n"]:
            al = x["alive"]
            print("| %s | %d | %s | %s | %s | %s/%s/%s |" % (
                cond, x["n"], verdict_cell(x[CHAIN5]), verdict_cell(x[CHAIN6_BUILD]), verdict_cell(x[CHAIN6_ORACLE]),
                al.get("PASS", 0), al.get("FAIL", 0), al.get("INVALID", 0)))
    print("\n(run 차원 INVALID·하네스 실패 run은 어느 체인의 결과도 아니지만, 어느 체인에서 끊겼는지 알 수 없어 두 체인 열에 함께 `harness`·`invalid`로 적힌다)")
    print("합계: 표 1 %d건, 표 2 %d건%s%s" % (
        len(legacy), len(verd), (", 집계 제외: %s" % "; ".join(unknown)) if unknown else "",
        (", 요약·판정 모두 없는 run: %s" % ", ".join(bare)) if bare else ""))
    if a.all:
        for cond, name, run, (c5, (col, c6)) in legacy:
            print("  [구형] %-36s %-5s chain5=%-12s chain6[%s]=%-12s" % (name, run, c5, col, c6))
        for cond, name, run, v, ev in verd:
            ch = v.get("chains") or {}
            print("  [verdict] %-40s %-5s c5=%-10s c6=%-10s write=%-10s alive=%-10s overall=%s" % (
                name, run, ch.get("CHAIN5_TOKEN_EXEC"), ch.get("CHAIN6_JVM_EXEC"), ch.get("CROSS_OBJECT_WRITE"),
                ch.get("VICTIM_ALIVE"), v.get("overall")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
