#!/usr/bin/env python3
"""체인 5·6 실행 결과를 조건별로 집계한다 — RESEARCH-PLAN v2.2 §3 V-6 (조건이 다른 run을 합산하지 않는다).

입력은 `exploit/results/rce-*/` 의 커밋된 `summary.txt`(러너가 공격자 밖에서 확인한 값).
체인 판정은 공격자 종료코드만 쓰지 않고, 공격자 요약과 러너 쪽 피해자 증거를 둘 다 본다.
조건은 JDK 빌드·CDS·대조구분에 더해, 체인 6이 Runtime 미러를 찾는 방식(빌드 상수 / oracle)으로 나눈다.

  chain 5 (토큰 경유)  = attacker exit 42 + `ops_token_exec=ok` + 러너의 캐나리 파일 + 토큰 지문 MATCH + ops exec 1건
                         (11/24 체인 5 단독 배치에는 attacker summary 줄이 없어 같은 피해자 쪽 조건으로 판정)
  chain 6 (JVM 내부)   = attacker `jvm_exec=ok` + 러너의 `jvm_chain marker file: present`
  victim_crash         = attacker exit 1 + hs_err 1건 이상 (어느 체인의 결과보다 우선)
  not_attempted        = 완화·패치(손상 0으로 도달 못함) 또는 그 배치에서 실행하지 않은 목표
  failed               = 시도했으나 성공하지 않음 (victim 생존)

usage: python3 research/analysis/agg_chain_results.py [results_dir] [--all]
"""
import argparse, glob, os, re, sys
from collections import OrderedDict

BUILDS = {"vuln": "17.0.21+9", "1708": "17.0.8+7", "17019": "17.0.19+10", "17018": "17.0.18+8"}
NAME = re.compile(r"rce-(vuln-nocds|vuln-remote|vuln|1708|17019|17018|mitig|patched)-\d{8}-\d{6}$")
ORDER = ["17.0.21+9 · CDS 기본", "17.0.21+9 · CDS 기본 · 원격", "17.0.8+7 · CDS 기본", "17.0.19+10 · CDS 기본",
         "17.0.18+8 · CDS 기본", "17.0.21+9 · CDS 끔 (-Xshare:off)",
         "완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics", "패치 · 17.0.21.1+2"]
CHAIN5, CHAIN6_BUILD, CHAIN6_ORACLE = "c5", "c6b", "c6o"


def condition(name):
    m = NAME.match(name)
    if not m:
        return None
    k = m.group(1)
    if k == "mitig":
        return "완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics"
    if k == "patched":
        return "패치 · 17.0.21.1+2"
    if k == "vuln-nocds":
        return "17.0.21+9 · CDS 끔 (-Xshare:off)"
    if k == "vuln-remote":                     # 공격자를 작업 PC에서 NodePort로 실행한 회차
        return "17.0.21+9 · CDS 기본 · 원격"
    return "%s · CDS 기본" % BUILDS[k]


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


def classify(r):
    """(chain5, chain6) — chain6은 실행된 방식의 열에만 값을 둔다.
    공격자 종료코드 42는 두 체인을 합친 판정이라 체인별로 쓰지 않는다. 구형 요약(공격자 요약 줄 없음)에서만 쓴다."""
    side5 = r["canary"] and r["token_match"] and r["ops_exec"] == "1"
    if r["exit"] == "1" and r["hs_err"] not in ("0", None):   # 체인 완결 전 사망 — 요약 줄 유무와 무관
        col = CHAIN6_ORACLE if r["oracle"] else CHAIN6_BUILD
        return "victim_crash", (col, "victim_crash")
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results_dir", nargs="?", default="exploit/results")
    ap.add_argument("--all", action="store_true", help="run 단위 목록도 출력")
    a = ap.parse_args()
    rows, unknown, no_summary = [], [], []
    for d in sorted(glob.glob(os.path.join(a.results_dir, "rce-*"))):
        name = os.path.basename(d)
        cond = condition(name)
        sums = sorted(glob.glob(os.path.join(d, "**", "summary.txt"), recursive=True))
        if not cond or not sums:
            unknown.append(name + (" (조건 인식 실패)" if not cond else " (summary.txt 없음)"))
            continue
        for rd in sorted(glob.glob(os.path.join(d, "run*"))):        # 하네스 실패 등 summary 없는 run
            if os.path.isdir(rd) and not os.path.exists(os.path.join(rd, "summary.txt")):
                no_summary.append("%s/%s" % (name, os.path.basename(rd)))
        for s in sums:
            r = parse(s)
            c5, (col, c6) = classify(r)
            rows.append((cond, name, r["run"], c5, col, c6))
            if a.all:
                print("%-36s %-5s %-6s chain5=%-12s chain6[%s]=%s" % (name, r["run"], r["exit"], c5, col, c6))
    g = OrderedDict((c, {"n": 0, CHAIN5: {}, CHAIN6_BUILD: {}, CHAIN6_ORACLE: {}}) for c in ORDER)
    for cond, _, _, c5, col, c6 in rows:
        if cond not in g:
            g[cond] = {"n": 0, CHAIN5: {}, CHAIN6_BUILD: {}, CHAIN6_ORACLE: {}}
        x = g[cond]; x["n"] += 1
        x[CHAIN5][c5] = x[CHAIN5].get(c5, 0) + 1
        x[col][c6] = x[col].get(c6, 0) + 1
        other = CHAIN6_ORACLE if col == CHAIN6_BUILD else CHAIN6_BUILD
        x[other].setdefault("not_attempted", x[other].get("not_attempted", 0))

    def cell(dc):
        attempted = sum(v for k, v in dc.items() if k != "not_attempted")
        if not attempted:
            return "–"
        parts = ["%s %d" % (k, v) for k, v in sorted(dc.items(), key=lambda kv: -kv[1]) if k != "not_attempted"]
        s = ", ".join(parts)
        if dc.get("not_attempted") and len(dc) > 1:
            s += " (미시도 %d)" % dc["not_attempted"]
        return s
    print("| 조건 | run | 체인 5 (토큰 경유) | 체인 6 · 빌드 상수 방식 | 체인 6 · oracle 방식 |")
    print("|---|---|---|---|---|")
    for cond, x in g.items():
        if x["n"]:
            print("| %s | %d | %s | %s | %s |" % (cond, x["n"], cell(x[CHAIN5]), cell(x[CHAIN6_BUILD]), cell(x[CHAIN6_ORACLE])))
    print("합계 %d건" % len(rows) + (", 집계 제외: %s" % "; ".join(unknown) if unknown else "")
          + (", summary.txt 없는 run: %s" % ", ".join(no_summary) if no_summary else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
