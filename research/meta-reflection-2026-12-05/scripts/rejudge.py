#!/usr/bin/env python3
"""메타-회고 2026-12-05 — 읽기 전용 재판정 스크립트 (python3 -I -B 로 실행).

저장소의 판정기 exploit/verdict.py 를 import 해 -B 로 쓰고(바이트코드 미기록), 디스크의 evidence.tsv·attacker.log 에
judge() 를 다시 적용해 verdict.json 과 비교한다. 공격자·러너·구동은 import 하지도 실행하지도 않는다.
출력은 표준출력만(저장소에 아무것도 쓰지 않는다)."""
import base64, glob, hashlib, json, os, sys

REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # <repo>/research/meta-reflection-2026-12-05/scripts/
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "exploit"))
import verdict as V  # noqa: E402

AX = ("CHAIN5_TOKEN_EXEC", "CHAIN6_JVM_EXEC", "CROSS_OBJECT_WRITE", "VICTIM_ALIVE")


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_tsv(path):
    e = {}
    with open(path, "rb") as f:
        for line in f.read().split(b"\n"):
            if line:
                k, _, v = line.partition(b"\t")
                e[k.decode()] = base64.b64decode(v).decode("utf-8", "replace") if v else ""
    return e


def rejudge_dir(rd, rejudged_name=None):
    """run 디렉터리 하나를 재판정해 (일치 여부, 결과 dict) 를 돌려준다. 비교는 overall·네 축·corruption·harness_failure."""
    vp = os.path.join(rd, "verdict.json")
    if not os.path.exists(vp):
        return None, None, "no verdict.json"
    disk = json.load(open(vp, encoding="utf-8"))
    ep, ap = os.path.join(rd, "evidence.tsv"), os.path.join(rd, "attacker.log")
    if not (os.path.exists(ep) and os.path.exists(ap)):
        return False, disk, "evidence/attacker missing"
    r = V.judge(V.load_evidence(ep), V.parse_attacker(open(ap, encoding="utf-8", errors="replace").read()))
    same = (r["overall"] == disk["overall"] and all(r["chains"][a] == disk["chains"][a] for a in AX)
            and r["corruption"] == disk.get("corruption") and bool(r["harness_failure"]) == bool(disk.get("harness_failure")))
    full = (r == disk)
    return (same and full), r, None


def main():
    out = []
    groups = [("캠페인 2", os.path.join(REPO, "exploit/results/rce-v6-*")),
              ("HOLD(캠페인 1)", os.path.join(REPO, "exploit/results/hold-v6-campaign1-20261203/rce-v6-*")),
              ("시동 실행", os.path.join(REPO, "exploit/results/rce-shake-*"))]
    for label, pat in groups:
        dirs = sorted(d for d in glob.glob(pat) if os.path.isdir(d))
        n_run = n_ok = n_full = 0
        bad = []
        tally = {}
        for d in dirs:
            for rd in sorted(glob.glob(os.path.join(d, "run*"))):
                if not os.path.isdir(rd):
                    continue
                n_run += 1
                ok, r, err = rejudge_dir(rd)
                if ok:
                    n_ok += 1
                    n_full += 1
                else:
                    bad.append("%s: %s" % (os.path.relpath(rd, REPO), err or "불일치"))
                if r:
                    key = (r["overall"], r["corruption"], bool(r["harness_failure"]))
                    tally[key] = tally.get(key, 0) + 1
        out.append("%s: run 디렉터리 %d, 재판정 = 디스크 verdict.json (딕셔너리 전체 일치) %d, 불일치 %d" % (label, n_run, n_full, n_run - n_ok))
        for k in sorted(tally, key=str):
            out.append("    overall=%-10s corruption=%-8s harness=%-5s : %d" % (k[0], k[1], k[2], tally[k]))
        for b in bad[:20]:
            out.append("    불일치/비교불가: " + b)
    print("\n".join(out))


if __name__ == "__main__":
    main()
