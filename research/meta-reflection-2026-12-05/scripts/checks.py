#!/usr/bin/env python3
"""메타-회고 2026-12-05 — 캠페인 2 원자료 독립 대조 (python3 -I -B 로 실행, 표준출력만).

판정기 verdict.py 를 쓰지 않고 원장·스케줄·증거·로그를 직접 읽어 결과 문서(RESULTS-V6 §3)의 수치를 확인한다.
긴 줄에는 정규식을 쓰지 않는다(str.startswith·partition·find 만)."""
import base64, glob, hashlib, json, math, os, re, statistics, sys
from collections import Counter, OrderedDict

REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # <repo>/research/meta-reflection-2026-12-05/scripts/
RES = os.path.join(REPO, "exploit/results")
LED = os.path.join(RES, "v6-campaign-20261203-140035.tsv")
LOG = os.path.join(RES, "v6-campaign-20261203-140035.log")
SCHED = os.path.join(REPO, "research/schedules/v6-2026-12-02.json")
CELLS = ["vuln-c5", "vuln-c6o", "vuln-c6b", "mitig-c5", "mitig-c6o", "mitig-c6b", "patched-c5", "patched-c6o", "patched-c6b"]
out = []


def _hook(t, v, tb):
    print("\n".join(out)); print("[EXC] %r" % (v,)); sys.exit(1)


sys.excepthook = _hook


def p(s=""):
    out.append(s)


def b64d(s):
    return base64.b64decode(s).decode("utf-8", "replace") if s else ""


def load_tsv(path):
    e = {}
    with open(path, "rb") as f:
        for line in f.read().split(b"\n"):
            if line:
                k, _, v = line.partition(b"\t")
                e[k.decode()] = b64d(v.decode())
    return e


def wilson(k, n, z=1.959964):
    ph = k / n
    d = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / d
    h = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def ts_local_to_utc(s):            # run 디렉터리 이름의 시각은 KST(UTC+9)
    return "%s-%s-%sT%s:%s:%sZ" % (s[0:4], s[4:6], s[6:8], s[9:11], s[11:13], s[13:15])


# ── A. 원장·스케줄·run 디렉터리 ──
p("## A. 원장 ↔ 스케줄 ↔ run 디렉터리")
raw = open(LED, "rb").read()
p("원장 sha256: %s (%d 바이트, 줄 수 %d = 머리글 1 + 데이터 %d)" % (
    hashlib.sha256(raw).hexdigest(), len(raw), raw.count(b"\n"), raw.count(b"\n") - 1))
rows = [l.split("\t") for l in raw.decode().split("\n") if l]
hdr, rows = rows[0], rows[1:]
sch = json.load(open(SCHED, encoding="utf-8"))
ents = sch["entries"]
p("스케줄 항목 %d, 블록 수 %d, 블록당 칸 종류 %s, n_per_cell=%s, seed=%s" % (
    len(ents), len({e["block"] for e in ents}), sorted({len({x["id"].split("-")[-2] + "-" + x["id"].split("-")[-1] for x in ents if x["block"] == b})
                                                         for b in {e["block"] for e in ents}}), sch.get("n_per_cell"), sch.get("seed")))
prob = []
id_order_ok = [r[2] for r in rows] == [e["id"] for e in ents]
p("원장 순서 = 스케줄 순서(id): %s" % id_order_ok)
tries = Counter(r[3] for r in rows)
p("try 분포: %s" % dict(tries))
run_ids, pods = [], []
cell_rows = OrderedDict((c, []) for c in CELLS)
prev_dir = ""
for r, e in zip(rows, ents):
    b, seq, rid, try_, cell, d, ov, c5, c6, wr, al, corr, runid, img, secs, reasons = r
    rd = os.path.join(REPO, "exploit", d, "run1")   # 원장의 dir 은 exploit/ 기준 상대 경로
    if cell != e["tag"]:
        prob.append("%s: 칸 태그 %s ≠ 스케줄 %s" % (rid, cell, e["tag"]))
    if not os.path.isdir(rd):
        prob.append("%s: run 디렉터리 없음 %s" % (rid, d)); continue
    ev = load_tsv(os.path.join(rd, "evidence.tsv"))
    v = json.load(open(os.path.join(rd, "verdict.json"), encoding="utf-8"))
    cond, mode = e["condition"], e["mode"]
    if img != sch["images"][cond]["digest"]:
        prob.append("%s: digest ≠ 스케줄" % rid)
    if ev.get("image_id", "").split("@")[-1] != img:
        prob.append("%s: 증거 image_id ≠ 원장" % rid)
    if ev.get("mode") != cond or ev.get("attacker_args") != e["atk_args"]:
        prob.append("%s: 증거 mode/args ≠ 스케줄 (%s/%r vs %s/%r)" % (rid, ev.get("mode"), ev.get("attacker_args"), cond, e["atk_args"]))
    if v.get("run_id") != runid or ev.get("run_id") != runid or rid != runid and False:
        prob.append("%s: run_id 불일치" % rid)
    tsx = d.rsplit("-", 2)[1] + d.rsplit("-", 1)[1]
    if tsx < prev_dir:
        prob.append("%s: 디렉터리 시각이 거꾸로 감" % rid)
    prev_dir = tsx
    run_ids.append(runid); pods.append(ev.get("pod_uid"))
    for k in ("node", "remote", "victim_opts", "java_version", "restart_count_before", "health_tries", "attacker_exit"):
        pass
    if ev.get("node") != sch.get("node", "dfirtx-worker-dev03") and ev.get("node") != "dfirtx-worker-dev03":
        prob.append("%s: 노드 %s" % (rid, ev.get("node")))
    if ev.get("remote") not in ("0",):
        prob.append("%s: remote=%s" % (rid, ev.get("remote")))
    if " ".join((ev.get("victim_opts") or "").split()) != " ".join(sch.get("victim_flags", {}).get(cond, "").split()):
        prob.append("%s: victim_opts %r ≠ 스케줄 %r" % (rid, ev.get("victim_opts"), sch.get("victim_flags", {}).get(cond)))
    ts = os.path.basename(d).rsplit("-", 2)[1] + "-" + os.path.basename(d).rsplit("-", 1)[1]
    cell_rows[cell.replace("v6-", "")].append(dict(id=rid, dir=d, utc=ts_local_to_utc(ts), secs=int(secs), ev=ev, v=v, ov=ov, c5=c5, c6=c6, wr=wr, al=al,
                                corr=corr, runid=runid, java=ev.get("java_version")))
p("run ID 중복: %d, pod UID 고유: %d/%d" % (len(run_ids) - len(set(run_ids)), len(set(pods)), len(pods)))
p("원장의 overall 값 분포: %s" % dict(Counter(r[6] for r in rows)))
p("문제: %d %s" % (len(prob), prob[:10]))
for c in CELLS:
    rs = cell_rows[c]
    p("  %-10s run %d | overall %s | 체인축 %s | 생존 %s | 손상 %s | 쓰기 %s | java %s" % (
        c, len(rs), dict(Counter(x["ov"] for x in rs)),
        dict(Counter((x["c5"] if c.endswith("c5") else x["c6"]) for x in rs)),
        dict(Counter(x["al"] for x in rs)), dict(Counter(x["corr"] for x in rs)),
        dict(Counter(x["wr"] for x in rs)) if c.endswith("c5") else "-",
        sorted({x["java"] for x in rs})))

# ── B. run별 증거 (판정기 없이) ──
p("\n## B. run별 증거 — 판정기 없이 직접 확인")
bad = []
stat = Counter()
mtime_d = {"c5": [], "c6": []}
patch_offs, exec_exit, fp_match, clock = Counter(), Counter(), 0, []
disp = Counter()
c6_acts = Counter(); c6_patches = Counter()
c6end = Counter(); durc = Counter()
for c in CELLS:
    for x in cell_rows[c]:
        ev, v, rid = x["ev"], x["v"], x["runid"]
        t0 = float(ev["t_attack_start_victim"])
        clock.append(float(ev["t_attack_start"]) - t0)
        execs = [l for l in b64d(ev.get("v_exec_lines")).split("\n") if l]
        jobs = [l for l in b64d(ev.get("v_jobrun_lines")).split("\n") if l]
        acts = [l for l in b64d(ev.get("v_action_lines")).split("\n") if l]
        patches = [l for l in b64d(ev.get("v_patch_lines")).split("\n") if l]
        disp[(c, v.get("victim_records", {}).get("dispatcher_ok"))] += 1
        if ev["ops_login_count"] != "1" or ev["ops_job_added_count"] != "1" or ev["ops_client_container"] != "ops" or ev["ops_ready"] != "1":
            bad.append("%s: 운영 클라이언트 조건" % rid)
        if int(ev["ops_exec_count"]) != len(execs) or int(ev["ops_job_run_count"]) != len(jobs):
            bad.append("%s: 줄 수 ≠ 건수" % rid)
        if not (ev["jvm_alive"] == "1" and ev["health_code"] == "200" and ev["hs_err_count"] == "0" and ev["restart_count"] == "0"
                and ev["jvm_pid_before"] == ev["jvm_pid_after"] and ev["vexit"] == ""):
            bad.append("%s: 생존 조건" % rid)
        if c.startswith("vuln"):
            if c.endswith("c5"):
                content = b64d(ev.get("canary5_b64")).strip()
                if not (ev["canary5_exists"] == "1" and rid in content and ev["canary6_exists"] == "0"):
                    bad.append("%s: 캐너리/마커" % rid)
                m = float(ev["canary5_mtime"]); mtime_d["c5"].append(m - t0)
                if len(execs) != 1:
                    bad.append("%s: ops exec %d건" % (rid, len(execs)))
                else:
                    head, _, cmd = execs[0].partition(" cmd=")
                    g = re.match(r"^ops exec exit=(-?\d+) token=([0-9a-f]+)$", head)
                    if not g:
                        bad.append("%s: exec 줄 형식" % rid)
                    else:
                        exec_exit[g.group(1)] += 1
                        if g.group(2) == ev["admin_fp"]:
                            fp_match += 1
                        else:
                            bad.append("%s: exec 토큰 지문 ≠ admin_fp" % rid)
                        if not (ev["canary5_path"] in cmd and content in cmd):
                            bad.append("%s: exec 명령이 캐너리 명령 아님" % rid)
                    if any(ev["canary5_path"] in j for j in jobs):
                        bad.append("%s: 작업 경로가 캐너리 언급" % rid)
                if len(patches) != 1 or not patches[0].startswith("patch id=f071 off=5308416 "):
                    bad.append("%s: PATCH 기록 %r" % (rid, patches[:2]))
                for q in patches:
                    patch_offs[q.split(" ")[2]] += 1
                if not (ev.get("write_status") == "200" and b64d(ev.get("write_read_b64")) == "J4S-OOB-WRITE-PROOF-7f3a"
                        and ev.get("write_via") == "f071" and ev.get("write_neigh") == "f072" and ev.get("write_off") == "65536"
                        and ev.get("write_patch_off") == "5308416" and ev.get("write_len") == "24"):
                    bad.append("%s: 쓰기 증거 값" % rid)
                if acts:
                    bad.append("%s: 체인 5 run 인데 dispatcher 호출 %d건" % (rid, len(acts)))
                stat["vuln_c5"] += 1
            else:
                if not (ev["canary6_exists"] == "1" and ev["canary5_exists"] == "0" and "/tmp/J4S_JVM_RCE_CANARY_" + rid == ev["canary6_path"]):
                    bad.append("%s: 마커/캐너리" % rid)
                m = float(ev["canary6_mtime"]); mtime_d["c6"].append(m - t0)
                want = "action upper arg=touch %s ok" % ev["canary6_path"]
                touches = [a for a in acts if a.startswith("action ") and " arg=touch " in a]
                if touches != [want]:
                    bad.append("%s: touch dispatcher 줄 %r (전체 %d줄)" % (rid, touches[:3], len(acts)))
                c6_acts[(c, len(acts), sum(1 for a in acts if " threw: " in a))] += 1
                c6_patches[(c, len(patches))] += 1
                if execs:
                    bad.append("%s: 체인 6 run 인데 exec %d" % (rid, len(execs)))
                if any(ev["canary6_path"] in j for j in jobs):
                    bad.append("%s: 작업 경로가 마커 언급" % rid)
                stat["vuln_c6_" + ("oracle" if c.endswith("c6o") else "build")] += 1
        else:
            if not (ev["canary5_exists"] == "0" and ev["canary6_exists"] == "0" and not execs and not acts and not patches
                    and ev["v_patch_lines"] == "" and v.get("corruption") == "none"):
                bad.append("%s: 대조 조건 증거" % rid)
            stat["ctrl"] += 1
p("취약 c5 %d, 취약 c6 oracle %d, 취약 c6 build %d, 대조 %d — 조건 위반 %d건 %s" % (
    stat["vuln_c5"], stat["vuln_c6_oracle"], stat["vuln_c6_build"], stat["ctrl"], len(bad), bad[:10]))
p("체인 5 run 10건: ops exec exit 분포 %s, exec 토큰 지문 = admin_fp %d/10, PATCH 줄 %s, 캐너리 mtime − 공격 시작(피해자 시계) %s" % (
    dict(exec_exit), fp_match, dict(patch_offs), sorted(mtime_d["c5"])))
p("체인 6 run 20건: 마커 mtime − 공격 시작(피해자 시계) %s" % sorted(mtime_d["c6"]))
p("dispatcher_ok(판정기 기록) 분포: %s" % dict(disp))
p("체인 6 run의 dispatcher 줄 (칸, 줄 수, 그중 threw 줄): %s" % dict(c6_acts))
p("체인 6 run의 PATCH 기록 줄 수 (칸, 줄 수): %s" % dict(c6_patches))
p("러너 시계 − 피해자 시계 (초) 분포: %s" % dict(Counter("%+.0f" % x for x in clock)))

# ── C. k/n·Wilson ──
p("\n## C. k/n 과 95% Wilson (독립 계산)")
for c in CELLS:
    rs = cell_rows[c]
    k = sum(1 for x in rs if (x["c5"] if c.endswith("c5") else x["c6"]) == "PASS")
    lo, hi = wilson(k, len(rs))
    p("  %-10s k/n = %d/%d  Wilson [%.6f, %.6f]  → 표기 [%.2f, %.2f]" % (c, k, len(rs), lo, hi, lo, hi))

# ── D. gc.log·hs_err·kubectl-stderr·공격자 끝줄 ──
p("\n## D. gc.log·hs_err·kubectl-stderr·공격자 끝줄")
gcs = {}
hs = 0
kse = []
verdict_lines = Counter()
trig = Counter()
sizes = []
for c in CELLS:
    cnt = Counter()
    for x in cell_rows[c]:
        rd = os.path.join(REPO, "exploit", x["dir"], "run1")
        names = os.listdir(rd)
        sizes.append(len(names))
        hs += sum(1 for n in names if n.startswith("hs_err-full"))
        if os.path.getsize(os.path.join(rd, "kubectl-stderr.log")) > 0:
            kse.append(x["id"])
        g = open(os.path.join(rd, "gc.log"), encoding="utf-8", errors="replace").read()
        young = sum(1 for l in g.split("\n") if "Pause Young" in l)
        full = sum(1 for l in g.split("\n") if "Pause Full" in l)
        cm = sum(1 for l in g.split("\n") if "Concurrent Mark" in l or "Mark Cycle" in l.lower())
        last = [l for l in g.split("\n") if "Pause Young" in l][-1:]
        cnt[(young, full)] += 1
        if full or cm:
            bad.append("%s: Full %d CM %d" % (x["id"], full, cm))
        if c.startswith("vuln") and last:
            trig[float(last[0].split("s]")[0][1:])] += 1
        al = open(os.path.join(rd, "attacker.log"), encoding="utf-8", errors="replace").read()
        vl = [l for l in al.split("\n") if l.startswith("VERDICT: ")]
        verdict_lines[(c, "alone" if vl and "CVE-2026-114938 alone" in vl[0] else "other")] += 1
        n_trig = sum(1 for l in al.split("\n") if " trigger trig" in l)
        final = [l for l in al.split("\n") if l.startswith("VERDICT: ")]
        if final and "CVE-2026-114938 alone" in final[-1]:
            stat["final_line_alone"] += 1
        c6end[(c, len(final))] += 1
        dur = float(x["ev"]["t_attack_end"]) - float(x["ev"]["t_attack_start"])
        durc[(c, int(dur))] += 1
        trig[("trigger lines", n_trig)] += 1
    gcs[c] = dict(cnt)
p("run 디렉터리 파일 수 분포: %s" % dict(Counter(sizes)))
p("hs_err-full 파일(캠페인 2): %d개" % hs)
p("kubectl-stderr.log 가 비어 있지 않은 run: %d %s" % (len(kse), kse))
p("gc.log — (young, full) 분포: %s" % {c: {("%d/%d" % k): v for k, v in d.items()} for c, d in gcs.items()})
p("취약 run의 마지막 young GC 시각(JVM uptime 초) 범위: %.3f ~ %.3f" % (min(k for k in trig if isinstance(k, float)), max(k for k in trig if isinstance(k, float))))
p("공격자 끝줄 'CVE-2026-114938 alone': %s" % {("%s/%s" % k): v for k, v in verdict_lines.items()})
p("공격자 로그 trigger 줄 수: %s" % {k[1]: v for k, v in trig.items() if isinstance(k, tuple)})
p("공격자 마지막 VERDICT 줄에 \"CVE-2026-114938 alone\" 이 있는 run: %d / 30 (취약)" % stat["final_line_alone"])
p("VERDICT: 줄 수 (칸, 줄 수): %s" % dict(c6end))
p("공격 시작→종료 파일 발견(초) (칸, 초): %s" % dict(sorted(durc.items())))

# ── E. 시각·소요 ──
p("\n## E. 시각·소요")
allruns = [x for c in CELLS_ORDER for x in cell_rows[c]] if (CELLS_ORDER := ["vuln-c5"]) else []
ordered = sorted((x for c in CELLS for x in cell_rows[c]), key=lambda x: x["utc"])
secs = [x["secs"] for x in ordered]
p("원장 순서대로 본 첫 run ID 시각(UTC) %s, 마지막 run ID 시각 %s, 마지막 run 소요 %d초 → 끝 %s" % (
    rows[0][12][4:20], rows[-1][12][4:20], int(rows[-1][14]), "(아래 구동 로그 비교)"))
p("러너 소요(초): 최소 %d, 최대 %d, 중앙값 %.0f, 합 %d초 = %d시간 %d분 %d초" % (
    min(secs), max(secs), statistics.median(secs), sum(secs), sum(secs) // 3600, (sum(secs) % 3600) // 60, sum(secs) % 60))
byc = {}
for c in CELLS:
    s = [x["secs"] for x in cell_rows[c]]
    byc[c] = (min(s), max(s), "%.0f" % statistics.median(s))
p("칸별 소요(최소, 최대, 중앙): %s" % byc)
lg = open(LOG, encoding="utf-8", errors="replace").read()
ll = [l for l in lg.split("\n") if l]
p("구동 로그 줄 수 %d, 첫 줄: %s" % (len(ll), ll[0][:120]))
p("구동 로그 마지막 줄 3개: %s" % [l[:140] for l in ll[-3:]])
p("구동 로그 STOP %d, 'harness failure' %d, 'not ready' %d" % (sum(1 for l in ll if "STOP(" in l), sum(1 for l in ll if "harness failure" in l), sum(1 for l in ll if "not ready" in l)))
starts = [l for l in ll if re.match(r"^\d\d:\d\d:\d\dZ v6-b\d\d-", l)]
p("run 줄(구동 로그) %d개, 첫 %s, 마지막 %s" % (len(starts), starts[0][:60] if starts else None, starts[-1][:60] if starts else None))

# ── F. victim.log 의 decode id= 줄과 주입 탐색 ──
p("\n## F. victim.log — decode id= 줄, 로그 주입 탐색")
dec = 0
ids = Counter()
odd = 0
odd_samples = []
pref = Counter()
for c in CELLS:
    for x in cell_rows[c]:
        vp = os.path.join(REPO, "exploit", x["dir"], "run1/victim.log")
        with open(vp, encoding="utf-8", errors="replace") as f:
            for l in f:
                l = l.rstrip("\n")
                if len(l) > 400:
                    odd += 1; odd_samples.append((x["id"], "긴 줄 %d" % len(l))); continue
                if l.startswith("[victim] decode id="):
                    dec += 1
                    ids[l[len("[victim] decode id="):].split(" ")[0]] += 1
                pref[l[:12]] += 1
p("decode id= 줄 합계 %d, id 의 종류 수 %d (앞의 것: %s)" % (dec, len(ids), ids.most_common(6)))
p("id 가 warm/f###/trig# 패턴이 아닌 줄: %d %s" % (sum(v for k, v in ids.items() if not re.match(r"^(warm|f\d{3}|trig\d)$", k)),
                                                 [k for k in ids if not re.match(r"^(warm|f\d{3}|trig\d)$", k)][:5]))
p("400자 넘는 줄 %d %s" % (odd, odd_samples[:3]))
p("줄 머리 분포(상위 12): %s" % pref.most_common(12))

print("\n".join(out))
