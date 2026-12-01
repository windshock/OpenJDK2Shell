#!/bin/bash
# Phase 1 orchestrator — RESEARCH-PLAN-2026-11-19 §2 (실험 A: 인과 4-arm)
# usage: spring_lab_phase1.sh <A1|A2|A3|A4> <episodes> [start_ep=1]
#
# arm 배포 → (A2: JDK tar 주입) → episode 루프:
#   experiment.py 1회 = episode 1회 → 증거 kubectl cp (P0-3b) → JVM 재기동
#   (episode 단위 = "신규 JVM 프로세스 시작" — 계획 §1 정의 준수, SIGKILL=last_exit 137)
set -u
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
LAB="$ROOT/exploit/spring_lab.sh"
export KUBECONFIG="${KUBECONFIG:-$ROOT/kube/dfirtx-dev.conf}"
NS=spring-lab
ARM="${1:?arm A1|A2|A3|A4}"
EPISODES="${2:-10}"
START="${3:-1}"
OUT="$ROOT/ops/results/phase1/$ARM"
mkdir -p "$OUT"
ep_id() { printf "%s-ep%02d" "$ARM" "$1"; }

"$LAB" deploy "$ARM"; DRC=$?
if [ "$ARM" = "A2" ]; then
  [ "$DRC" = "2" ] || { echo "deploy A2 unexpected rc=$DRC (need LAB-DEPLOYED-AWAITING-JDK)"; exit 1; }
  JDKTAR="$ROOT/ops/results/jdk1721/jdk1721.tar.gz"
  [ -f "$JDKTAR" ] || { echo "A2 JDK tar missing: $JDKTAR (run jdk17u_build_pod.sh first)"; exit 1; }
  echo "── A2: injecting self-built JDK ($(du -h "$JDKTAR" | cut -f1)) ──"
  cat "$JDKTAR" | kubectl -n $NS exec -i lab -c app -- sh -c \
    'rm -rf /share/jdk1721.tmp && mkdir -p /share/jdk1721.tmp && tar xzf - -C /share/jdk1721.tmp && mv /share/jdk1721.tmp /share/jdk1721 && ls -la /share/jdk1721/jdk/bin/java' \
    || { echo "JDK copy FAILED"; exit 1; }
  echo "── A2: JDK injected — waiting for patched JVM READY ──"
  for i in $(seq 1 90); do
    if kubectl -n $NS exec lab -c app -- curl -sf -m 3 http://127.0.0.1:8080/api/status >/dev/null 2>&1; then
      echo "A2 LAB-READY"; break
    fi
    [ "$i" = "90" ] && { echo "A2 LAB-READY TIMEOUT"; exit 1; }
    sleep 10
  done
  kubectl -n $NS exec lab -c attacker -- sh -c \
    'PID=$(ps -eo pid,comm | awk '"'"'$2=="java"{print $1}'"'"'); jcmd $PID VM.version | head -3' \
    || echo "(jcmd version capture failed — episode_meta에 기록됨)"
elif [ "$DRC" != "0" ]; then
  echo "deploy FAILED rc=$DRC"; exit 1
fi

for EP in $(seq "$START" "$EPISODES"); do
  EID=$(ep_id "$EP")
  echo "════ phase1 $ARM ep$EP start $(date '+%F %T') ════" | tee -a "$OUT/phase1.log"
  kubectl -n $NS exec lab -c attacker -- python3 -u /v/experiment.py "$ARM" "$EP" 12 \
    | tee "$OUT/${EID}_driver.log"
  RC=${PIPESTATUS[0]}
  mkdir -p "$OUT/$EID"
  kubectl -n $NS cp "lab:/share/run/$EID" "$OUT/$EID" -c attacker \
    && echo "archived → $OUT/$EID" | tee -a "$OUT/phase1.log" \
    || echo "ARCHIVE FAILED for $EID" | tee -a "$OUT/phase1.log"
  # kubectl cp는 내용물을 목적지에 평면 복사함 — 원격 dir 자체가 목적지로 내려온 경우 정리
  if [ -d "$OUT/$EID/$EID" ]; then mv "$OUT/$EID/$EID"/* "$OUT/$EID/" 2>/dev/null; rmdir "$OUT/$EID/$EID"; fi
  echo "episode $EP rc=$RC $(date '+%F %T')" | tee -a "$OUT/phase1.log"
  [ "$EP" = "$EPISODES" ] && break
  # episode 경계: 신규 JVM 보장 (계획 §1 episode 정의) — SIGKILL → last_exit=137 기록
  # 주의: pkill -f 패턴은 supervisor bash의 cmdline에도 매칭되어 컨테이너 전체를 죽임
  # (실측 확인). java 프로세스만 정확히 죽여야 supervisor가 last_exit를 기록한다.
  kubectl -n $NS exec lab -c app -- pkill -9 -x java || true
  sleep 8
done

python3 - "$OUT" "$ARM" <<'PY'
import csv, glob, json, os, sys
out, arm = sys.argv[1], sys.argv[2]
rows = []
for m in sorted(glob.glob(os.path.join(out, "*", "episode_meta.json"))):
    meta = json.load(open(m))
    le = ""
    try: le = open(os.path.join(os.path.dirname(m), "last_exit")).read().strip()
    except OSError: pass
    rows.append(dict(arm=arm, episode_id=meta["episode_id"],
        n_attempts=len(meta["attempts"]), crash_any=meta["crash_any"],
        disclosure_any=meta["disclosure_any"], last_exit=le,
        t_start=meta["t_start"], t_end=meta["t_end"]))
with open(os.path.join(out, "%s_summary.csv" % arm), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["arm", "episode_id", "n_attempts", "crash_any",
                                      "disclosure_any", "last_exit", "t_start", "t_end"])
    w.writeheader(); w.writerows(rows)
print("summary →", os.path.join(out, "%s_summary.csv" % arm))
for r in rows:
    print(" {episode_id}: attempts={n_attempts} crash={crash_any} disclosed={disclosure_any} last_exit={last_exit}".format(**r))
PY
echo "════ phase1 $ARM DONE ════"
