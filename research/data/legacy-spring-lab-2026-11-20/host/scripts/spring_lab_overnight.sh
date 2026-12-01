#!/bin/bash
# Overnight campaign — repeated drop→trigger→probe attempts with auto-recovery.
# usage: spring_lab_overnight.sh [max-attempts]   (default 45; ~8h cap)
set -u
cd "$(dirname "$0")"
export KUBECONFIG="${KUBECONFIG:-$(dirname "$0")/../kube/dfirtx-dev.conf}"
NS=spring-lab
MAX="${1:-45}"
RESULTS=results
mkdir -p $RESULTS
LOG=$RESULTS/overnight_campaign.log
echo "════ OVERNIGHT CAMPAIGN START $(date) max=$MAX ════" | tee -a $LOG

wait_ready() {  # poll until app answers (post-crash restart: mvn cached ≈ 1-3min)
  for i in $(seq 1 120); do
    if kubectl -n $NS exec lab -c app -- curl -sf -m 3 http://127.0.0.1:8080/api/status >/dev/null 2>&1; then
      return 0
    fi
    sleep 10
  done
  return 1
}

for ATTEMPT in $(seq 1 $MAX); do
  TS=$(date +%H:%M:%S)
  echo "── attempt $ATTEMPT/$MAX @ $TS ──" | tee -a $LOG
  if ! kubectl -n $NS get pod lab >/dev/null 2>&1; then
    echo "pod gone — redeploying lab" | tee -a $LOG
    $PWD/spring_lab.sh deploy > /tmp/lab_redeploy.log 2>&1 || { echo "redeploy FAILED" | tee -a $LOG; break; }
  fi
  wait_ready || { echo "app not ready 20min — skipping attempt" | tee -a $LOG; sleep 60; continue; }

  timeout 1500 kubectl -n $NS exec lab -c attacker -- python3 -u /v/campaign.py 1 5000 \
    > /tmp/camp_attempt.log 2>&1
  RC=$?
  grep -aE "\[T\]|\[C\]|\[D\]|★★★|\[H\]" /tmp/camp_attempt.log | tail -6 | tee -a $LOG

  case $RC in
    43) echo "★★★ VERDICT: DISCLOSED — campaign SUCCESS (attempt $ATTEMPT) ★★★" | tee -a $LOG
        kubectl -n $NS exec lab -c attacker -- sh -c 'ls -la /share/disclosure_*.bin 2>/dev/null' >> $LOG 2>&1
        for f in $(kubectl -n $NS exec lab -c attacker -- sh -c 'ls /share/disclosure_*.bin 2>/dev/null'); do
          b=$(basename "$f")
          kubectl -n $NS exec lab -c attacker -- cat "$f" > "$RESULTS/$b" 2>/dev/null
        done
        break ;;
    42) echo "CRASH — waiting for auto-restart + rebuild" | tee -a $LOG
        sleep 90; wait_ready && echo "app recovered" | tee -a $LOG ;;
    2)  echo "victim down — extended wait" | tee -a $LOG; sleep 120 ;;
    *)  echo "NO-HIT — rotating" | tee -a $LOG ;;
  esac
done
echo "════ OVERNIGHT CAMPAIGN END $(date) ════" | tee -a $LOG
