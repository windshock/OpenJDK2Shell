#!/bin/bash
# A2 자체빌드 재실행 — RESEARCH-PLAN-2026-11-19 §8-2 (백그라운드, ~2-3h)
# dev02 전용 빌드 팟: jdk-17.0.21.1-ga 클론→configure→make images→tar 캐시
# hs_err 수집 경로 보강: -XX:ErrorFile=/build/hs_err + 캐너리 로그/hs_err 결과 아카이브
# 산출: ops/results/jdk1721/{jdk1721.tar.gz, build_version.txt, canary_patched.log, hs_err/}
# usage: jdk17u_build_pod.sh [build|fetch|teardown|all]
set -u
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
export KUBECONFIG="${KUBECONFIG:-$ROOT/kube/dfirtx-dev.conf}"
NS=spring-build
NODE=dfirtx-worker-dev02
OUTDIR="$ROOT/ops/results/jdk1721"
mkdir -p "$OUTDIR"
STAGE="${1:-all}"

deploy_build_pod() {
  kubectl delete ns $NS --ignore-not-found --timeout=90s >/dev/null 2>&1
  kubectl create ns $NS >/dev/null || exit 1
  kubectl -n $NS create cm oobcanary-java \
    --from-file=OobCanary.java="$ROOT/exploit/src/OobCanary.java" >/dev/null
  cat <<YAML | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: jdkbuild, namespace: $NS}
spec:
  nodeName: $NODE
  restartPolicy: Never
  containers:
  - name: build
    image: eclipse-temurin:17.0.8_7-jdk-jammy
    command: ["/bin/bash","-c"]
    args:
    - |
      set -ex
      export DEBIAN_FRONTEND=noninteractive
      mkdir -p /build/hs_err /share-out
      apt-get update -qq
      apt-get install -y -qq git build-essential autoconf zip unzip file cpio \
        libx11-dev libxext-dev libxrender-dev libxrandr-dev libxi-dev libxt-dev libxtst-dev \
        libcups2-dev libfontconfig1-dev libasound2-dev >/dev/null
      /opt/java/openjdk/bin/java -version 2>&1 | tee /share-out/boot_jdk_version.txt
      git clone --depth 1 --branch jdk-17.0.21.1-ga https://github.com/openjdk/jdk17u.git /build/src
      cd /build/src
      bash configure --with-boot-jdk=/opt/java/openjdk --with-debug-level=release \
        --with-native-debug-symbols=none --disable-warnings-as-errors \
        --with-conf-name=ga 2>&1 | tail -20 | tee /share-out/configure_tail.log
      make images CONF_NAME=ga JOBS=4 2>&1 | tail -8 | tee /share-out/make_tail.log
      JDK=/build/src/build/ga/images/jdk
      "\$JDK/bin/java" -version 2>&1 | tee /share-out/build_version.txt
      /opt/java/openjdk/bin/javac -d /tmp /v/OobCanary.java
      echo "════ CANARY (patched 17.0.21.1-ga — 기대: CLEAN) ════" | tee /share-out/canary_patched.log
      "\$JDK/bin/java" -XX:ErrorFile=/build/hs_err/hs_err_pid%p.log \
        -XX:+PrintFlagsFinal -version 2>&1 | grep -i base64 || true \
        | tee -a /share-out/canary_patched.log
      "\$JDK/bin/java" -XX:ErrorFile=/build/hs_err/hs_err_pid%p.log \
        -XX:+UnlockExperimentalVMOptions -Xms1g -Xmx1g -XX:G1HeapRegionSize=1m \
        -XX:G1MaxNewSizePercent=5 -Xlog:gc:file=/tmp/gc_ga.log -XX:+PrintCompilation \
        -cp /tmp OobCanary gap pad2 140 /tmp/gc_ga.log 2>&1 | tee -a /share-out/canary_patched.log || true
      tar czf /share-out/jdk1721.tar.gz -C "\$JDK" .
      cp -a /build/hs_err/. /share-out/hs_err/ 2>/dev/null || true
      du -h /share-out/*
      echo BUILD-POD-DONE
      echo "build complete — holding pod for kubectl cp fetch"
      sleep infinity
    resources:
      limits: {cpu: "6", memory: 6Gi, ephemeral-storage: 40Gi}
    volumeMounts: [{name: v, mountPath: /v}, {name: out, mountPath: /share-out}]
  volumes:
  - name: v
    projected: {sources: [{configMap: {name: oobcanary-java}}]}
  - name: out
    emptyDir: {}
YAML
}

case "$STAGE" in
build)
  deploy_build_pod
  echo "build pod launched — poll: kubectl -n $NS logs jdkbuild -f"
  ;;
wait)
  kubectl -n $NS wait --for=condition=Ready pod/jdkbuild --timeout=300s
  for i in $(seq 1 240); do    # 최대 4h
    if kubectl -n $NS logs jdkbuild 2>/dev/null | grep -q BUILD-POD-DONE; then echo BUILD-DONE; exit 0; fi
    if ! kubectl -n $NS get pod jdkbuild >/dev/null 2>&1; then echo POD-GONE; exit 1; fi
    sleep 60
  done
  echo BUILD-TIMEOUT; exit 1
  ;;
fetch)
  mkdir -p "$OUTDIR/hs_err"
  kubectl -n $NS cp jdkbuild:/share-out "$OUTDIR/incoming"
  mv "$OUTDIR/incoming/jdk1721.tar.gz" "$OUTDIR/" && rm -rf "$OUTDIR/incoming/hs_err"
  mv "$OUTDIR/incoming/"* "$OUTDIR/" 2>/dev/null || true
  cp -a "$OUTDIR/incoming/hs_err/." "$OUTDIR/hs_err/" 2>/dev/null || true
  rm -rf "$OUTDIR/incoming"
  ls -la "$OUTDIR"
  ;;
teardown)
  kubectl delete ns $NS --ignore-not-found --timeout=90s >/dev/null 2>&1
  echo NS-CLEAN
  ;;
all)
  deploy_build_pod
  "$0" wait || { echo "BUILD FAILED — logs: kubectl -n $NS logs jdkbuild | tail -40"; exit 1; }
  "$0" fetch
  "$0" teardown
  echo "═══ A2 JDK cached at $OUTDIR/jdk1721.tar.gz ═══"
  ;;
esac
