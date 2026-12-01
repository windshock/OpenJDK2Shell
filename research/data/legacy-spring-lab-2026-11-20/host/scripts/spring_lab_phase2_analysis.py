#!/usr/bin/env python3
"""Phase 2 분석 — RESEARCH-PLAN-2026-11-19 §3 (실험 B: 홀드아웃 예측력) + §2-3 (실험 A 판정).

사전등록 (실행 전 고정 — 계획 문서와 동일):
  - 단위: attempt (레이블 CRASH=1/SURVIVED=0), 그룹 = episode (같은 episode의 attempt가
    학습/검증에 동시 포함 금지 — episode 단위 split)
  - H0 baseline: 힙 점유율 단일 변수 로지스틱
  - H1 모델: GC 상태 feature 6개 로지스틱 (복잡 모델 금지)
      f1 concurrent cycle 수 (gc_cycle_before)
      f2 직전 cycle 이후 경과 시간 (t_trigger - last_cycle_wall, 초)
      f3 humongous 할당 수 (hum_cause_pauses + hum_delta_events)
      f4 힙 점유율 (last_gc_used_mb/heap_capacity, 결측 시 cache_bytes/capacity)
      f5 drop 후 경과 시간 (drop_to_trigger_s)
      f6 cycle 증가율 직전 60초 (trigger_uptime-60 이후 완료 cycle 수)
  - 1차 지표: Brier score (holdout episode), 5-fold episode-wise CV (arm 층화)
  - 결정 기준: baseline 대비 Brier 개선 ≥ 0.05 → H1 채택 근거 / 미만 → H0·H2 검토 /
    부트스트랩 95% CI가 0을 포함 → INCONCLUSIVE
  - 실험 A 판정 (§2-3): A1 크래시 episode ≥5/10 AND A2·A3·A4 각 ≤1/10 → causal supported
    (Fisher exact, episode 단위, A1 vs A4)
  - INVALID (분석 제외, 원본 보존): fill 미완료 / gc feature 결측(cycles=-1) /
    사망 아닌데 트리거 연결 실패(code=-1 & alive) — 사유 기록

usage: phase2_analysis.py [results_root=../ops/results/phase1] [--plot out.png]
stdlib only (numpy/scipy 불용 — 결정론적 재현).
"""
import glob
import itertools
import json
import math
import os
import random
import sys
from datetime import datetime

CAPACITY_MB_DEFAULT = 1280
N_FOLDS = 5
BRIER_THRESHOLD = 0.05          # 사전등록: H1 채택 근거 최소 개선 폭
BOOT_N = 2000                   # episode-level bootstrap
SEED = 20261119                 # 사전등록 시드 (split·bootstrap 재현)
CAUSAL_A1_MIN = 5               # 사전등록: A1 크래시 episode 최소
CAUSAL_CTRL_MAX = 1             # 사전등록: 대조 arm 크래시 episode 최대


# ────────────────────────── 데이터 로딩 · INVALID 판정 ──────────────────────────

def parse_iso(ts):
    if not ts:
        return None
    ts = ts.replace("Z", "+00:00").replace("+0000", "+00:00")
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def load_episodes(root):
    episodes = []
    for meta_path in sorted(glob.glob(os.path.join(root, "*", "*", "episode_meta.json"))):
        ep_dir = os.path.dirname(meta_path)
        meta = json.load(open(meta_path))
        ep = {"dir": ep_dir, "meta": meta, "arm": meta["arm"],
              "episode_id": meta["episode_id"], "attempts": meta["attempts"],
              "invalid": []}
        # INVALID 판정 (원본 보존 — 기록만)
        n_fills = None
        aj = os.path.join(ep_dir, "attack.jsonl")
        if os.path.exists(aj):
            for line in open(aj, errors="ignore"):
                if '"op": "fill_done"' in line:
                    n_fills = json.loads(line).get("entries")
        if n_fills is not None and n_fills < 101:
            ep["invalid"].append("fill_incomplete:%d" % n_fills)
        for a in ep["attempts"]:
            g = a.get("gc_features_pre") or {}
            if g.get("cycles", -1) < 0:
                ep["invalid"].append("attempt_%d:gc_missing" % a["attempt_id"])
            if a.get("trigger_http_code") == -1 and not a.get("crash") and a.get("alive"):
                ep["invalid"].append("attempt_%d:conn_anomaly" % a["attempt_id"])
        episodes.append(ep)
    return episodes


# ────────────────────────── feature 추출 (사전 고정) ──────────────────────────

def attempt_features(a):
    g = a.get("gc_features_pre") or {}
    f = {}
    f["f1_cycles"] = float(g.get("cycles", 0) or 0)
    tt = parse_iso(a.get("t_trigger"))
    lw = parse_iso(g.get("last_cycle_wall"))
    f2 = (tt - lw).total_seconds() if (tt and lw and tt >= lw) else None
    f["f2_since_cycle_s"] = f2
    f["f3_humongous"] = float((g.get("hum_cause_pauses") or 0)
                              + (g.get("hum_delta_events") or 0))
    cap = float(g.get("heap_capacity_mb") or CAPACITY_MB_DEFAULT)
    used = g.get("last_gc_used_mb")
    if used is None:
        used = (a.get("cache_bytes_pre") or 0) / 1048576.0
    f["f4_occupancy"] = float(used) / cap
    f["f5_drop_to_trigger_s"] = float(a.get("drop_to_trigger_s") or 0)
    lcu, f2v = g.get("last_cycle_uptime_s"), f["f2_since_cycle_s"]
    if lcu is not None and f2v is not None:
        trig_up = lcu + f2v
        ups = [u for u in (g.get("cycle_uptimes") or []) if u > trig_up - 60.0]
        f["f6_cycle_rate_60s"] = float(len(ups))
    else:
        f["f6_cycle_rate_60s"] = None
    return f


def build_rows(episodes):
    rows, invalid_eps = [], []
    for ep in episodes:
        if ep["invalid"]:
            invalid_eps.append({"episode_id": ep["episode_id"], "reasons": ep["invalid"]})
            continue
        for a in ep["attempts"]:
            f = attempt_features(a)
            f["y"] = 1 if a.get("crash") else 0
            f["arm"] = ep["arm"]
            f["episode_id"] = ep["episode_id"]
            f["attempt_id"] = a["attempt_id"]
            rows.append(f)
    return rows, invalid_eps


FEATURES = ["f1_cycles", "f2_since_cycle_s", "f3_humongous", "f4_occupancy",
            "f5_drop_to_trigger_s", "f6_cycle_rate_60s"]
BASELINE = ["f4_occupancy"]


# ────────────────────────── 로지스틱 회귀 (stdlib, 결정론) ──────────────────────────

def logistic_train(X, y, feats, l2=1.0, iters=4000, lr=0.1):
    """X: dict rows. 표준화 + L2 + 고정 반복 GD — 재현 가능."""
    means = {k: 0.0 for k in feats}
    stds = {k: 1.0 for k in feats}
    for k in feats:
        vals = [r[k] if r[k] is not None else 0.0 for r in X]
        means[k] = sum(vals) / len(vals)
        var = sum((v - means[k]) ** 2 for v in vals) / max(1, len(vals) - 1)
        stds[k] = math.sqrt(var) if var > 1e-12 else 1.0
    w = {k: 0.0 for k in feats}
    b = 0.0
    n = len(X)
    for _ in range(iters):
        gw = {k: 0.0 for k in feats}
        gb = 0.0
        for r, yi in zip(X, y):
            z = b + sum(w[k] * ((r[k] if r[k] is not None else 0.0) - means[k]) / stds[k]
                        for k in feats)
            p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
            d = p - yi
            gb += d
            for k in feats:
                gw[k] += d * ((r[k] if r[k] is not None else 0.0) - means[k]) / stds[k]
        b -= lr * gb / n
        for k in feats:
            w[k] -= lr * (gw[k] / n + l2 * w[k] / n)
    return {"w": w, "b": b, "means": means, "stds": stds, "feats": feats}


def logistic_predict(model, r):
    z = model["b"] + sum(model["w"][k] * ((r[k] if r[k] is not None else 0.0)
                                          - model["means"][k]) / model["stds"][k]
                         for k in model["feats"])
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def brier(model, rows):
    if not rows:
        return None
    return sum((logistic_predict(model, r) - r["y"]) ** 2 for r in rows) / len(rows)


def base_rate_brier(rows_train, rows_test):
    """추가 baseline H00: 훈련 집합 사망률 상수 예측 — 모델이 필요한지의 하한."""
    if not rows_train:
        return None
    p = sum(r["y"] for r in rows_train) / len(rows_train)
    return sum((p - r["y"]) ** 2 for r in rows_test) / len(rows_test)


# ────────────────────────── episode 단위 split (arm 층화 5-fold) ──────────────────────────

def episode_folds(episodes):
    """arm별 episode를 정렬 후 round-robin 배분 — 각 fold는 arm 구성이 동일."""
    by_arm = {}
    for ep in episodes:
        by_arm.setdefault(ep["arm"], []).append(ep["episode_id"])
    for arm in by_arm:
        by_arm[arm].sort()
    fold_of = {}
    for arm, eps in by_arm.items():
        for i, eid in enumerate(eps):
            fold_of[eid] = i % N_FOLDS
    return fold_of


def cv_brier(rows, folds, feats):
    """episode-wise 5-fold CV — fold별 학습/평가, fold 평균 Brier 반환."""
    sums = {}
    for fold in range(N_FOLDS):
        train = [r for r in rows if folds[r["episode_id"]] != fold]
        test = [r for r in rows if folds[r["episode_id"]] == fold]
        if not train or not test or len(set(r["y"] for r in train)) < 2:
            sums[fold] = None
            continue
        m = logistic_train(train, [r["y"] for r in train], feats)
        sums[fold] = brier(m, test)
    vals = [v for v in sums.values() if v is not None]
    return (sum(vals) / len(vals)) if vals else None, sums


def bootstrap_brier_diff(rows, folds, n_boot=BOOT_N, seed=SEED):
    """episode-level resampling — Brier 개선(H0−H1)의 분포. episode가 재샘플 단위."""
    eps = sorted(set(r["episode_id"] for r in rows))
    rng = random.Random(seed)
    diffs = []
    for _ in range(n_boot):
        chosen = [rng.choice(eps) for _ in eps]
        sampled = [dict(r) for r in rows if r["episode_id"] in chosen]
        # 표준 CV 대신 단순 2-fold episode split (부트스트랩 내 속도)
        fold_of = {}
        for i, eid in enumerate(sorted(set(r["episode_id"] for r in sampled))):
            fold_of[eid] = i % 2
        tr = [r for r in sampled if fold_of[r["episode_id"]] == 0]
        te = [r for r in sampled if fold_of[r["episode_id"]] == 1]
        if not tr or not te or len(set(r["y"] for r in tr)) < 2:
            continue
        b0, _ = cv_brier(sampled, fold_of, BASELINE)
        m0 = logistic_train(tr, [r["y"] for r in tr], BASELINE)
        m1 = logistic_train(tr, [r["y"] for r in tr], FEATURES)
        b0s = brier(m0, te)
        b1s = brier(m1, te)
        if b0s is not None and b1s is not None:
            diffs.append(b0s - b1s)
    return diffs


# ────────────────────────── Fisher exact (episode 단위) ──────────────────────────

def fisher_exact(a, b, c, d):
    """[[a,b],[c,d]] two-sided — hypergeometric, stdlib."""
    n = a + b + c + d
    if n == 0:
        return 1.0
    def p(x, y, z, w):
        if min(x, y, z, w) < 0:
            return 0.0
        return math.comb(x + y, x) * math.comb(z + w, z) / math.comb(n, x + z)
    p0 = p(a, b, c, d)
    lo = max(0, a - d)
    hi = min(a + b, a + c)
    total = 0.0
    for x in range(lo, hi + 1):
        q = p(x, a + b - x, a + c - x, d - a + x)
        if q <= p0 * (1 + 1e-9):
            total += q
    return min(1.0, total)


# ────────────────────────── 메인 ──────────────────────────

def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "results", "phase1")
    episodes = load_episodes(root)
    rows, invalid_eps = build_rows(episodes)

    print("═══ Phase 2 분석 (사전등록 v1.0) ═══")
    print("episodes: %d loaded, %d INVALID" % (len(episodes), len(invalid_eps)))
    for iv in invalid_eps:
        print("  INVALID %s: %s" % (iv["episode_id"], ";".join(iv["reasons"])))
    by_arm_eps = {}
    for ep in episodes:
        if not ep["invalid"]:
            by_arm_eps.setdefault(ep["arm"], []).append(ep["episode_id"])
    for arm in sorted(by_arm_eps):
        eps = by_arm_eps[arm]
        n_crash_ep = sum(1 for eid in eps
                         if any(a.get("crash") for a in
                                next(e for e in episodes
                                     if e["episode_id"] == eid)["attempts"]))
        n_att = sum(1 for r in rows if r["arm"] == arm)
        n_crash_att = sum(1 for r in rows if r["arm"] == arm and r["y"] == 1)
        print("  %s: episodes=%d crash_episodes=%d attempts=%d crash_attempts=%d"
              % (arm, len(eps), n_crash_ep, n_att, n_crash_att))

    # ── 실험 A 판정 (§2-3 사전등록) ──
    print("\n── 실험 A: 인과 판정 (episode 단위) ──")
    crash_ep = {arm: 0 for arm in by_arm_eps}
    for arm, eps in by_arm_eps.items():
        for eid in eps:
            att = next(e for e in episodes if e["episode_id"] == eid)["attempts"]
            if any(a.get("crash") for a in att):
                crash_ep[arm] += 1
    verdict = "INSUFFICIENT-DATA"
    if all(len(v) > 0 for v in by_arm_eps.values()) and len(by_arm_eps) >= 2:
        a1n = len(by_arm_eps.get("A1", []))
        ctrl_ok = all(crash_ep.get(a, 99) <= CAUSAL_CTRL_MAX
                      for a in ("A2", "A3", "A4") if a in by_arm_eps)
        if a1n and crash_ep.get("A1", 0) >= CAUSAL_A1_MIN and ctrl_ok:
            verdict = "CAUSAL-SUPPORTED"
        elif crash_ep.get("A1", 0) == 0:
            verdict = "NOT-REPRODUCED"
        elif crash_ep.get("A4", -1) >= max(1, crash_ep.get("A1", 0)):
            verdict = "LOAD-DRIVEN (포화·부하가 원인)"
        else:
            verdict = "PARTIAL/INCONCLUSIVE"
    if "A1" in by_arm_eps and "A4" in by_arm_eps:
        a1c, a1nc = crash_ep["A1"], len(by_arm_eps["A1"]) - crash_ep["A1"]
        a4c, a4nc = crash_ep["A4"], len(by_arm_eps["A4"]) - crash_ep["A4"]
        pv = fisher_exact(a1c, a1nc, a4c, a4nc)
        print("  A1 %d/%d crash-ep vs A4 %d/%d — Fisher exact p=%.4f"
              % (a1c, len(by_arm_eps["A1"]), a4c, len(by_arm_eps["A4"]), pv))
    print("  VERDICT(A):", verdict)

    # ── 실험 B: 홀드아웃 예측 (§3 사전등록) ──
    print("\n── 실험 B: Brier 비교 (episode-wise 5-fold CV) ──")
    if len(set(r["y"] for r in rows)) < 2 or len(set(r["episode_id"] for r in rows)) < N_FOLDS:
        print("  INCONCLUSIVE — episode/레이블 부족 (episodes=%d, crash attempts=%d)"
              % (len(set(r["episode_id"] for r in rows)), sum(r["y"] for r in rows)))
        return 0
    folds = episode_folds([e for e in episodes if not e["invalid"]])
    b1, folds1 = cv_brier(rows, folds, FEATURES)
    b0, folds0 = cv_brier(rows, folds, BASELINE)
    rows_train_all = rows
    b00 = None
    print("  H0 (occupancy) Brier: %.4f  per-fold: %s"
          % (b0, ["%.3f" % v if v else "-" for v in folds0.values()]))
    print("  H1 (6-feat)    Brier: %.4f  per-fold: %s"
          % (b1, ["%.3f" % v if v else "-" for v in folds1.values()]))
    diff = b0 - b1 if (b0 is not None and b1 is not None) else None
    if diff is not None:
        print("  improvement (H0−H1): %.4f  (사전등록 threshold %.2f)" % (diff, BRIER_THRESHOLD))
        boot = bootstrap_brier_diff(rows, folds)
        if boot:
            boot.sort()
            lo, hi = boot[int(0.025 * len(boot))], boot[int(0.975 * len(boot)) - 1]
            print("  bootstrap 95%% CI of improvement: [%.4f, %.4f] (n_boot=%d)"
                  % (lo, hi, len(boot)))
            if diff >= BRIER_THRESHOLD and lo > 0:
                bverdict = "H1-SUPPORTED (개선 ≥0.05, CI>0)"
            elif hi < 0:
                bverdict = "H0-SUPPORTED (H1이 오히려 열등)"
            elif diff >= BRIER_THRESHOLD:
                bverdict = "INCONCLUSIVE-CI (개선 ≥0.05이나 CI가 0 포함)"
            else:
                bverdict = "H0/H2-REVIEW (개선 미달)"
            print("  VERDICT(B):", bverdict)
    # 검정력 명시 (사전등록 §3: 부족 시 INCONCLUSIVE 명시)
    n_pos = sum(r["y"] for r in rows)
    print("  표본: attempts=%d (CRASH=%d / SURVIVED=%d), episodes=%d"
          % (len(rows), n_pos, len(rows) - n_pos, len(set(r["episode_id"] for r in rows))))
    if n_pos < 10 or n_pos > len(rows) - 10:
        print("  ⚠ 검정력 부족 경고: CRASH 표본 <10 — 개선 폭 0.05 검출에 불충분 → "
              "결과를 INCONCLUSIVE로 명시할 것")
    return 0


if __name__ == "__main__":
    sys.exit(main())
