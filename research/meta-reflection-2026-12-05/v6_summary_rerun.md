# 허용된 재실행 출력 원문 — 메타-회고 2026-12-05

- 기준 HEAD: fb346eac57cc25da5488b2ee7b8c0e47a29b8bca
- 실행 시각(KST): 2026-12-05 07:30:33 KST / UTC: 2026-12-04T22:30:33Z
- python3: Python 3.14.7 (/opt/homebrew/bin/python3)
- 옵션: -B (바이트코드 미기록). TMPDIR 은 스크래치(/tmp/meta-reflection-2026-12-05/tmp)로 지정 — test_verdict.py 의 tempfile 이 저장소 밖·스크래치 안에서만 쓰도록

## 0. 재실행 대상 파일의 sha256 (실행 전)
36bd8db9c4cf38543906cb282ca4bc5d3df463a872a10b714575628c2e62b2d4  exploit/results/v6-campaign-20261203-140035.tsv
b2c03cab55ee578e64dc9825d263c9d4e6a5987a0ca63c56414634252afec1a6  exploit/results/v6-campaign-20261203-140035.log
67b581dd7e979e7ec8b91a8ddd068cc506c24ff60ea0733b4ad996b5d6ca060e  exploit/verdict.py
b827e22910e44d873a8194be3d220b1b82fb4d7cf5bf51701bcd6920d3d7cb72  exploit/tests/test_verdict.py
892186b99014f7d76ebae20b6c8e2d1774e8914de07bf7028e11a0b363649264  exploit/j4s_rce.sh
b3e49c4e6eb56281e70f89a9436709bd4110ffc37d0a5841e1bac288fb7def86  exploit/j4s_rce.py
f906fca753da6733eb5ac330f343869eac5cdfc0b0c2a736876d1cf7a575b4a8  exploit/jhttp.java
b3f9c091fa0780b4c745df67b737b5342c25f954918149fd0c73c6636f9f0098  exploit/v6_campaign.sh
1e68676f9cbd6fcf5e697656bab107a9283c3a7974e8aa97b059d684510900fd  exploit/src/J4sRceVictim.java
43bdaa34dc5604ea4250cee7c613bb24c1fe655977c35eda3a73111534ab0ec0  research/analysis/v6_summary.py
48d57dd91cef5e491a8015237c98a85564b9d968b72230a34802257c4eb4215f  research/analysis/agg_chain_results.py
d26f96cfdbbe04a0dcea4593e648ef3905ae18d07cd9d813bdf20f7036626cc2  research/schedules/v6-2026-12-02.json
97bd86872723ed5c4a9444d85c964c52bab4d8770e3af41fd209b6293f166831  research/schedules/make_v6.py
04a0ccb7048602d0c68fca97ff3064c375ec9cc757d82616b5f9b7848685d756  research/PREREG-V6-2026-12-02.md

## 1. python3 -B exploit/tests/test_verdict.py

```
.....................................................
----------------------------------------------------------------------
Ran 53 tests in 0.038s

OK
[exit 0]
```

## 2. python3 -B research/analysis/v6_summary.py

```
| 칸 | 유효 run | PASS k | FAIL | NOT_TESTED | INVALID | **k/n (1차)** | 95% Wilson | PASS/손상 관측 (보고용) | 생존 PASS/FAIL | 쓰기 증명 PASS |
|---|---|---|---|---|---|---|---|---|---|---|
| 취약 · 17.0.21+9 · 체인 5 | 10 | 10 | 0 | 0 | 0 | **10/10 (100%)** | [0.72, 1.00] | 10/10 (100%) | 10/0 | 10/10 (100%) |
| 취약 · 17.0.21+9 · 체인 6 · oracle | 10 | 10 | 0 | 0 | 0 | **10/10 (100%)** | [0.72, 1.00] | 10/10 (100%) | 10/0 | – |
| 취약 · 17.0.21+9 · 체인 6 · 빌드 상수 | 10 | 10 | 0 | 0 | 0 | **10/10 (100%)** | [0.72, 1.00] | 10/10 (100%) | 10/0 | – |
| 완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics · 체인 5 | 10 | 0 | 0 | 10 | 0 | **0/10 (0%)** | [0.00, 0.28] | – | 10/0 | – |
| 완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics · 체인 6 · oracle | 10 | 0 | 0 | 10 | 0 | **0/10 (0%)** | [0.00, 0.28] | – | 10/0 | – |
| 완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics · 체인 6 · 빌드 상수 | 10 | 0 | 0 | 10 | 0 | **0/10 (0%)** | [0.00, 0.28] | – | 10/0 | – |
| 패치 · 17.0.21.1+2 · 체인 5 | 10 | 0 | 0 | 10 | 0 | **0/10 (0%)** | [0.00, 0.28] | – | 10/0 | – |
| 패치 · 17.0.21.1+2 · 체인 6 · oracle | 10 | 0 | 0 | 10 | 0 | **0/10 (0%)** | [0.00, 0.28] | – | 10/0 | – |
| 패치 · 17.0.21.1+2 · 체인 6 · 빌드 상수 | 10 | 0 | 0 | 10 | 0 | **0/10 (0%)** | [0.00, 0.28] | – | 10/0 | – |

run 90개(공격 시작 90, 하네스 실패 0), 스케줄 90항목
대조 칸(사전등록 §5.3): mitig-c5: 세 축 NOT_TESTED 10 / 유효 10, 손상 없음 10; mitig-c6o: 세 축 NOT_TESTED 10 / 유효 10, 손상 없음 10; mitig-c6b: 세 축 NOT_TESTED 10 / 유효 10, 손상 없음 10; patched-c5: 세 축 NOT_TESTED 10 / 유효 10, 손상 없음 10; patched-c6o: 세 축 NOT_TESTED 10 / 유효 10, 손상 없음 10; patched-c6b: 세 축 NOT_TESTED 10 / 유효 10, 손상 없음 10

사유 분해 (칸 · 축 · 상태 → 사유: 건수):
  mitig-c5    NOT_TESTED no corruption observed - chain not reached: 10
  mitig-c6o   NOT_TESTED no corruption observed - chain not reached: 10
  mitig-c6b   NOT_TESTED no corruption observed - chain not reached: 10
  patched-c5  NOT_TESTED no corruption observed - chain not reached: 10
  patched-c6o NOT_TESTED no corruption observed - chain not reached: 10
  patched-c6b NOT_TESTED no corruption observed - chain not reached: 10
공격자가 ok 를 주장했는데 피해자 증거가 PASS 를 내주지 않은 run: 0건
피해자 사망(VICTIM_ALIVE FAIL) run: 0건, 그중 체인 PASS: 0건
피해자 증거로 PASS(공격자는 FAILED 를 주장)한 run: 0건
[exit 0]
```

## 3. python3 -B research/analysis/agg_chain_results.py exploit/results

```
■ 표 1 — 구형 요약(summary.txt) 분류 · 11/24~25 · 오라클 보강 전
| 조건 | run | 체인 5 (토큰 경유) | 체인 6 · 빌드 상수 방식 | 체인 6 · oracle 방식 |
|---|---|---|---|---|
| 17.0.21+9 · CDS 기본 | 15 | ok 15 | ok 5 (미시도 6) | ok 4 |
| 17.0.21+9 · CDS 기본 · 원격 | 2 | ok 2 | ok 1 (미시도 1) | – |
| 17.0.8+7 · CDS 기본 | 7 | ok 7 | ok 2 (미시도 2) | ok 3 |
| 17.0.19+10 · CDS 기본 | 4 | ok 4 | ok 1 | ok 3 |
| 17.0.18+8 · CDS 기본 | 2 | ok 2 | ok 1 | ok 1 |
| 17.0.21+9 · CDS 끔 (-Xshare:off) | 10 | ok 6, victim_crash 4 | failed 1 | failed 4, victim_crash 4, ok 1 |
| 완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics | 2 | – | – | – |
| 패치 · 17.0.21.1+2 | 2 | – | – | – |

■ 표 2 — verdict.py 판정 (Issue #2 오라클) — 표 1과 합산하지 않는다
| 조건 | run | 체인 5 (토큰 경유) | 체인 6 · 빌드 상수 방식 | 체인 6 · oracle 방식 | 생존 PASS/FAIL/INVALID |
|---|---|---|---|---|---|
| 17.0.21+9 · CDS 기본 | 30 | ok 10 | ok 10 | ok 10 | 30/0/0 |
| 완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics | 30 | not_reached 10 | not_reached 10 | not_reached 10 | 30/0/0 |
| 패치 · 17.0.21.1+2 | 30 | not_reached 10 | not_reached 10 | not_reached 10 | 30/0/0 |

(run 차원 INVALID·하네스 실패 run은 어느 체인의 결과도 아니지만, 어느 체인에서 끊겼는지 알 수 없어 두 체인 열에 함께 `harness`·`invalid`로 적힌다)
합계: 표 1 44건, 표 2 90건, 요약·판정 모두 없는 run: rce-vuln-20261124-213424/run1
[exit 0]
```

## 4. 원자료 대조 — checks.py (python3 -I -B, 2026-12-05)

저장소 파이썬을 import 하지 않는다. 원장·스케줄·run 디렉터리·피해자 로그·GC 로그·HOLD 원장을 직접 읽어 센다.

```
## A. 원장 ↔ 스케줄 ↔ run 디렉터리
원장 sha256: 36bd8db9c4cf38543906cb282ca4bc5d3df463a872a10b714575628c2e62b2d4 (33212 바이트, 줄 수 91 = 머리글 1 + 데이터 90)
스케줄 항목 90, 블록 수 10, 블록당 칸 종류 [9], n_per_cell=10, seed=20261202
원장 순서 = 스케줄 순서(id): True
try 분포: {'1': 90}
run ID 중복: 0, pod UID 고유: 90/90
원장의 overall 값 분포: {'NOT_TESTED': 60, 'PASS': 30}
문제: 0 []
  vuln-c5    run 10 | overall {'PASS': 10} | 체인축 {'PASS': 10} | 생존 {'PASS': 10} | 손상 {'observed': 10} | 쓰기 {'PASS': 10} | java ['17.0.21']
  vuln-c6o   run 10 | overall {'PASS': 10} | 체인축 {'PASS': 10} | 생존 {'PASS': 10} | 손상 {'observed': 10} | 쓰기 - | java ['17.0.21']
  vuln-c6b   run 10 | overall {'PASS': 10} | 체인축 {'PASS': 10} | 생존 {'PASS': 10} | 손상 {'observed': 10} | 쓰기 - | java ['17.0.21']
  mitig-c5   run 10 | overall {'NOT_TESTED': 10} | 체인축 {'NOT_TESTED': 10} | 생존 {'PASS': 10} | 손상 {'none': 10} | 쓰기 {'NOT_TESTED': 10} | java ['17.0.21']
  mitig-c6o  run 10 | overall {'NOT_TESTED': 10} | 체인축 {'NOT_TESTED': 10} | 생존 {'PASS': 10} | 손상 {'none': 10} | 쓰기 - | java ['17.0.21']
  mitig-c6b  run 10 | overall {'NOT_TESTED': 10} | 체인축 {'NOT_TESTED': 10} | 생존 {'PASS': 10} | 손상 {'none': 10} | 쓰기 - | java ['17.0.21']
  patched-c5 run 10 | overall {'NOT_TESTED': 10} | 체인축 {'NOT_TESTED': 10} | 생존 {'PASS': 10} | 손상 {'none': 10} | 쓰기 {'NOT_TESTED': 10} | java ['17.0.21.1']
  patched-c6o run 10 | overall {'NOT_TESTED': 10} | 체인축 {'NOT_TESTED': 10} | 생존 {'PASS': 10} | 손상 {'none': 10} | 쓰기 - | java ['17.0.21.1']
  patched-c6b run 10 | overall {'NOT_TESTED': 10} | 체인축 {'NOT_TESTED': 10} | 생존 {'PASS': 10} | 손상 {'none': 10} | 쓰기 - | java ['17.0.21.1']

## B. run별 증거 — 판정기 없이 직접 확인
취약 c5 10, 취약 c6 oracle 10, 취약 c6 build 10, 대조 60 — 조건 위반 0건 []
체인 5 run 10건: ops exec exit 분포 {'0': 10}, exec 토큰 지문 = admin_fp 10/10, PATCH 줄 {'off=5308416': 10}, 캐너리 mtime − 공격 시작(피해자 시계) [47.0, 47.0, 47.0, 47.0, 48.0, 48.0, 48.0, 48.0, 48.0, 48.0]
체인 6 run 20건: 마커 mtime − 공격 시작(피해자 시계) [32.0, 32.0, 32.0, 32.0, 32.0, 32.0, 33.0, 33.0, 33.0, 33.0, 33.0, 33.0, 33.0, 33.0, 33.0, 33.0, 34.0, 34.0, 34.0, 34.0]
dispatcher_ok(판정기 기록) 분포: {('vuln-c5', 0): 10, ('vuln-c6o', 2): 10, ('vuln-c6b', 1): 10, ('mitig-c5', 0): 10, ('mitig-c6o', 0): 10, ('mitig-c6b', 0): 10, ('patched-c5', 0): 10, ('patched-c6o', 0): 10, ('patched-c6b', 0): 10}
체인 6 run의 dispatcher 줄 (칸, 줄 수, 그중 threw 줄): {('vuln-c6o', 12, 10): 10, ('vuln-c6b', 1, 0): 10}
체인 6 run의 PATCH 기록 줄 수 (칸, 줄 수): {('vuln-c6o', 47): 10, ('vuln-c6b', 6): 10}
러너 시계 − 피해자 시계 (초) 분포: {'+0': 90}

## C. k/n 과 95% Wilson (독립 계산)
  vuln-c5    k/n = 10/10  Wilson [0.722467, 1.000000]  → 표기 [0.72, 1.00]
  vuln-c6o   k/n = 10/10  Wilson [0.722467, 1.000000]  → 표기 [0.72, 1.00]
  vuln-c6b   k/n = 10/10  Wilson [0.722467, 1.000000]  → 표기 [0.72, 1.00]
  mitig-c5   k/n = 0/10  Wilson [0.000000, 0.277533]  → 표기 [0.00, 0.28]
  mitig-c6o  k/n = 0/10  Wilson [0.000000, 0.277533]  → 표기 [0.00, 0.28]
  mitig-c6b  k/n = 0/10  Wilson [0.000000, 0.277533]  → 표기 [0.00, 0.28]
  patched-c5 k/n = 0/10  Wilson [0.000000, 0.277533]  → 표기 [0.00, 0.28]
  patched-c6o k/n = 0/10  Wilson [0.000000, 0.277533]  → 표기 [0.00, 0.28]
  patched-c6b k/n = 0/10  Wilson [0.000000, 0.277533]  → 표기 [0.00, 0.28]

## D. gc.log·hs_err·kubectl-stderr·공격자 끝줄
run 디렉터리 파일 수 분포: {10: 90}
hs_err-full 파일(캠페인 2): 0개
kubectl-stderr.log 가 비어 있지 않은 run: 1 ['v6-b06-patched-c6o']
gc.log — (young, full) 분포: {'vuln-c5': {'4/0': 10}, 'vuln-c6o': {'4/0': 10}, 'vuln-c6b': {'4/0': 10}, 'mitig-c5': {'6/0': 10}, 'mitig-c6o': {'6/0': 10}, 'mitig-c6b': {'6/0': 10}, 'patched-c5': {'6/0': 10}, 'patched-c6o': {'6/0': 10}, 'patched-c6b': {'6/0': 10}}
취약 run의 마지막 young GC 시각(JVM uptime 초) 범위: 33.488 ~ 35.593
공격자 끝줄 'CVE-2026-114938 alone': {'vuln-c5/alone': 10, 'vuln-c6o/other': 10, 'vuln-c6b/other': 10, 'mitig-c5/other': 10, 'mitig-c6o/other': 10, 'mitig-c6b/other': 10, 'patched-c5/other': 10, 'patched-c6o/other': 10, 'patched-c6b/other': 10}
공격자 로그 trigger 줄 수: {1: 30, 3: 60}
공격자 마지막 VERDICT 줄에 "CVE-2026-114938 alone" 이 있는 run: 30 / 30 (취약)
VERDICT: 줄 수 (칸, 줄 수): {('vuln-c5', 1): 10, ('vuln-c6o', 2): 10, ('vuln-c6b', 2): 10, ('mitig-c5', 1): 10, ('mitig-c6o', 1): 10, ('mitig-c6b', 1): 10, ('patched-c5', 1): 10, ('patched-c6o', 1): 10, ('patched-c6b', 1): 10}
공격 시작→종료 파일 발견(초) (칸, 초): {('mitig-c5', 56): 1, ('mitig-c5', 57): 9, ('mitig-c6b', 56): 3, ('mitig-c6b', 57): 6, ('mitig-c6b', 58): 1, ('mitig-c6o', 57): 10, ('patched-c5', 57): 9, ('patched-c5', 58): 1, ('patched-c6b', 54): 2, ('patched-c6b', 57): 8, ('patched-c6o', 57): 8, ('patched-c6o', 58): 2, ('vuln-c5', 47): 2, ('vuln-c5', 48): 2, ('vuln-c5', 49): 1, ('vuln-c5', 50): 2, ('vuln-c5', 51): 3, ('vuln-c6b', 34): 3, ('vuln-c6b', 35): 7, ('vuln-c6o', 34): 1, ('vuln-c6o', 35): 9}

## E. 시각·소요
원장 순서대로 본 첫 run ID 시각(UTC) 20261203T050036Z, 마지막 run ID 시각 20261203T074726Z, 마지막 run 소요 118초 → 끝 (아래 구동 로그 비교)
러너 소요(초): 최소 96, 최대 123, 중앙값 118, 합 10124초 = 2시간 48분 44초
칸별 소요(최소, 최대, 중앙): {'vuln-c5': (109, 117, '113'), 'vuln-c6o': (96, 97, '96'), 'vuln-c6b': (96, 97, '96'), 'mitig-c5': (118, 119, '118'), 'mitig-c6o': (118, 123, '118'), 'mitig-c6b': (112, 119, '118'), 'patched-c5': (112, 119, '118'), 'patched-c6o': (118, 120, '118'), 'patched-c6b': (113, 118, '118')}
구동 로그 줄 수 1771, 첫 줄: 05:00:35Z campaign start: schedule ../research/schedules/v6-2026-12-02.json (90 entries)
구동 로그 마지막 줄 3개: ['10 v6-vuln-c5 PASS', '10 v6-vuln-c6b PASS', '10 v6-vuln-c6o PASS']
구동 로그 STOP 0, 'harness failure' 1, 'not ready' 0
run 줄(구동 로그) 90개, 첫 05:02:33Z v6-b01-mitig-c5 (try 1, 118s): NOT_TESTED  chain5=, 마지막 07:49:24Z v6-b10-patched-c6b (try 1, 118s): NOT_TESTED  chai

## F. victim.log — decode id= 줄, 로그 주입 탐색
decode id= 줄 합계 48810, id 의 종류 수 144 (앞의 것: [('warm', 36000), ('f000', 90), ('f001', 90), ('f002', 90), ('f003', 90), ('f004', 90)])
id 가 warm/f###/trig# 패턴이 아닌 줄: 0 []
400자 넘는 줄 0 []
줄 머리 분포(상위 12): [('[victim] dec', 48810), ('[victim] pat', 540), ('[victim] ops', 530), ('[victim] act', 130), ('[victim] jav', 90), ('[victim] OPS', 90), ('READY port=1', 90)]

```

## 5. 선택 재판정 — rejudge.py (python3 -B; exploit/verdict.py 를 import)

```
캠페인 2: run 디렉터리 90, 재판정 = 디스크 verdict.json (딕셔너리 전체 일치) 90, 불일치 0
    overall=NOT_TESTED corruption=none     harness=False : 60
    overall=PASS       corruption=observed harness=False : 30
HOLD(캠페인 1): run 디렉터리 92, 재판정 = 디스크 verdict.json (딕셔너리 전체 일치) 92, 불일치 0
    overall=INVALID    corruption=none     harness=True  : 1
    overall=INVALID    corruption=unknown  harness=True  : 2
    overall=NOT_TESTED corruption=none     harness=False : 59
    overall=PASS       corruption=observed harness=False : 30
시동 실행: run 디렉터리 35, 재판정 = 디스크 verdict.json (딕셔너리 전체 일치) 9, 불일치 26
    overall=INVALID    corruption=observed harness=False : 7
    overall=INVALID    corruption=unknown  harness=True  : 1
    overall=NOT_TESTED corruption=none     harness=False : 12
    overall=PASS       corruption=observed harness=False : 15
    불일치/비교불가: exploit/results/rce-shake-diag-deopt-20261203-074903/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v1-20261202-125811/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v2-20261202-130607/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v3-jvm-20261202-134751/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v3-mitig-20261202-135114/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v3-patched-20261202-135312/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v3-token-20261202-134927/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v4-jvm-20261202-135507/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v4-jvm-b-20261202-140507/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v4-mitig-20261202-135845/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v4-patched-20261202-140041/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v4-token-20261202-135655/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v5-jvm-20261202-140700/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v5-jvm-b-20261202-140834/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v5-mitig-20261202-141157/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v5-patched-20261202-141354/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v5-token-20261202-141008/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v6-jvm-20261202-141651/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v6-jvm-b-20261202-141825/run1: 불일치
    불일치/비교불가: exploit/results/rce-shake-v6-mitig-20261202-142146/run1: 불일치

```

## 6. 체인 5 판정 구멍 오프라인 재현 — forge_check.py (python3 -B; 합성 증거를 judge() 에 투입, 공격자·러너 미실행)

```
X1 dispatcher 가 캐너리를 만든 기록 + exec 기록줄 1건(공격자는 exec 실패 주장)  CHAIN5=PASS     CHAIN6=NOT_TESTED WRITE=PASS ALIVE=PASS overall=PASS dispatcher_ok=1
X1b 같은 형태, 공격자가 exec 성공을 주장                                CHAIN5=PASS     CHAIN6=NOT_TESTED WRITE=PASS ALIVE=PASS overall=PASS dispatcher_ok=1
X2 통제: dispatcher 줄 없음(정상 체인 5 형태)                         CHAIN5=PASS     CHAIN6=NOT_TESTED WRITE=PASS ALIVE=PASS overall=PASS dispatcher_ok=0
X2b 통제: dispatcher 줄 없고 exec 기록줄 0건                        CHAIN5=INVALID  CHAIN6=NOT_TESTED WRITE=PASS ALIVE=PASS overall=INVALID dispatcher_ok=0
X3 체인 6 형태 + 권한 경로 exec 1건                                 CHAIN5=NOT_TESTED CHAIN6=INVALID    WRITE=NOT_TESTED ALIVE=PASS overall=INVALID dispatcher_ok=1
X1 reasons: ['CHAIN6_JVM_EXEC: goal excludes chain 6']

```

## 7. 관측 수치 재계산 — obs_check.py (python3 -I -B; 취약 30run 의 attacker.log 에서)

```
== v6-vuln-c5 (run 10) ==
   t_trigger                  n=10  min=34.0  max=35.0
   trigger→exec               n=10  min=16.0  max=17.8
   t_exec                     n=10  min=50.1  max=51.9
   공격 전체(초)                   n=10  min=46.4  max=48.0
   요청 수                       n=10  min=29920  max=29922
   keep-alive 연결 수            n=10  min=2  max=2
   송신 MiB                     n=10  min=2281  max=2281
   최대 단일 본문 MiB               n=10  min=6.67  max=6.67
   수신 MiB                     n=10  min=449  max=449
   GC 전 힙 사용 MiB              n=10  min=1927  max=1929
   GC 후 힙 사용 MiB              n=10  min=712  max=714
   young 쓰레기 MiB              n=10  min=851  max=851
   펌프 MB                      n=10  min=851  max=851
   마지막 타임스탬프(초)               n=10  min=50.1  max=51.9
== v6-vuln-c6b (run 10) ==
   t_trigger                  n=10  min=33.0  max=34.0
   trigger→jvm-exec요청         n=10  min=2.0  max=3.0
   공격 전체(초)                   n=10  min=31.7  max=32.8
   요청 수                       n=10  min=29711  max=29720
   keep-alive 연결 수            n=10  min=2  max=2
   송신 MiB                     n=10  min=2281  max=2281
   최대 단일 본문 MiB               n=10  min=6.67  max=6.67
   수신 MiB                     n=10  min=179  max=179
   GC 전 힙 사용 MiB              n=10  min=1927  max=1929
   GC 후 힙 사용 MiB              n=10  min=712  max=714
   young 쓰레기 MiB              n=10  min=851  max=851
   펌프 MB                      n=10  min=851  max=851
   마지막 타임스탬프(초)               n=10  min=36.0  max=37.0
== v6-vuln-c6o (run 10) ==
   t_trigger                  n=10  min=34.0  max=35.0
   trigger→jvm-exec요청         n=10  min=2.0  max=3.0
   공격 전체(초)                   n=10  min=32.2  max=33.7
   요청 수                       n=10  min=29749  max=29782
   keep-alive 연결 수            n=10  min=2  max=2
   송신 MiB                     n=10  min=2263  max=2281
   최대 단일 본문 MiB               n=10  min=6.67  max=6.67
   수신 MiB                     n=10  min=179  max=191
   GC 전 힙 사용 MiB              n=10  min=1913  max=1929
   GC 후 힙 사용 MiB              n=10  min=711  max=714
   young 쓰레기 MiB              n=10  min=837  max=851
   펌프 MB                      n=10  min=837  max=851
   마지막 타임스탬프(초)               n=10  min=36.0  max=38.0

```

## 8. 공개 위생 스캔 — hygiene.py (python3 -I -B; 값은 찍지 않는다)

```
추적 파일 수(jdk17u 제외): 3568
hs_err 의 OPS_PASS 필드: {}
OPS-PASS/OPS-TOKEN 키 뒤 값의 형태(줄 길이 600 이하만):
   OPS-PASS=    OTHER:" + OPS_PA: 1
   OPS-PASS=    OTHER:)[0-9a-f]+: 2
   OPS-PASS=    OTHER:.*' | head: 1
   OPS-PASS=    masked: 267
   OPS-TOKEN    OTHER:"$D/ops.lo: 1
   OPS-TOKEN    OTHER:)[0-9a-f]+: 2
   OPS-TOKEN    masked: 264
   OPS_PASS=    OTHER:$($K logs : 1
   OPS_PASS=    OTHER:$OPS_PASS : 1
   OPS_PASS=    OTHER:<password>: 1
마스킹 아님으로 분류된 곳: 10
   exploit/j4s_rce.sh:181 OPS-PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: .*' | head)
   exploit/j4s_rce.sh:181 OPS_PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: $($K logs )
   exploit/j4s_rce.sh:182 OPS_PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: $OPS_PASS )
   exploit/j4s_rce.sh:189 OPS-TOKEN  뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: )[0-9a-f]+)
   exploit/j4s_rce.sh:287 OPS-TOKEN  뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: "$D/ops.lo)
   exploit/j4s_rce.sh:288 OPS-TOKEN  뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: )[0-9a-f]+)
   exploit/j4s_rce.sh:323 OPS-PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: )[0-9a-f]+)
   exploit/ops_client.py:8 OPS_PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: <password>)
   exploit/runtime_study.sh:36 OPS-PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: )[0-9a-f]+)
   exploit/src/J4sRceVictim.java:158 OPS-PASS= 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: " + OPS_PA)
이메일 형태 (파일, 줄, 도메인 끝 6자): {('README.md', 3, 'il.com'): 1, ('exploit/results/pcap/j4s-chain6-remote-share.tar.gz', 10426, 'A@E.TM'): 1, ('research/data/main-2026-11-23/dev01/ep/main-b07-A4/stdout.log.gz', 84, 'P@i.WE'): 1}
루프백 외 IPv4 — 상위 폴더별 줄 수: {'CORRECTION-3.md/': 5, 'CORRECTION.md/': 1, 'DEFENDER-GUIDE.md/': 15, 'GOAL-deep-analysis.md/': 2, 'GOAL-find-and-exploit.md/': 2, 'HANDOFF.md/': 6, 'KISA-REPLY-2026-11-20.md/': 9, 'OOB-OBSERVATION-2026-11-18.md/': 1, 'OPS-SHARING-2026-11-18.md/': 2, 'README.md/': 10, 'RESEARCH-PLAN-2026-11-19.md/': 1, 'RESEARCH-PLAN-2026-11-23.md/': 8, 'candidate-triage-2026-11-17.md/': 1, 'check_patch.sh/': 2, 'exploit/E2E-EXPLOIT-SUITE.md': 5, 'exploit/README.md': 2, 'exploit/j4s_rce.sh': 2, 'exploit/results': 451, 'exploit/src': 2, 'ops/README.md': 2, 'ops/build_jdk17u.sh': 2, 'ops/inventory.sh': 9, 'ops/mitigate-top4.sh': 2, 'ops/mitigate.sh': 2, 'ops/monitor.sh': 6, 'research/PREREG-2026-11-23.md': 3, 'research/PREREG-V6-2026-12-02.md': 1, 'research/PUBLIC-POC-CROSSCHECK-2026-12-02.md': 2, 'research/README.md': 1, 'research/RESULTS-2026-11-23.md': 4, 'research/RESULTS-V6-2026-12-03.md': 4, 'research/analysis': 3, 'research/data': 1725, 'research/image-digests-2026-11-23.txt': 2, 'research/lab': 1, 'research/reviews': 2, 'research/schedules': 43, 'vuln-analysis-2026-11-17.md/': 8}
루프백 외 IPv4 값의 종류 수: 19

```

## 9. 비고

- 위 출력은 모두 2026-12-05 KST 오전 07:30(기록 시점)〔등록 정정 — 등록 때〕 의 것이다. 저장소는 읽기만 했다.
- rejudge 의 시동 실행 26건 불일치는 예상된 값이다(옛 판정기의 verdict.json); verdict-rejudged.json 과는 비교하지 않았다.
- hygiene 의 "마스킹 아님" 10곳은 러너·소스 코드의 마스킹 명령 줄과 사용법 안내 줄이다(거짓 경보). hs_err OPS_PASS 정규식은 서식 차이로 0건을 찍았고, 두 파일의 <redacted> 여부는 따로 확인했다(값의 길이만 출력).
- IP 스캔은 조악하다(버전 문자열 오탐 다수) — 내부 주소의 정확한 파일·줄 수는 확인 못 함.
