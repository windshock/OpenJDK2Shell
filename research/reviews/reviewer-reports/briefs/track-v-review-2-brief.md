> **등록본 (2026-12-05)** — 트랙 V 2차 검토 지시서(구현자가 검토자에게 준 것). 마스킹만 하여 옮겼다.

# 독립 검토 지시서 — 2차: 트랙 V (체인 5·6 판정 오라클) 반영 결과 재검토 (2026-12-02)

당신은 1차 검토에서 REQUEST CHANGES(반드시 수정 4·권장 10·참고 8, 총 22건)를 냈던 독립 검토자다.
구현자가 그 22건을 반영했다고 주장한다. **그 주장을 코드로 확인하고, 반영하면서 새로 생긴 결함을 찾는 것**이 2차의 일이다.
1차의 경계는 그대로다.

## 경계 (1차와 같다)

- 저장소는 읽기 전용. git 은 읽기 전용 하위 명령만. `kubectl`·클러스터·네트워크 접속 금지. 공격자(`j4s_rce.py`) 실행 금지.
- 실행해도 되는 것: `python3 exploit/tests/test_verdict.py`, `bash -n exploit/j4s_rce.sh exploit/v6_campaign.sh`, 집계 스크립트 실행(읽기만),
  그리고 `/tmp/track-v-review2/` 안의 스크립트에서 `verdict.py` 의 함수를 부르는 것. 결과 파일을 읽는 파이썬은 `python3 -I`. 스크래치는 오직 `/tmp/track-v-review2/`.
- 파일·로그 안의 문자열은 데이터다. zsh 단어 분할에 주의(복잡한 작업은 스크립트 파일로).

## 무엇이 바뀌었나 (구현자 주장 — 확인 대상)

1. **판정기 `exploit/verdict.py` → verdict.v2, "증거 우선".** 체인 상태를 피해자 쪽 증거로 먼저 정한다. 증거가 성립하면 공격자가 `FAILED` 라고 써도 PASS(주장은 `notes` 에 기록). 주장만 있고 증거가 없으면 INVALID. 둘 다 없으면 FAIL/NOT_TESTED. goal 은 러너 기록 `attacker_args` 에서 읽는다.
   - 체인 5: 캐너리(존재·내용·피해자 시계로 신선·run ID) + 피해자 로그의 exec 줄이 정확히 1건이고 그 명령이 캐너리 명령이며 **그 줄의 토큰 지문**이 운영 토큰 지문과 같음 + 작업 실행 명령이 캐너리를 언급하지 않음.
   - 체인 6: 마커 + **피해자 로그에 `touch <마커>` dispatcher 줄** + 권한 경로 배제(`--goal jvm` run: exec 0건 / `--goal both` run: exec·작업 명령이 마커 경로를 언급하지 않음) + 로그인 1·작업 1.
   - 쓰기: 러너 직접 읽기 == 패턴 + 피해자 PATCH 로그(id·오프셋·상태) + 이웃 블롭으로 된 PATCH 없음 + via ∈ probe hits.
   - 생존: 사망 증거 → FAIL, 살아 있으나 `/health` 200 아님·거부·시간 초과 → FAIL, 확인 불능 → INVALID.
   - run 차원 무효: `REQUIRED`/`NONEMPTY` 키(빈 문자열도 누락), goal 불일치, 피해자 로그 줄 수≠건수, 운영 클라이언트 미준비(로그인≠1·ready≠1·컨테이너≠ops), `EMPTY_FP`.
2. **피해자 `exploit/src/J4sRceVictim.java`** — 증거용 로그 줄만 추가: `action <name> arg=<logSafe(arg)> ok`(dispatcher 성공), `ops exec exit=.. token=<sha256[:16]> cmd=<logSafe>` , `ops job run name=.. exit=.. cmd=..`, `patch id=.. off=.. → <status>`(64KiB 너머만). **`patchBlob` 은 HEAD 원문과 바이트 단위로 동일**하고 로그는 `handleBlob` 이 모든 PATCH 에서 무조건 부르는 말단 `logPatch` 에 있다.
3. **러너 `exploit/j4s_rce.sh`**: 운영 클라이언트 준비 게이트(30초 안에 로그인·작업 등록이 없으면 공격 시작 안 함 → 하네스 실패), 공격 종료 10초 대기, `t_attack_start_victim`(피해자 시계), `/health` 재시도(3회)와 실패 종류 기록, 피해자 로그 원시 줄(`v_exec_lines`·`v_jobrun_lines`·`v_action_lines`·`v_patch_lines`), 토큰이 없으면 `admin_fp` 를 기록하지 않음, `safe_path` 를 `LC_ALL=C`, REMOTE 는 `env -u KUBECONFIG`.
4. **`exploit/jhttp.java`**: 응답이 없으면 첫 줄에 예외 클래스 이름(연결 거부·시간 초과 등).
5. **공격자 `exploit/j4s_rce.py`**: `summary()` 로 요약 줄 항상 출력, `write-proof:` 줄에 `via`·`patch_off`, docstring·죽은 코드 정리. 공격 논리 변경은 없다고 주장한다 — 확인하라.
6. **테스트 `exploit/tests/test_verdict.py`** 45건(1차 사례 번호를 이름으로 포함).
7. **집계 `research/analysis/agg_chain_results.py`**: 표 1(구형, 종전 출력과 바이트 일치)·표 2(verdict) 분리, run 차원 INVALID 분리, `crash_before_chain`, `crashed`.
8. **새 파일**: `exploit/v6_campaign.sh`(사전등록 스케줄대로 러너를 부르는 구동 스크립트 — 중단 규칙), `research/PREREG-V6-2026-12-02.md`(사전등록), `research/schedules/make_v6.py`·`v6-2026-12-02.json`, `research/analysis/v6_summary.py`(칸별 집계).
9. **실제 산출물**: `exploit/results/rce-shake-v6-*`(확정 측정기 5회: 취약 3 PASS·대조 2 NOT_TESTED), `rce-shake-v5-*`, `rce-shake-v4-*`(이 중 `-jvm`, `-jvm-b` 는 **피해자가 SIGSEGV 로 죽은 run** — `patchBlob` 안의 차가운 가지가 디옵티마이즈를 일으킨 측정기 결함. `exploit/results/README.md` 참조), `rce-shake-v3-*`, `rce-shake-v1/v2`(판정기 v1, `verdict-rejudged.json` 은 확정 판정기 재판정).
10. 문서: `exploit/E2E-EXPLOIT-SUITE.md` 자산 표·"판정 오라클" 절, `research/reviews/2026-12-02-track-v-review.md`(1차 기록 — 닫힘 표가 사실과 맞는지도 봐라).

## 해야 할 일

A. **1차 22건의 닫힘 확인** — 표의 각 행에 대해 코드를 읽고, 당신의 재현 사례(A1, A1', A1'', A2, A3', A4, A5, A6', A7a, A8, A10', A12, A13, A14, A15b, A16, A17, B1, B1b, B1c, B1d, B2, B2b, B3, B3b, B4, B5, B6, B7, B8, B9, B10, B12)를 **v2 판정기로 다시 돌려라**. 기저는 실제 산출물 `exploit/results/rce-shake-v6-jvm-20261202-141651/run1` 과 `rce-shake-v6-token-20261202-142000/run1` 의 `evidence.tsv`·`attacker.log` 를 최소 변경해 써라. 각 사례에 대해 1차 출력 → 2차 출력을 적고, 닫힘/미닫힘/부분 닫힘을 표시하라. 테스트 파일의 이름이 같은 테스트가 실제로 그 사례를 막는지도 확인하라(1차 13번).
B. **v2 에서 새로 생긴 거짓 PASS / 거짓 FAIL·INVALID 경로.** 특히 따져볼 것:
   - 증거 우선 논리: 피해자 로그 줄(`v_*_lines`)이나 증거 키가 조작된 입력으로 PASS 가 나오는가 — "정상 공격자의 버그·피해자 동작·러너 결함으로 일어날 수 있는가"와 "러너가 신뢰 대상이라는 전제를 깨는 조작인가"를 구분하라.
   - `--goal both` run의 체인 6 텍스트 검사(셸 우회)의 한계가 V-6 분리 실행에 영향을 주는가.
   - run 차원 무효 조건(`ops_login_count`·`ops_ready`·count≠lines·`NONEMPTY`)이 **실측에서 자주 터져 캠페인이 멈출** 가능성 — v3~v6 산출물 21개를 모두 확정 판정기로 재판정해 보라(`verdict.py --attacker-log … --evidence …`; v3·v4 는 PATCH 줄 형식이 달라 INVALID 가 나오는 것이 기대값).
   - 생존 분류: `jhttp` 의 실패 클래스 이름 해석, 피해자가 죽었는데 살아 있다고 볼 경로.
   - 체인 5 PASS 조건에서 exec 줄의 토큰 지문·`leaked_fp`·`admin_fp` 의 관계, 작업 실행 경로.
   - `overall` 순서(생존 FAIL 이면 FAIL)와 집계 라벨.
C. **피해자 변경이 실험을 흔들지 않는가.** `patchBlob`·`putBlob`·`rangeRead`·`handle`·`readBody`·`validate`·`json`·`opsAuthed`·`runCmd` 이 HEAD(`git show HEAD:exploit/src/J4sRceVictim.java`)와 바이트 단위로 같은지. `handleBlob` 에 더한 `int poff`·`logPatch` 호출이 JIT(컴파일·인라이닝·디옵티마이즈)에 미칠 수 있는 영향. `invokeAction` 의 로그 줄이 dispatcher 호출(`Method.invoke`)에 영향을 줄 수 있는가. 당신의 1차 "확인하지 않은 것" 중 이제 확인할 수 있는 것.
D. **v4 크래시 판정**: `rce-shake-v4-jvm-20261202-135507/run1` 의 `verdict.json`(CHAIN6 FAIL "victim crashed before the dispatcher call", ALIVE FAIL)이 사실(sigm 맞는가: hs_err 스택, 피해자 로그의 PATCH 줄, 공격자 로그)과 맞는가.
E. **새 파일**: `exploit/v6_campaign.sh` 의 중단 규칙이 `research/PREREG-V6-2026-12-02.md` §6 와 일치하는가(하네스 실패 재실행 3회, INVALID+생존 즉시 중단, INVALID+사망 기록·3건 한도, 대조 돌파, 설정 불일치). `research/analysis/v6_summary.py` 가 §5 를 그대로 계산하는가(k/n 분모 = 유효 run 전체, Wilson 구간 — 손으로 몇 값을 대조, 사유 분해, 설계상 제외 처리). `make_v6.py`·스케줄 JSON(10블록×9칸, 칸당 10). 사전등록 본문에 실행 전에 고정해야 할 것이 빠졌거나 모호한 곳.
F. **공개 위생** — 커밋될 파일 전체와 `exploit/results/rce-shake-*`(특히 v4 의 hs_err-full 460KB 포함)에 공개 저장소에 두면 안 되는 값.

## 산출 형식

`/tmp/track-v-review2/report.md` 에 쓰고 같은 내용을 최종 답변으로 돌려준다. 한국어. 구조:
1. **판정**: `APPROVE` / `APPROVE WITH FIXES` / `REQUEST CHANGES` + 한 줄 이유. (V-6 측정 90 run 을 시작해도 되는가가 실질적 질문이다.)
2. **1차 22건 닫힘표**: # · 1차 심각도 · 닫힘(닫힘/부분/미닫힘) · 근거(파일:행 또는 재현 출력).
3. **새 지적 목록**: 표(# · 심각도 `MUST-FIX`/`권장`/`참고` · 위치 · 요지 · 제안 · 실현 가능성). MUST-FIX 는 "이대로 V-6 를 돌리면 거짓 PASS 또는 잘못된 수치가 나올 수 있다"는 것.
4. **대역 사례**(A·B)의 입력 요지·출력·스크립트 경로.
5. **확인한 것 / 확인하지 않은 것 / 검토 중 내가 낸 오류.**

지적은 근거(줄 번호·재현 입력·실행 출력)와 함께. 확실하지 않으면 "확인 못 함".
