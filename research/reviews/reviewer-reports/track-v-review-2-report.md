> **등록본 (2026-12-05)** — 트랙 V 2차 독립 검토 (12/02 — APPROVE WITH FIXES 14건). 검토자가 직접 쓴 보고서 원문을 마스킹만 하여 옮겼다(홈 경로·사설 주소·노드·클러스터 이름). 항목별 반영·닫힘 상태는 `research/reviews/` 의 감사 기록이 기준이다. 원문에 적힌 `/tmp/…` 은 당시 작업 PC 의 스크래치다.

## 판정

**APPROVE WITH FIXES** — 1차 22건 중 20건이 닫혔고(2건 부분), 판정기 v2는 실제 산출물 21개와 대역 사례 67회에서 정상 공격자·러너로는 거짓 PASS·거짓 FAIL을 내지 않는다. 그러나 **지금 그대로는 90 run을 시작할 수 없다**: 구동 스크립트의 이미지 digest 비교가 첫 run에서 `exit 5`로 멈추고(MUST-FIX 1), 집계 스크립트의 분모 정의가 사전등록 §5·§6와 달라 사망·INVALID run이 k/n에 들어간다(MUST-FIX 2), 대조 조건의 피해자 사망이 중단 규칙에 걸리지 않는다(MUST-FIX 3). 셋 모두 구동·집계·사전등록의 수 줄 수정이며 판정기·러너·피해자·공격자는 손대지 않아도 된다.

검토 대상은 커밋되지 않은 작업 트리(`main`, `d606850` 위)다. `/tmp/track-v-review2/reviewed-hashes.txt`의 115개 파일(변경 파일 15개 + 시동 실행 산출물 100개) 해시가 검토 중 끝까지 바뀌지 않았다. 실행한 것: `python3 -B exploit/tests/test_verdict.py`(45건 OK), `bash -n exploit/j4s_rce.sh exploit/v6_campaign.sh`(OK), 집계 스크립트(기본·`--shakedown`, HEAD 판도 `/tmp`에서 실행해 표 1을 비교), `v6_summary.py`를 `/tmp`의 합성 결과 트리에 적용, 그리고 `/tmp/track-v-review2/` 안 스크립트에서 `verdict.judge`·`parse_attacker`·`victim_records`를 호출했다. kubectl·클러스터·네트워크·공격자는 쓰지 않았다(`jdk17u` 클론은 체크아웃돼 있지 않아 소스를 보려면 네트워크가 필요 — 시도하지 않았다).

## 1차 22건 닫힘표

| # | 1차 심각도 | 닫힘 | 근거 |
|---|---|---|---|
| 1 | MUST-FIX | 닫힘 | `verdict.py:343`(피해자 로그의 `touch <마커>` dispatcher 줄 필수), `:348`(`--goal jvm`은 exec 0건), `:350`(both run은 exec 명령에 마커 경로 금지); 피해자가 명령을 한 줄로 기록(`J4sRceVictim.java:370` `logSafe`). 재현 A1·A1'·A1'' 모두 1차 `C6 PASS` → 2차 `C6 INVALID`. 테스트 `test_review_A1_*` 3건이 실제로 막는다. both run의 셸 글롭 우회는 문서화된 한계이고 PREREG §7이 `goal=both`를 범위 밖으로 둔다. |
| 2 | MUST-FIX | 닫힘 | 증거 우선: `verdict.py:318`·`:364`·`:404`(`notes`), 주장 없음·FAILED에도 PASS. B1·B5·B6·B7·B8·B12·A17이 1차 `FAIL/INVALID` → 2차 `PASS`(사망이 함께한 경우는 `PASS+ALIVE FAIL`, overall FAIL). 공격자 `summary()`가 요약 줄을 항상 출력(`j4s_rce.py` diff). |
| 3 | MUST-FIX | 닫힘 | `agg_chain_results.py:126` `BUILDS.get(mode)`. HEAD 판과 현재 판을 같은 입력에 돌려 표 1의 행이 바이트 단위로 같다(머리글·꼬리글만 표 분리로 바뀜). `--shakedown` 표 2 조건명이 `17.0.21+9`로 바르게 나온다. |
| 4 | MUST-FIX | 닫힘 | `verdict.py:46`·`:243-244`(`EMPTY_FP` 거부), `:296`, `:304`(exec 줄의 토큰 지문 == 운영 토큰 지문); 러너 `j4s_rce.sh:251-255`(토큰이 없으면 지문을 기록하지 않음); 피해자 `J4sRceVictim.java:370`. A3' 1차 `overall PASS` → 2차 `INVALID`. |
| 5 | 권장 | 닫힘 | `verdict.py:347-356`(체인 5 상태를 보지 않음). B2 1차 `C6 INVALID` → 2차 `C6 PASS`. |
| 6 | 권장 | 닫힘 | `verdict.py:211`·`:229`(goal은 러너 기록 `attacker_args`에서 읽고 META와 다르면 run 차원 INVALID). A4b 1차 `overall PASS` → 2차 `INVALID`. |
| 7 | 권장 | 닫힘 | `verdict.py:238-241`·`:354`; 러너 `:165-174` 운영 클라이언트 준비 게이트. A6' 1차 `overall PASS` → 2차 `INVALID`. |
| 8 | 권장 | 닫힘 | 러너 `:179` `t_attack_start_victim`(피해자 컨테이너 시계), `verdict.py:212`. A7a·A13 1차 `C6 INVALID` → 2차 `PASS`; 같은 시계의 mtime이 600 s 앞서면 `INVALID`(A12b). |
| 9 | 권장 | 닫힘 | `J4sRceVictim.java:135` `action <name> arg=<logSafe> ok`, `verdict.py:343`. v6-jvm `victim.log:604`에 실제 줄이 있다. |
| 10 | 권장 | 닫힘 | `agg_chain_results.py:139-154`: run 차원 INVALID는 어느 체인에도 세지 않음, `crash_before_chain`, `crashed`/`failed` 분리, `verdict.json` 있는 run 포함. 다만 같은 원칙이 새 집계 `v6_summary.py`에는 없다(새 지적 2). |
| 11 | 권장 | 닫힘 | v1~v5 15개 run의 `verdict-rejudged.json`이 현재 판정기의 출력과 축·overall 모두 일치(`rejudge.out`). `exploit/results/README.md:24`에 설명. |
| 12 | 권장 | 닫힘 | `verdict.py:55-57`·`:223`(`NONEMPTY` 빈 값 = 누락). B10 4종 1차 `overall PASS` → 2차 `INVALID`. |
| 13 | 권장 | 부분 | 45건 모두 통과하고 A1·A1''·A2·A3'·A4·A5·A6'·B1·B5·B6·B7·B8·B10·B1d·#9 사례가 이름으로 있으며 실제로 막는다. 그러나 `test_c_exit_code_42_only`(`test_verdict.py:192-199`)는 루프가 `r`을 덮어써 의도한 입력을 검사하지 않는다(새 지적 11). |
| 14 | 권장 | 닫힘 | `j4s_rce.py` `summary()`(`try/except` 안의 `/health`, 요약 줄 항상 출력). B7·B8이 `PASS+ALIVE FAIL`로 나온다. |
| 15 | 참고 | 닫힘 | `verdict.py:339`. A2 → `INVALID`. |
| 16 | 참고 | 부분 | `verdict.py:385-387`(러너 값 ↔ 주장 대조), `:392-396`(피해자 PATCH 로그, 이웃 PATCH 금지), `:397`(probe hits). 남은 구멍: 64KiB 미만의 이웃 블롭 PATCH는 기록되지 않고 `patch_off`를 블롭 자체 크기와 비교하지 않아, 수정된 공격자는 범위 내 쓰기로 WRITE PASS를 만들 수 있다(새 지적 7). |
| 17 | 참고 | 닫힘 | `verdict.py:287`(`canary5_text` 비어 있지 않고 run ID 포함). A10'·A16 → `INVALID`. |
| 18 | 참고 | 닫힘 | `parse_attacker`(`verdict.py:71-73`)에 `victim`·`runtime_pick`이 없다. |
| 19 | 참고 | 닫힘 | `j4s_rce.py` docstring 갱신, `return` 뒤 코드 삭제(diff). |
| 20 | 참고 | 닫힘 | `j4s_rce.sh:116` `local LC_ALL=C`. 호스트 bash 3.2 + UTF-8에서 `é`가 거부된다(`safe_path_c.sh`). |
| 21 | 참고 | 닫힘(코드만) | `j4s_rce.sh:184` `env -u KUBECONFIG`. REMOTE는 실행하지 않았다. |
| 22 | 참고 | 닫힘 | `verdict.py:29-32` docstring이 코드와 같다(도달 전 사망은 NOT_TESTED이되 overall은 FAIL — B1d). |

`research/reviews/2026-12-02-track-v-review.md`의 닫힘 표는 위와 일치한다. 한 곳만 틀렸다: `exploit/results/README.md:20`이 v4의 uncommon trap을 "C1 코드"에 있었다고 적었는데, hs_err의 Deoptimization events는 **C2** `patchBlob` nmethod를 가리킨다(아래 "확인한 것", 새 지적 9).

## 새 지적 목록

MUST-FIX 기준: 이대로 V-6를 돌리면 거짓 PASS 또는 잘못된 수치가 나올 수 있거나, 사전등록 규칙의 한 항목을 코드가 만족하지 않는다.

| # | 심각도 | 위치 | 요지 | 제안 | 실현 가능성 |
|---|---|---|---|---|---|
| 1 | MUST-FIX | `exploit/v6_campaign.sh:89`; `research/analysis/v6_summary.py:116-117`; `research/schedules/make_v6.py:12-14` | 구동 스크립트가 증거의 `image_id`와 스케줄의 `digest`를 문자열 그대로 비교한다. 증거 값은 `docker.io/library/eclipse-temurin@sha256:acf4…`(v6 5개 run 전부, `campaign_checks.sh`), 스케줄 값은 `sha256:acf4…`라 **첫 run에서 `stop 5 "image digest … != schedule …"`**. 집계 스크립트도 모든 run을 "이미지 digest 불일치"로 표시한다. | 비교 전에 정규화: `[ "${img##*@}" = "$digest" ]`(집계도 `image_id.split("@")[-1]`), 또는 스케줄에 full imageID 저장. 확인: `campaign_checks.sh`가 5개 run 모두 EQUAL, 합성 트리에서 "digest 불일치" 0건. | **확정** — 시동 실행 산출물 5개로 재현. 구동 스크립트는 한 번도 실행된 적이 없다(`results/`에 `v6-campaign-*` 없음). |
| 2 | MUST-FIX | `research/analysis/v6_summary.py:134-137` vs `research/PREREG-V6-2026-12-02.md:82-84`(§5), `:106`(§6) | 1차 지표의 n을 **그 칸 축의** `PASS+FAIL+NOT_TESTED`로 세는 반면, 사전등록은 "유효 run = `INVALID`가 아닌 run", 사망·INVALID run은 "무효, 분모에서 빠짐"이라고 했다. 축은 PASS인데 run이 INVALID(예: 체인 5 증거는 완전, 사망 뒤 쓰기 범위를 읽지 못해 W INVALID·ALIVE FAIL)인 run이 k와 n에 들어간다. 합성 트리(`summary_synth.py`: PASS 7·사망 FAIL 1·사망 INVALID-with-C5-PASS 1·하네스 실패 1)에서 스크립트는 **8/9 [0.57, 0.98]**, 사전등록대로면 7/8 [0.53, 0.98]. 스크립트 꼬리글은 그 run이 "분모에서 빠진다"고 스스로 적는다. | `valid = overall != "INVALID"`인 run만 분모에(축 상태는 그 안에서 집계). 또는 데이터 수집 전에 사전등록 §5를 축 단위 유효성으로 고친다 — 어느 쪽이든 한쪽으로 맞춘 뒤 커밋. 확인: 합성 트리에서 7/8. | 확정(논리) — 발생은 사망·INVALID run(캠페인 전체 3건까지 허용)이 있을 때만. |
| 3 | MUST-FIX | `exploit/v6_campaign.sh:100-104`; `research/PREREG-V6-2026-12-02.md:94`(§5 "대조 유지"), `:107`(§6) | §6 "대조 돌파 — 완화·패치에서 … 피해자 사망 → 즉시 중단(exit 4)"가 구현되지 않았다. 사망이 `overall=FAIL`(체인 NOT_TESTED·`corruption=none`·`VICTIM_ALIVE=FAIL`)로 나오면 INVALID 블록을 건너뛰고 대조 검사도 통과해 **유효 run으로 센다**(`campaign_checks.sh` 5번째 줄). 반대로 §5 "대조 유지"는 생존을 요구하지 않아 사망한 run 10/10도 "유지"가 될 수 있다(사전등록 자체 모순). | 구동: `[ "$cond" != "vuln" ] && [ "$al" = "FAIL" ] && stop 4`. 사전등록 §5 "대조 유지"에 "· `VICTIM_ALIVE` PASS 10/10" 추가. | 낮음 — 손상 없이 대조 피해자가 죽는 것은 인프라 사고. 그러나 미리 정한 규칙이다. |
| 4 | 권장 | `exploit/v6_campaign.sh:76-82`; `exploit/verdict.py:279-281`; `research/PREREG-V6-2026-12-02.md:104`·`:111` | **공격자가 시작하지 못한 run**(`kubectl exec` 오류 문구만 `attacker.log`에 남음)은 `corruption=unknown`·`NOT_TESTED`·`valid_run=true`로 나와 취약 칸의 분모에 "통과 아님"으로 들어간다(r2_cases3 N8). 구동의 하네스 실패 규칙은 "`attacker.log` 없음"만 본다. 대조 칸은 `corruption=unknown`으로 exit 5에 걸리므로 취약 칸만 구멍. | `attacker.log`에 `VERDICT-META:` 줄이 없으면(공격자가 시작하면 무조건 첫 줄에 찍는다) 하네스 실패로 재실행 — 구동 또는 판정기 run 차원 무효. 사전등록 §6에 명시. | 낮음 — `atk` 이미지가 노드에 없을 때. |
| 5 | 권장 | `exploit/results/rce-shake-*`; `research/PREREG-V6-2026-12-02.md:44`·`:47`·`:50` | **`--runtime-pick build`(c6b 칸, 90 run 중 30)이 확정 피해자로 한 번도 실행되지 않았다.** 시동 실행 21개의 `attacker_args`는 `--runtime-pick oracle` 13건·`--goal token` 8건뿐(r2_cases3 N10). 빌드 상수 방식은 마지막이 11/24~25(로그 줄 없는 피해자)이다. | 커밋 전에 취약 조건으로 `ATK_ARGS="--goal jvm --runtime-pick build"` 시동 1회. 실패해도 판정은 FAIL로 떨어지므로 잘못된 수치는 아니지만, 계측기 변경이 원인인 0/10을 미리 가려낼 수 있다. | 확정된 공백(결과는 미지). |
| 6 | 권장 | `exploit/verdict.py:313`, `:358` | `positive` 판정이 "exec 줄이 있다"를 근거 없는 INVALID로 보낸다. exec가 운영 토큰으로 실행됐는데 캐너리가 안 남은 run(`exit=1`)이나 exec가 401로 거부된 run은 정의상 FAIL(도달했으나 성립 안 함)인데 INVALID → 구동은 즉시 중단(exit 3) → HOLD → 90 run 재시작(r2_cases2 N1·N1b). | exec 줄이 운영 토큰 지문과 함께 있으면 FAIL. 401은 `exec_call`만으로 positive로 보지 않기. | 낮음 — 커밋된 공격자는 토큰을 `/ops/jobs`로 검증한 뒤 exec하므로 401·실행 실패가 사실상 없다. |
| 7 | 권장 | `exploit/verdict.py:393-396`; `exploit/src/J4sRceVictim.java:60`·`:325` | WRITE의 "이웃 블롭으로 된 PATCH 없음"은 64KiB 너머에서만 성립한다. 이웃 블롭 64KiB 미만에 범위 내로 PROOF를 쓰고(기록 안 됨) `f071`에 무해한 PATCH(≥64KiB)를 남긴 뒤 주장만 맞추면 **OOB 쓰기 없이 WRITE PASS**(r2_cases2 N3). `patch_off`가 블롭 자체 할당(5리전 = 5242880)을 넘는지는 보지 않는다. | 판정기 한 줄: `w["patch_off"] >= 5242880` 요구(정상 공격자는 5308416). 피해자 변경 없이 증거 기반으로 바뀐다. | V-6(공격자 고정)에서는 없음. 수정된 공격자에게는 열려 있음. |
| 8 | 참고 | `exploit/src/J4sRceVictim.java:233`·`:243`·`:326`·`:135`·`:138`·`:141` | 피해자 로그가 공격자 제어 문자열을 그대로 찍는다(`decode id=<id>`, `patch id=<b.id>`, `action <name>`). `getPath()`가 `%0A`를 풀어주므로 `PUT /blobs/x%0A[victim]…`로 임의의 `[victim] …` 줄을 주입할 수 있고, 러너의 `grep -F '] …'`은 그 줄을 진짜 기록처럼 수집한다(r2_cases2 N2). 러너 신뢰 전제를 깨는 조작은 아니고(러너는 피해자 로그를 그대로 옮김) 수정된 공격자에게만 열린다. | 피해자가 `logSafe(id)`·`logSafe(name)`으로 찍기. 피해자를 다시 바꾸면 재시동이 필요하므로 V-6 뒤 또는 커밋 전 한 번에. | V-6에서는 없음(공격자의 블롭 id는 `f%03d`·`warm`·`trig%d`). |
| 9 | 참고 | `exploit/results/README.md:20` | "C1 코드에 uncommon trap으로 컴파일돼 있었고" — hs_err의 Deoptimization events는 `reason=unstable_if action=reinterpret … J4sRceVictim.patchBlob … @ 136 c2`다(디옵티마이즈된 것은 **C2** nmethod). 크래시 스레드의 `handleBlob` 프레임이 c1(tier 3)이었을 뿐이다. | 기록 정정. | — |
| 10 | 참고 | `exploit/verdict.py:432`; `exploit/j4s_rce.sh:275` | `patches_ok`는 int 상태를 `"ok"`와 비교해 항상 0(v6-token `verdict.json`), 러너 `summary.txt`의 `patches ok=`는 ` ok$`를 찾는데 피해자는 `→ 200`을 찍어 항상 0(v6-token `summary.txt:9`). 판정에는 쓰이지 않는다. | `p["status"] == 200`, grep `→ 200$`. | — |
| 11 | 참고 | `exploit/tests/test_verdict.py:192-199` | `test_c_exit_code_42_only`의 루프가 `r`을 `judge(evidence(쓰기 키 제거), parse_attacker("x"))`로 덮어써 `assert`가 의도한 입력을 보지 않는다. 의도한 입력(종료 42·`VERDICT:` 한 줄·마커 없음)의 실제 출력은 `NOT_TESTED`라 속성은 성립한다(r2_cases2 E). | 첫 `r`을 다른 변수에 두고 그것을 검사. | — |
| 12 | 참고 | `exploit/v6_campaign.sh:51-62`·`:83` | 러너가 `{"overall":"INVALID","reasons":["verdict.py failed"]}`로 대체한 `verdict.json`에는 `chains`가 없어 `vfield`가 역추적을 내고 변수가 빈다. `ov`가 `INVALID`가 아니므로 취약 칸은 유효 run으로 세고 멈추지 않는다. | 판정 파일을 읽지 못하면 `INVALID`로 취급(exit 3). | 낮음 — `verdict.py`가 예외를 내야 발생. |
| 13 | 참고 | `research/analysis/agg_chain_results.py` 표 2 | 하네스 실패 run(`evidence.tsv` 없음)은 조건이 `(빌드 미상) · CDS 기본` 행에 들어간다. V-6 run은 디렉터리 이름(`rce-v6-<조건>-<칸>-`)에서 조건을 읽으면 된다. | 조건 판독에 태그 사용. | — |
| 14 | 참고 | `research/PREREG-V6-2026-12-02.md:82-84`·`:94` | "유효 run 10건 중 `PASS` 0건" — 사망·INVALID(최대 3)·하네스 실패로 n이 10보다 작을 수 있다. "유효 run n건 중"으로. 그리고 §1의 "동작과 공격 표면은 그대로"는 근사적으로만 맞다: 64KiB 너머의 첫 PATCH에서 `logPatch`의 처음 타는 가지가 디옵티마이즈를 한 번 일으키고(아래), 11/24~25 피해자와는 다른 계측기라는 점을 한 줄 적어둘 것. | 문구 정리(데이터 수집 전). | — |

## 대역 사례

기저는 실제 산출물이다. T = `rce-shake-v6-token-20261202-142000/run1`(`--goal token`: `PASS C5=PASS C6=N W=PASS AL=PASS`), J = `rce-shake-v6-jvm-20261202-141651/run1`(`--goal jvm --runtime-pick oracle`: `PASS N PASS N PASS`), B = T의 증거·로그에 J의 체인 6 증거(마커·`action upper arg=touch <마커> ok`)를 T의 run ID로 옮겨 합성한 both run. 스크립트·출력은 모두 `/tmp/track-v-review2/`에 있다(`r2_cases.py`·`.out`, `r2_cases2.py`·`.out`, `r2_cases3.py`·`.out`, `rejudge.py`·`.out`, `campaign_checks.sh`·`.out`, `summary_synth.py`·`.out`, `safe_path_c.sh`, `victim_identity.py`, `hygiene2.py`·`.out`).

**A. 1차 사례를 v2 판정기로 다시 돌린 것**(`r2_cases.py`, 39건 + `r2_cases2.py` 보정 3건)

| 사례 | 입력 요지 | 1차 출력 | 2차 출력 |
|---|---|---|---|
| A1 | B: exec 1건이 캐너리와 마커를 함께 만듦, dispatcher 줄은 500인데 SUMMARY ok | overall PASS, C6 PASS | **INVALID, C6 INVALID**("an ops exec command names the chain-6 marker") |
| A1' | 같은 증거, 정직한 `jvm=FAILED` | FAIL, C6 FAIL | INVALID, C6 INVALID |
| A1'' | B: exec 명령 안에 개행(`logSafe`로 한 줄) | overall PASS, C6 PASS | INVALID, C6 INVALID |
| A2 | 마커 경로 == 캐너리 경로 | overall PASS, C6 PASS | INVALID, C6 INVALID |
| A3' | T: `admin_fp=sha256('')`, 운영자 없음, 공격자가 상수를 출력 | overall PASS, C5 PASS | INVALID, C5 INVALID(운영 클라이언트 부재·`EMPTY_FP`) |
| A4/A4b | 정직한 체인 5 실패 vs META `goal=jvm` 조작 | FAIL → PASS | FAIL → **INVALID**("META goal != runner-recorded") |
| A5 | 러너 읽기 f999/0, 주장 f072/65536 | W PASS | W INVALID |
| A6' | J: 로그인 2·ready 0 | overall PASS, C6 PASS | INVALID |
| A7a/A13 | 러너 시계 +5 s/+35 s | C6 INVALID(거짓) | **PASS** |
| A12b | 마커가 공격 시작 600 s 전 | — | INVALID(stale) — 옳음 |
| A8 | B: 사망 + 주장 ok | FAIL P/P/P/F | FAIL P/P/P/F |
| A10'/A16 | 빈 `canary5_text` / run ID 없는 텍스트 | PASS | INVALID |
| A14 | 공격자 로그에 호출 줄 없음(피해자 로그에는 있음) | C6 INVALID | **PASS**(피해자 로그가 근거) |
| A15b | 공격자 호출 인자에 덧글 | C6 INVALID | PASS(호출 줄 정규식 불일치 → 무시, 피해자 증거 그대로) |
| A17/B12 | exit 42·요약 없음·증거 완비 / 공격자 예외 종료 | overall INVALID | **PASS** |
| B1/B5/B6 | 마커·캐너리·PROOF 있음, 정직한 FAILED | FAIL | **PASS** + `notes` |
| B1b/B7/B8/B9 | 사망 + 증거 완비(+요약 없음 포함) | C6 FAIL 등 | **C5 PASS C6 PASS W PASS, ALIVE FAIL, overall FAIL** |
| B2 | both: 체인 6 성립, 체인 5 exec가 캐너리를 못 만듦 | C6 INVALID | C6 PASS, C5 INVALID(새 지적 6) |
| B2b | 체인 6 성립, `canary5_mtime` 누락 | C6 INVALID | C6 PASS, C5 INVALID |
| B1c | forensics 중 사망, 호출 줄 없음 | C6 FAIL | FAIL "victim crashed before the dispatcher call" |
| B1d | 웜업 중 사망(손상 관측 전) | overall NOT_TESTED | **overall FAIL**(축은 NOT_TESTED, ALIVE FAIL) |
| B3 | `/health` 공백(`jvm_alive=1`) | overall INVALID | overall INVALID(설계대로) |
| B4 | 피해자 로그 읽기 실패(카운트 0·줄 없음) | overall INVALID | overall INVALID |
| B10 ×4 | `hs_err_count`·`restart_count`·`ops_login_count`·`ops_ready` 빈 값 | overall PASS | **overall INVALID** |
| v4 재구성 | 실제 v4-jvm 공격자 로그 + PATCH 줄만 확정 형식으로 | — | `FAIL C6 FAIL AL FAIL`(디스크 판정과 같음); 같은 형태에 호출이 성공했으면 `C6 PASS + ALIVE FAIL` |

**B. v2에서 새로 찾은 것**(`r2_cases2.py`·`r2_cases3.py`)

| 사례 | 입력 요지 | 출력 | 분류 |
|---|---|---|---|
| N1 | T: exec가 캐너리 명령을 실행했으나 `exit=1`, 캐너리 없음, 정직한 FAILED | **C5 INVALID → overall INVALID(구동 즉시 중단)** | 분류 오류(새 지적 6). 정상 공격자로는 사실상 불가 |
| N1b | T: exec 401(exec 줄 없음), 정직한 FAILED | C5 INVALID | 같은 금 |
| N1c | T: 토큰 못 찾음(NO-TOKEN) | C5 FAIL | 옳음 — 캠페인 계속 |
| N2 | 피해자 로그에 블롭 id 주입으로 만든 exec 줄(카운트 1 유지) | C5 PASS | 수정된 공격자 + 피해자 로그 주입(새 지적 8). 러너 신뢰 전제는 깨지 않음 |
| N3 | T: 이웃 f072에 +1000 범위 내 PROOF(미기록), f071@100000 기록, 주장 일치 | **W PASS(OOB 쓰기 없음)** | 수정된 공격자(새 지적 7) |
| N4 | both: exec 명령이 `/tmp/J4S_JVM_RCE_CANARY_*` 글롭으로 마커 생성 | C6 PASS | 문서화된 한계, V-6 범위 밖 |
| N5 ×7 | 생존: 거부·시간 초과·/health 500·프로브 공백·pid 소실·pgrep 실패+/health 200·프로브 자체 실패 | FAIL·FAIL·FAIL·INVALID·FAIL·INVALID·FAIL | 설계대로. "살아 있는데 죽었다"로 볼 경로 없음 |
| N6/N6b/N6c/N6d | 다른 토큰·다른 지문·leak 줄 없음·작업 명령이 캐너리 언급 | INVALID·INVALID·PASS·INVALID | 옳음 |
| N7/N7b | 사망 + jobs 2 (호출 없음 / 호출 있음) | INVALID, 사유는 실제 사유 | 옳음 — "crashed before the dispatcher call"은 FAIL+사망일 때만 덮어쓴다 |
| N8 | 공격자 미기동(kubectl 오류 문구가 `attacker.log`) | NOT_TESTED, `valid_run=True` | 취약 칸 분모에 들어감(새 지적 4) |
| N10 | 시동 21개의 `attacker_args` 분포 | build 방식 0건 | 새 지적 5 |
| E | `test_c_exit_code_42_only`의 의도한 입력 | NOT_TESTED(옳음), 테스트는 다른 객체를 검사 | 새 지적 11 |

**실측 21개 재판정**(`rejudge.py`): v1·v2 → INVALID(새 증거 키 없음), v3·v4 취약 5개 → INVALID(PATCH 줄 형식 — 기대값), v3·v4 대조 4개 → `NOT_TESTED`, **v5·v6 10개 → 6 PASS·4 NOT_TESTED, INVALID 0**. 디스크의 `verdict.json`·`verdict-rejudged.json`와 현재 판정기가 21개 모두 같다. 확정 측정기에서 run 차원 무효 조건(`ops_login_count`·`ops_ready`·count≠lines·`NONEMPTY`·goal)이 터진 run은 없다.

**구동·집계**(`campaign_checks.sh`, `summary_synth.py`): digest 비교 5/5 NOT EQUAL(→ stop 5). 중단 규칙 표: 취약 사망 FAIL·취약 사망 INVALID·취약 생존 INVALID·대조 생존 INVALID·대조 손상 관측은 사전등록대로, **대조 사망(overall FAIL)은 세고 계속**. 합성 트리에서 `v6_summary.py` 8/9 [0.57, 0.98](사전등록 7/8). Wilson 손계산: 10/10 [0.7225, 1.0](폐형 n/(n+z²) = 0.7225), 0/10 [0, 0.2775], 5/10 [0.2366, 0.7634], 8/9 [0.5650, 0.9801] — 스크립트와 같다.

## 확인한 것

- **피해자 동일성**(`victim_identity.py`, HEAD `git show`와 brace-matching 비교, 주석 제외): `patchBlob`·`putBlob`·`rangeRead`·`handle`·`readBody`·`validate`·`json`·`opsAuthed`·`runCmd` **9개 메서드 코드 동일**(`patchBlob`은 Javadoc만 바뀜). 바뀐 것: `handleBlob`(209-212: `int poff` 지역변수 + 모든 PATCH 뒤 `logPatch(b, poff, ex.getResponseCode())`), `invokeAction`(135: 호출 뒤 `println`), `handleOps`(370: exec 로그에 토큰 지문·`logSafe`), `runJob`(416: 실행 로그, `r` 호이스팅). 추가: `logPatch`·`logSafe`·`sha256_16`·`PATCH_LOG_FROM`.
- **v4 크래시의 사실**(`rce-shake-v4-jvm-20261202-135507/run1/hs_err-full-hs_err_pid29.txt`): 37.250 s에 스레드 `0x…68a0`에서 `Uncommon trap: reason=unstable_if action=reinterpret method=J4sRceVictim.patchBlob … @ 136 c2` → `DEOPT PACKING/UNPACKING`. 37.252 s(2 ms 뒤) 다른 스레드 `0x…7960`(pool-1-thread-2)이 `J 992 c1 handleBlob` → `j patchBlob+8`에서 SIGSEGV. 문제 명령 pc `0x…972f`는 인터프리터 `bastore` 템플릿의 `mov ecx,[rcx+8]`(배열 헤더의 klass를 읽어 klass+8의 layout helper를 본 뒤 boolean 배열이면 `and eax,1` — 공격자 docstring의 "인터프리터 bastore는 배열 klass를 읽는다"와 일치). RCX = `0x7f57f89aa669`(압축 klass `0xf89aa669` + 베이스)로 매핑되지 않은 주소, XMM10 = `0xa6699aa6699aa669`(오버런 스토어의 패턴). 즉 **v4의 죽음은 측정기 결함이 맞다**: 처음 타는 로그 가지가 C2 `patchBlob`을 디옵티마이즈하고, 다음 PATCH가 인터프리터에서 스매시된 헤더를 읽었다.
- **v4 판정은 사실과 맞다(D)**: 공격자 로그가 `scan_runtime ok` 바로 뒤 `forensics aborted: ConnectionRefusedError`, 피해자 로그의 PATCH 줄은 무장 쓰기 한 줄(`off=475200436` = `root_off+36`), `action upper` 호출 0줄, 마커 없음, `VEXIT=134`·hs_err 1. `CHAIN6 FAIL "victim crashed before the dispatcher call"`·`ALIVE FAIL`·overall FAIL이 그대로다. 확정 판정기로는 PATCH 줄 형식 때문에 INVALID가 나오지만(기대값), 그 줄만 확정 형식으로 바꾸면 디스크 판정과 같은 FAIL이 나온다.
- **v5·v6의 `logPatch` 배치**: v6-jvm `victim.log`에 `patch id=… → 200` 47줄, 첫 줄(549) 바로 뒤(550)부터 연속된 대형 PATCH가 모두 200이고 `action upper arg=touch … ok`(604) 뒤 복원 PATCH 3건도 200. v5·v6 10개 run에 크래시 없음(v4는 2/2 크래시). 현재 판정기로 재판정해도 같다.
- **판정기 구조**: 주장은 어느 판정의 근거도 되지 않고(`parse_attacker` docstring 그대로) 대조만 한다. 체인 5 PASS는 피해자 컨테이너의 캐너리(존재·내용·피해자 시계 mtime·run ID 경로) + 피해자 로그 exec 1건(명령에 캐너리 경로·텍스트, 토큰 지문 == 운영 토큰) + 작업 명령에 캐너리 없음 + 작업 1건. 체인 6 PASS는 마커 + 피해자 로그 `touch <마커>` 줄 + (jvm run) exec 0건/(both run) exec·작업 명령에 마커 없음 + 로그인 1·작업 1. WRITE는 러너 직접 읽기 == PROOF + 러너 값 ↔ 주장 + 피해자 PATCH 로그 + 이웃 PATCH 없음 + via ∈ probe hits. `corruption`은 공격자 probe 보고라는 점이 docstring·`corruption_source`에 드러나 있다.
- **러너**: 운영 클라이언트 준비 게이트(165-174, 공격 시작 안 함 → `--no-evidence`), `t_attack_start_victim`(179, `VIN 'date +%s'`), `env -u KUBECONFIG`(184), 10초 대기(191), `/health` 3회 재시도와 `health_tries`(193-197), `v_*_lines`(121, 227-230), 토큰이 없으면 `admin_fp` 공란(251-255), `safe_path`의 `LC_ALL=C`. v4 산출물에서 `health_code='ConnectException'`, `health_tries=3`, `jvm_alive=0` — `jhttp`의 예외 클래스 출력이 실제 컨테이너에서 동작한다(1차 "확인하지 않은 것" 하나 해소).
- **공격자 변경분**: 1차 5개 헝크 + `summary()` 헬퍼 + docstring·죽은 코드. `write_proof`·`jvm_exec`·`leak_token`·`warm`·`fill`·`pump_until_gc`·`Heap.*`·`name_runtime`·`stable_copy`의 논리 변경 없음(diff로 확인). `--goal jvm`의 종료코드가 `alive`도 보는 것은 바뀌었으나 판정에는 쓰이지 않는다.
- **테스트 45건**: 두 실행 형태 모두 통과. 이름 붙은 테스트가 대응하는 1차 사례를 실제로 막는다(위 닫힘표).
- **집계**: 표 1의 행이 HEAD 판과 바이트 단위로 같다(44건). 표 2는 run 차원 INVALID를 어느 체인에도 세지 않고 `crashed`/`crash_before_chain`/`not_reached`/`invalid`/`harness`로 가른다. `rce-shake*`는 기본 제외.
- **스케줄**: 90 항목, 10 블록 × 9칸(블록마다 9칸 모두, `seq` 1~9), 각 (조건, 칸) 10회, 씨드 20261202, 칸 인자는 PREREG §2와 같다. `v6_summary.py`의 칸 판독은 증거의 `mode`·`victim_opts`·`attacker_args`에서 하고 라벨과 다르면 표시한다.
- **공개 위생(F)**: 커밋될 파일 15개와 `rce-shake-*` 21개 디렉터리(460KB hs_err 2개 포함)에서 `/Users/` 경로(검토 기록이 인용한 "`/Users/`" 문자열뿐)·이메일·kube 설정 내용·미마스킹 `OPS-PASS`/`OPS-TOKEN`·`X-Ops-Token` 값 없음. 16진수 64자리는 이미지 digest뿐. hs_err는 컨테이너 환경(`HOME=/opt/java/openjdk`), 노드 CPU·메모리, 일회성 파드 UID 정도를 드러낸다. `E2E-EXPLOIT-SUITE.md`의 내부 IP(`<ip>`·`<ip>`·`10.233.68.x`)는 **HEAD에 이미 커밋된** 것(297-305·423-430행)이고 이번 변경분에는 없다 — 새로 드러나는 종류는 없다. 노드 이름은 이미 공개된 값.

## 확인하지 않은 것

- kubectl·클러스터·네트워크 미접속. **구동 스크립트 `v6_campaign.sh`는 실행된 적이 없고 나도 돌리지 않았다** — digest 결함은 실제 증거 값과 스케줄을 넣은 셸 재현으로 세웠다.
- JIT: `logPatch`이 C2 `handleBlob`에 인라인되는지, 그래서 64KiB 너머의 첫 PATCH에서 `handleBlob`이 디옵티마이즈되는지는 오프라인에서 알 수 없다(크래시가 없어 hs_err의 이벤트 로그가 없고, `jdk17u` 소스는 체크아웃돼 있지 않으며 가져오면 네트워크다). v4의 hs_err이 보여주는 것은 (i) C2 `patchBlob` nmethod가 따로 존재했다는 것, (ii) `reinterpret` 디옵트 뒤 2 ms 만에 다른 스레드가 `patchBlob`을 인터프리터로 돌렸다는 것까지다. v5·v6에서는 첫 기록 PATCH 뒤에 연속 PATCH 46건이 200이므로 저장 경로가 컴파일된 채로 남았다 — 그러나 10 run의 경험적 근거이고 보증은 아니다.
- `--runtime-pick build`(c6b 칸)이 확정 피해자에서 동작하는지 — 산출물이 없다(새 지적 5).
- REMOTE 모드(`env -u KUBECONFIG`)는 코드만 확인. 컨테이너 안 bash 5의 `safe_path`도 호스트 bash 3.2로만 확인. JDK 소스 런처가 `/tmp`에 쓰는지는 여전히 미확인.
- 90 run의 실제 소요 시간·노드 상태, 하네스 실패 빈도.
- `v6_campaign.sh`의 `before/after` 디렉터리 차분 로직(`comm`)은 읽기만 했다.

## 검토 중 내가 낸 오류

- 합성 both 기저를 처음에 META `goal=token`인 채로 두어 `overall INVALID`가 나왔다. 판정기의 goal 대조(1차 #6)가 내 기저의 오류를 잡아낸 것이었다 — META를 `goal=both`로 고쳤다.
- `r2_cases.py` 첫 실행의 "UNEXPECTED" 3건은 모두 내 구성 오류였다. A15b는 J의 마커 경로 대신 T의 경로를 바꾸려 했고(바꿀 문자열이 없어 그대로 PASS — 실제로는 호출 줄 정규식 불일치가 무시되는 증거 우선 설계), B1c는 사망 형태에서 호출 줄을 지우지 않았으며, B2는 both run에서 exec가 캐너리를 못 만드는 형태라 판정기 결함이 아니라 새 지적 6의 사례였다. `r2_cases2.py`에서 보정해 확인했다.
- `r2_cases2.py`는 base64가 아닌 값을 base64로 풀어 한 번 죽었고, `summary_synth.py`는 run ID를 경로에만 바꿔 7개의 PASS run이 INVALID로 나왔으며 사망 형태의 로그에 쓰기 증명 줄을 남겨 assert에 걸렸다 — 둘 다 고쳤다.
- 위생 검사 첫 실행은 이메일 정규식의 이차 백트래킹으로 390KB base64 줄에서 멈춰 백그라운드로 넘어갔다(중단). 패턴을 유계로 바꿔 0.7초에 끝냈다.
- 1차 보고서에서 `patches ok=`·`patches_ok`가 맞는 값이라고 가정하고 지나갔다 — 둘 다 항상 0이다(새 지적 10).
