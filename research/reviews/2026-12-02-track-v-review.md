# 감사 기록 — 트랙 V-1~V-5 (체인 5·6 판정 오라클) 공개 전 독립 검토 (2026-12-02)

- **대상:** `exploit/verdict.py` · `exploit/tests/test_verdict.py` · `exploit/jhttp.java` · `exploit/j4s_rce.py` · `exploit/j4s_rce.sh` · `research/analysis/agg_chain_results.py` (커밋되지 않은 작업 트리, `main` `d606850` 위)
- **검토자:** 구현자와 컨텍스트가 분리된 별도 에이전트(읽기 전용). kubectl·클러스터·공격자는 쓰지 않았다. 1차 지시서는 `/tmp/plan-v22-scripts/review-brief-track-v.md`, 재현 스크립트는 `/tmp/track-v-review/`(기계 로컬).
- **1차 판정:** **REQUEST CHANGES** — 반드시 수정 4건, 권장 10건, 참고 8건. 검토자가 `judge()`·`parse_attacker()`를 실제 산출물(`rce-shake-v2`)을 기저로 호출해 거짓 PASS A계열 15건, 거짓 FAIL/INVALID B계열 15건을 재현했다.
- **처리:** 22건 전부 커밋 전에 반영했다. 판정기는 **verdict.v2**로 다시 썼다(증거 우선). 피해자(`src/J4sRceVictim.java`)는 증거용 로그 줄을 추가했다(동작 변경 없음 — 변경분은 `println` 과 두 헬퍼뿐, 공격 표면·핸들러 로직은 그대로).
- **규칙:** 계획 v2.2 §6 — "실행자와 검토자가 같다 → 결과를 공개하기 전에 독립 검토를 받는다", "감사 항목 목록을 파일로 남기고 닫힘 여부를 추적한다".
- **2차 검토 (12/02):** APPROVE WITH FIXES — 새 지적 14건. 아래 "2차 검토" 절.
- **3차 검토 (12/03, 확인):** APPROVE WITH FIXES — 2차 14건 중 13건 닫힘·1건 부분, 새 지적 13건(반드시 수정 1). 아래 "3차 검토" 절. 세 차례 지적 49건은 전부 커밋·데이터 수집 전에 반영했다.

## 1차 지적과 닫힘

| # | 심각도 | 요지 | 반영 | 닫힘 |
|---|---|---|---|---|
| 1 | MUST-FIX | 체인 6 PASS가 권한 경로로 만든 마커를 구별하지 못한다. `ops exec` 1건의 명령이 캐너리와 함께 마커까지 `touch`하면 exec 1·job 1을 모두 만족해 PASS(A1). 러너는 개행 뒤 명령을 증거에 넣지 않아 "명령에 마커 금지"로도 우회(A1'') | 피해자가 exec 명령을 **한 줄로 이스케이프**해 기록(`logSafe`)하고 작업 실행도 기록. 판정기 v2: `--goal jvm` run에서는 **ops exec 0건**을 요구하고(건수로 가림), `--goal both` run에서는 exec·작업 명령이 마커 경로를 언급하면 INVALID. 마커를 만든 dispatcher 호출이 피해자 로그에 있어야 PASS | 닫힘 (`test_review_A1_*` 3건) |
| 2 | MUST-FIX | 마커가 있어도 공격자 주장이 FAILED·없음이면 FAIL/INVALID — 실제 성공이 실패로 집계된다(B1·B7·B8·B12). 크래시가 잦은 조건에서 바로 나온다 | 판정기 v2 **증거 우선**: 피해자 증거가 성립하면 주장과 무관하게 PASS(주장 FAILED는 `notes`에 기록), 주장만 있고 증거가 없으면 INVALID, 둘 다 없어야 FAIL. 공격자는 `summary()`로 요약 줄을 항상 출력 | 닫힘 (`test_evidence_over_claim_failed`, `test_chain_held_then_victim_died_without_summary`) |
| 3 | MUST-FIX | 집계의 빌드 조회가 뒤집혀(`{v:k for k,v in BUILDS}`) 같은 JDK가 `17.0.21+9`·`17.0.21_9` 두 행으로 갈라진다 | `BUILDS.get(mode)`, `img` 모드는 TAG→이미지 태그. 집계를 **표 1(구형 요약)·표 2(verdict)** 로 나눠 두 원천을 한 행에 섞지 않는다. 표 1은 종전 출력과 바이트 단위 일치 | 닫힘 |
| 4 | MUST-FIX | 운영 토큰이 없으면 `admin_fp=sha256("")[:16]`(상수)가 "정상 토큰 지문"으로 받아들여져 운영자 없이 CHAIN5 PASS(A3') | 러너는 토큰을 읽지 못하면 지문을 기록하지 않는다. 판정기: `ops_login_count=="1"`·`ops_ready=="1"`·`ops_client_container=="ops"` 필수, `EMPTY_FP` 거부. 더 나아가 피해자가 exec 에 쓰인 **토큰의 지문**을 로그에 남겨 판정기가 피해자 로그끼리 대조한다 | 닫힘 (`test_review_A3_empty_token_fingerprint`, `test_operator_not_in_place`, `test_exec_authorised_by_another_token`) |
| 5 | 권장 | 체인 6의 기대 exec 수가 체인 5 **상태**에서 유도돼 체인 5가 FAIL·INVALID이면 성립한 체인 6도 INVALID(B2·B2b·B5) | 제거. 체인 6은 exec 유무·명령 내용으로 판정하고 체인 5 상태를 보지 않는다 | 닫힘 (`test_review_B2_chain6_not_tied_to_chain5_state`) |
| 6 | 권장 | META 의 `goal`이 증거의 `attacker_args`와 대조되지 않아 조작하면 체인 5 실패가 NOT_TESTED 로(A4) | goal 은 러너 기록 `attacker_args`에서 읽고 META 와 다르면 run 차원 INVALID | 닫힘 (`test_review_A4_forged_meta_goal`) |
| 7 | 권장 | "운영자 job 1건"이 `ops_job_added_count`만 본다(A6') | 로그인 1·준비 1·컨테이너 `ops` 필수(run 차원), 체인 6에서 작업 1·로그인 1 재확인, 작업 실행 명령이 마커를 언급하면 INVALID. 러너는 운영 클라이언트가 준비되지 않으면 **공격을 시작하지 않는다**(하네스 실패) | 닫힘 (`test_review_A6_job_added_by_someone_else`, `test_job_command_names_the_marker`) |
| 8 | 권장 | 신선함 판정의 두 시계가 다르다(러너 시계 vs 피해자 컨테이너 시계) — A7a·A12·A13 | 공격 직전 피해자 컨테이너에서 `date +%s`를 받아 `t_attack_start_victim`으로 기록하고 그것과 비교 | 닫힘 (`test_runner_clock_skew_does_not_matter`) |
| 9 | 권장 | "호출 출처 확인"이 공격자 로그 줄뿐 — 피해자는 성공한 `/actions/*` 호출을 기록하지 않는다 | 피해자가 `action <name> arg=<arg> ok` 줄을 남기고 판정기가 `touch <마커>` 줄을 요구한다 | 닫힘 (`test_no_dispatcher_record`, `test_dispatcher_call_with_other_path`) |
| 10 | 권장 | 집계: (a) overall INVALID 여도 체인 PASS 를 ok 로 센다 (b) 손상 관측 전 크래시가 대조 `not_attempted` 와 같은 버킷 (c) `summary.txt` 없는 run 이 빠진다 (d) 구형 `failed` 와 v1 `failed` 가 다른 뜻 | (a) run 차원 INVALID 는 어느 체인에도 세지 않는다(공격 전은 `harness`, 그 밖은 `invalid`) (b) `crash_before_chain` (c) `verdict.json` 있는 run 도 집계 (d) FAIL+생존 FAIL → `crashed`, FAIL → `failed`. 표 분리(3번) | 닫힘 |
| 11 | 권장 | `rce-shake-v1` 의 디스크 판정이 커밋될 판정기의 출력과 다르다 | 시동 실행 디렉터리에 README — v1 판정기 산출물임을 명시하고 확정 판정기로 재판정한 `verdict-rejudged.json`을 함께 둔다 | 닫힘 |
| 12 | 권장 | 빈 문자열로 기록된 수집 실패가 "missing"이 아니다(B10: `hs_err_count=""` 도 PASS) | `NONEMPTY` 키는 빈 문자열도 누락으로 본다 | 닫힘 (`test_review_B10_empty_collection_values`) |
| 13 | 권장 | 테스트 20건이 이름과 달리 권한 경로를 모델링하지 않는다(`test_privileged_endpoint_used_for_chain6`), 사망+SUMMARY 있는 형태만 본다 | 45건으로 다시 썼다. 검토의 A1·A1''·A2·A3'·A4·A5·A6'·B1·B5·B6·B7·B8·B10·B1d·#9 사례를 이름으로 달았다 | 닫힘 |
| 14 | 권장 | 마지막 `/health`가 예외를 던지면 SUMMARY 없이 종료된다 | `summary()` 헬퍼 — health 는 try/except, SUMMARY 는 항상 출력 | 닫힘 (2번과 같은 테스트) |
| 15 | 참고 | 판정기 단독으로는 `canary6_file==canary5_file` 을 받아들인다(A2; 러너는 접두사로 막음) | 판정기에서 두 경로가 같으면 INVALID | 닫힘 (`test_review_A2_marker_equals_canary_path`) |
| 16 | 참고 | WRITE 가 읽은 위치를 주장과 대조하지 않고(A5), 피해자는 PATCH 를 기록하지 않는다 | 러너 값과 주장 대조, 피해자 **PATCH 로그**(id·오프셋·응답 코드)와 대조, 이웃 블롭으로 된 PATCH 가 없어야 함, patch 대상 ∈ 공격자가 보고한 손상 블롭 | 닫힘 (`WriteProof` 6건) |
| 17 | 참고 | `canary5_text` 가 빈 채로 보내지면 내용 검사가 무의미해진다(A10'·A16) | `canary5_text` 는 비어 있지 않고 run ID 를 담아야 한다 | 닫힘 (`test_canary_text_not_run_unique`) |
| 18 | 참고 | SUMMARY 의 `victim=`·`runtime_pick` 는 파싱만 되고 쓰이지 않는다 | 주장 dict 에서 뺐다 | 닫힘 |
| 19 | 참고 | 공격자 docstring 의 usage·exit 설명이 구형이고, `return` 뒤 도달 불가 코드가 있다 | 갱신·삭제 | 닫힘 |
| 20 | 참고 | `safe_path` 가 UTF-8 로캘에서 다바이트 문자를 통과시킨다(주입은 불가) | `local LC_ALL=C` 로 바이트 단위 검사 — 호스트 bash 3.2 에서 `é` 거부 확인 | 닫힘 |
| 21 | 참고 | REMOTE 모드에서 공격자가 클러스터 관리자 `KUBECONFIG` 를 상속한다 | `env -u KUBECONFIG` 로 실행 | 닫힘(코드만 — REMOTE 는 실행하지 않았다) |
| 22 | 참고 | docstring 의 FAIL 정의("시도 중 피해자 크래시 포함")가 코드와 다르다(손상 관측 전 크래시는 NOT_TESTED) | docstring 정정: 도달 전 사망은 NOT_TESTED, 체인 단계 도달 중 사망은 FAIL | 닫힘 |

검토 지적 외에 구현자가 반영 도중 찾아 보강한 것:

- 운영 클라이언트 준비 게이트 — 로그인이 30초 안에 확인되지 않으면 공격을 시작하지 않는다(그 전에는 그대로 공격해 INVALID 로 끝을 냈다).
- 공격 종료 뒤 10초 대기 후 생존 확인, `/health` 응답 없음 시 최대 3회 재시도, `jhttp.java` 가 실패의 **종류**(연결 거부·시간 초과)를 첫 줄에 알림 — 판정기가 "죽음"과 "확인 불능"을 가른다.
- 피해자 PATCH 기록은 처음에 `patchBlob` 안에 전부 남겼다가(v3: run당 6,714줄) 64KiB 너머만 남기는 **조건부 가지**로 줄였는데, 그 가지가 웜업 중 한 번도 실행되지 않아 익스플로잇 단계의 첫 PATCH에서 디옵티마이즈되었고 두 번째 PATCH가 인터프리터에서 돌며 SIGSEGV가 났다(시동 실행 v4). `patchBlob`은 HEAD 원문으로 되돌리고 로그는 호출자가 모든 PATCH에서 무조건 부르는 말단 메서드(`logPatch`)로 옮겼다.

## 검토자가 확인한 것 (1차, 그대로 옮김)

- 판정기 v1 구조와 증거 출처 추적(러너 로컬·k8s API·피해자 컨테이너 bash·jhttp·`kubectl logs`·ops 컨테이너), 공격자 출력에 의존하는 경로 셋(캐너리 경로·재독기 위치·`write_off`).
- ops 컨테이너 분리: `atk`·`ops` 는 같은 파드의 다른 컨테이너, 공유 볼륨은 읽기 전용 configmap, `/tmp/ops.log` 는 ops 컨테이너 안.
- `VICTIM_ALIVE`: `pgrep` 패턴이 `jhttp`·래퍼·`javac` 와 구분되고 `restartPolicy: Never` 라 pid 재사용이 없다. 죽은 피해자를 살아 있다고 볼 경로는 찾지 못했다.
- 실측 산출물(v2 run1) 대응: `t_attack_start=1796184373`, 마커 mtime +33초·+50초, 러너·노드 시계가 1초 안팎. 피해자 로그의 성공한 dispatcher 호출은 0줄(9번의 근거).
- 공격자 변경분 5개 헝크는 출력·인자만 — 메모리 손상·토큰 회수·dispatcher 호출 논리 변경 없음.
- 공개 위생: 변경 6개 파일과 시동 실행 2디렉터리에 `/Users/`·이메일·내부 IP·kube 설정 내용·미마스킹 토큰·암호 없음.

## 검토자가 확인하지 않은 것 (1차)

- kubectl·클러스터·네트워크 미접속 — 러너의 실제 동작(`VIN`·`vhttp`·`pgrep` 매칭, 컨테이너 안 bash 5 의 `safe_path`)은 코드 읽기와 호스트 셸 재현으로만 확인.
- 공격자 미실행 — B1·B7 의 실제 발생 빠도, `Runtime.exec` 뒤 응답 형태, 사망 시점 분포 미확인(구형 집계의 `victim_crash 4/10`만 참고).
- REMOTE 모드 미실행. JDK 소스 런처가 피해자 컨테이너 `/tmp` 에 쓰는지 미확인. 증거 위변조 가능성은 범위 밖(러너는 신뢰 대상).

## 구현자가 반영 도중 낸 오류 (기록)

- 새 판정기의 probe·exec 정규식이 실제 로그 줄의 접두사(`[*] t_victim=…s `)를 빠뜨려 테스트 30건이 NOT_TESTED 로 나왔다 — 실제 로그를 대조해 고쳤다.
- 테스트 생성기가 `"FAILED"` 문자열을 참값으로 받아 요약에 `ok` 를 찍었고, 손상 없는 run에도 쓰기 증명 줄을 넣었다(9건 오류). 생성기를 고쳤다.
- 시동 실행 v3 에서 피해자 PATCH 기록이 run당 6,714줄(로그 303KB·증거 391KB)인 것을 산출물을 열어 보고 알았다 — 64KiB 너머만 기록하도록 고치고 v4 로 다시 확인했다.

## 2차 검토 (12/02 심야 — 1차 반영 결과 재검토)

- **검토자:** 1차와 같은 경계의 별도 에이전트(읽기 전용). 지시서 `/tmp/plan-v22-scripts/review-brief-track-v-round2.md`, 보고서와 재현 스크립트 `/tmp/track-v-review2/`(기계 로컬). 검토 중 작업 트리 해시 115개 파일이 끝까지 바뀌지 않았다.
- **판정:** **APPROVE WITH FIXES** — "1차 22건 중 20건이 닫혔고(2건 부분), 판정기 v2는 실제 산출물 21개와 대역 사례 67회에서 정상 공격자·러너로는 거짓 PASS·거짓 FAIL을 내지 않는다. 그러나 **지금 그대로는 90 run을 시작할 수 없다**."
- **1차 22건 닫힘(검토자 확인):** 20건 닫힘, 2건 부분 — #13(테스트: `test_c_exit_code_42_only`가 루프에서 `r`을 덮어써 의도한 입력을 검사하지 않는다), #16(쓰기 증명: 64KiB 미만의 이웃 블롭 PATCH는 기록되지 않고 `patch_off`를 블롭 크기와 비교하지 않는다). 1차 닫힘 표는 사실과 일치. 틀린 곳 한 군데: `exploit/results/README.md`의 v4 문구가 uncommon trap을 "C1 코드"에 있었다고 적었는데 hs_err 의 Deoptimization events는 **C2 `patchBlob` nmethod**를 가리킨다(크래시 스레드의 `handleBlob` 프레임만 c1/tier 3).

### 새 지적 14건과 반영 (전부 데이터 수집 전에 반영)

| # | 심각도 | 요지 | 반영 | 닫힘 |
|---|---|---|---|---|
| 1 | MUST-FIX | 구동 스크립트가 증거의 `image_id`(`docker.io/library/eclipse-temurin@sha256:…`)와 스케줄의 digest(`sha256:…`)를 그대로 비교 — **첫 run에서 exit 5**. 집계 스크립트도 모든 run을 "digest 불일치"로 표시 | 구동: `img="${img##*@}"`. 집계: `image_id.split("@")[-1]`. 스텁 러너를 실제와 같은 형식으로 바꿔 90 run 완료·다른 digest는 exit 5 확인 | 닫힘 |
| 2 | MUST-FIX | 집계의 분모 n을 그 칸 **축의** PASS+FAIL+NOT_TESTED로 세서, 사망·INVALID run(축은 PASS)이 k/n에 들어간다 — 사전등록 §5·§6("유효 run = INVALID 아닌 run")와 다르다 | `n = overall != INVALID`인 run. 검토자의 합성 트리에서 8/9 [0.57, 0.98] → **7/8 [0.53, 0.98]**(사전등록대로) | 닫힘 |
| 3 | MUST-FIX | 대조 조건에서 피해자가 죽어도(`overall=FAIL`) INVALID 블록을 건너뛰고 유효 run으로 센다. 사전등록 §5 "대조 유지"도 생존을 요구하지 않는다(자기모순) | 구동: 대조 조건 + `VICTIM_ALIVE=FAIL` → stop 4. 사전등록 §5 "대조 유지"에 `VICTIM_ALIVE` PASS, §6 문구 정리 | 닫힘 |
| 4 | 권장 | 공격자 프로세스가 시작하지 못한 run(`attacker.log`에 kubectl 오류 문구만)이 `corruption=unknown`·NOT_TESTED·`valid_run=true`로 취약 칸 분모에 들어간다 | 구동: `VERDICT-META:` 줄이 없으면 하네스 실패(재실행). 판정기: META 없음 → run 차원 INVALID. 사전등록 §4·§6 | 닫힘 (`test_r2_4_attacker_never_started`) |
| 5 | 권장 | `--runtime-pick build`(c6b 칸, 90 run 중 30)이 확정 피해자로 한 번도 실행되지 않았다 | 시동 실행 v7: 빌드 상수 방식 2/2 PASS, oracle·체인 5 회귀 PASS | 닫힘 |
| 6 | 권장 | exec가 운영 토큰으로 실행됐는데 캐너리가 없으면(`exit=1`)·exec가 401로 거부되면 INVALID → 구동 즉시 중단 → HOLD → 90 run 재시작. 정의상 FAIL | 운영 토큰 지문으로 인증된 exec가 캐너리 명령을 실행했으나 0이 아닌 코드로 끝나고 캐너리가 없으면 FAIL. `exec_call`은 200일 때만 "도달"의 증거 | 닫힘 (`test_r2_6_*` 4건) |
| 7 | 권장 | 이웃 블롭 64KiB 미만에 범위 내로 패턴을 쓰고(기록 안 됨) 다른 블롭에 무해한 PATCH를 남긴 뒤 주장을 맞추면 OOB 쓰기 없이 WRITE PASS | `patch_off >= 5 MiB`(블롭 하나의 할당을 넘어서는 PATCH) + `off >= 64 KiB`(읽은 위치가 피해자의 PATCH 기록 범위 안) | 닫힘 (`test_r2_7_*` 2건) |
| 8 | 참고 | 피해자 로그가 공격자 제어 문자열을 그대로 찍는다(`decode id=`·`patch id=`·`action <name>`). `%0A`로 `[victim] …` 줄 주입 가능 | `action`·`patch` 줄은 `logSafe(name)`·`logSafe(b.id)`. `decode id=`는 hot path(`putBlob`)라 두고 판정기 docstring에 알려진 한계로 적었는데, 그 서술("그 줄만으로는 어느 판정도 PASS가 되지 않는다")이 틀렸다 — 3차 #5 | **부분** (3차 확인: `decode` 줄로 PATCH 기록 줄을 정확히 위조할 수 있어 WRITE PASS 가 가능하다. 수정된 공격자 한정·V-6 에서는 실현되지 않음. 서술은 3차에서 정정, 피해자 변경은 V-6 뒤로) |
| 9 | 참고 | README의 v4 문구 "C1 코드"는 사실과 다르다(C2 `patchBlob` nmethod) | 정정 | 닫힘 |
| 10 | 참고 | `patches_ok`가 int 상태를 `"ok"`와 비교해 항상 0, 러너 `summary.txt`의 `patches ok=`도 항상 0 | `== 200`, grep `→ 200$`. v7 산출물에서 6·47·1 | 닫힘 (`test_r2_10_patches_ok_counts_successful_patches`) |
| 11 | 참고 | `test_c_exit_code_42_only`가 의도한 입력을 검사하지 않는다 | 다시 씀 — 종료 42·성공 문자열만·마커 없음 → NOT_TESTED | 닫힘 |
| 12 | 참고 | 판정 파일을 읽지 못하면 `vfield`의 변수가 비어 취약 칸은 유효 run으로 세고 멈추지 않는다 | 읽지 못하면 INVALID·생존 미상으로 → stop 3 (digest 비교보다 먼저) | 닫힘 (스텁 시나리오 `unreadable` exit 3) |
| 13 | 참고 | 집계 표 2: 하네스 실패 run(증거 없음)이 "(빌드 미상)" 행에 들어간다 | 디렉터리 이름에서 조건을 읽음(`rce-v6-<조건>-…`) | 닫힘 (합성 `rce-v6-patched-c6b-…` → "패치" 행 `harness 1`) |
| 14 | 참고 | 사전등록 "유효 run 10건 중"(n<10 가능), §1 "동작과 공격 표면은 그대로"는 근사 — 계측기가 다르고 첫 PATCH에서 디옵티마이즈 가능성 | "유효 run n건 중", §1에 계측기 차이·JIT 영향을 적음(아래 진단으로 근거 확보) | 닫힘(문구) — 단 그 문단의 수치·서술에 오류가 있어 3차 #2에서 바로잡음 |

### 2차 반영 도중 새로 드러난 것 (2차 보고서 밖 — 데이터 수집 전에 처리; 3차에서 다시 검토받음)

- **계측 진단 1회(`rce-shake-diag-deopt-*`, PrintCompilation·PrintInlining):** 검토자가 "확인하지 않은 것"으로 남긴 JIT 영향을 구조로 확인했다. C2 `handleBlob`(id 1454)에 `patchBlob`과 `logPatch`가 **둘 다 인라인**돼 있었으나 그 nmethod는 fill 직후 25.951 s에 디옵티마이즈됐고, 64KiB 너머의 첫 PATCH(39.020 s)는 tier-3 `handleBlob` → tier-3 `patchBlob`(자체 nmethod, run 내내 디옵티마이즈되지 않음)에서 실행됐다. 첫 PATCH 시각에 디옵티마이즈된 것은 그 로그 줄의 문자열 조합에 쓰이는 JDK 메서드의 nmethod 11개(전부 곧바로 재컴파일)이고 저장 경로는 아니다. v5~v7 취약 10 run 크래시 0. 사전등록 §1에 "경험적 근거이지 보증은 아니다"로 적었다. (처음에는 "13 run"·"4개"·"첫 PATCH가 C2 가지를 타면 디옵트"로 적었다가 3차가 로그로 바로잡았다.)
- **하네스 결함(그 진단 run에서 발생):** 공격자 출력은 피해자 기동 후 25.6 s까지 전해졌고 `kubectl exec` 스트림이 공격 시작 약 195초 뒤 리셋돼 공격자 로그가 손상 확인 결과 앞에서 끊겼다. 피해자 쪽에서는 체인 6이 성립했는데(마커·dispatcher 줄) 종전 규칙으로는 취약 칸에서 "통과 아님"(NOT_TESTED), 대조 칸에서는 exit 5 중단이 될 run이다. → 사전등록 §6 하네스 실패 규칙에 **"출력 스트림 절단 → 재실행"**을 추가하고 판정기에 `harness_failure` 플래그, 구동 재실행, 테스트 `test_r2_4b_attacker_output_truncated`, 스텁 시나리오 2종을 넣었다. probe 결과 **뒤**에서 끊긴 로그는 처음에 "피해자 증거로 판정"하게 두었는데, 3차 MUST-FIX 1로 **피해자가 살아 있으면 probe 뒤라도 하네스 실패**로 바꿨다(아래 3차).
- 피해자 변경(8번) 뒤 시동 실행 v7 4회로 다시 확인(저장 경로 9개 메서드는 HEAD와 코드 동일 — 스크립트로 확인).

### 검토자가 확인한 것 (2차, 요약)

- 피해자 동일성: 9개 메서드 코드 동일(`patchBlob`은 Javadoc만 바뀜). v4 크래시의 사실: hs_err 37.250 s `Uncommon trap … patchBlob @ 136 c2` → 2 ms 뒤 `j patchBlob+8`에서 SIGSEGV, 문제 명령은 인터프리터 `bastore`의 klass 읽기. v4 판정은 사실과 같다.
- 판정기: 주장은 어느 판정의 근거도 되지 않는다. 실측 21개 재판정 — v5·v6 10개 → 6 PASS·4 NOT_TESTED, INVALID 0. 생존 분류 N5 ×7 "살아 있는데 죽었다"로 볼 경로 없음.
- 집계 표 1은 HEAD 판과 바이트 일치. 스케줄 90 항목·10블록×9칸. Wilson 손계산 일치.
- 공개 위생: 커밋될 파일과 `rce-shake-*`에 `/Users/`·이메일·kube 설정·미마스킹 토큰 없음. 내부 IP는 HEAD에 이미 커밋된 것뿐.

### 검토자가 확인하지 않은 것 (2차)

- kubectl·클러스터 미접속. **구동 스크립트는 실행된 적이 없다**(digest 결함은 셸 재현으로 세움). `before/after` 디렉터리 차분 로직은 읽기만.
- `logPatch`가 C2 `handleBlob`에 인라인되는지와 첫 PATCH에서의 디옵티마이즈 → 3차 전에 진단 1회로 확인(위).
- `--runtime-pick build` 동작 → 시동 실행 v7로 확인(위).
- REMOTE 모드·컨테이너 안 bash 5의 `safe_path`·90 run 의 실제 소요 시간과 하네스 실패 빈도.

### 검토 중 내가 낸 오류 (2차 반영 도중)

- 진단 run 스크립트의 `${4:+EXTRA_JVM="$4"}` 인용이 bash 3.2에서 쪼개져 처음에는 진단 run이 시작조차 되지 않았다(클러스터에 남은 것 없음). 고쳐서 다시 돌렸다.
- 종료 줄 규칙을 처음에는 "종료 줄 없음 → 무효"로 넣었다가 테스트 2건(사망 뒤 요약 없음·Traceback 약식)이 깨지는 것을 보고 "probe 결과 앞에서 끊긴 경우만 하네스 실패, probe 뒤는 증거로 판정"으로 좁혔다 — 이 좁힘이 3차 MUST-FIX 1 이 되었다(쓰기 증명 줄이 빠진 로그를 증거로 판정하면 오보고·거짓 FAIL 이 생긴다). 최종 규칙은 "피해자가 살아 있으면 probe 앞뒤 할 것 없이 하네스 실패, 죽었으면 증거로 판정".
- 판정기 `judge_no_evidence`를 고치다 `reason` 변수를 잃어 NameError가 날 뻔한 것을 실행 전 발견해 고쳤다.

## 3차 검토 (12/03 오전 — 2차 반영 결과 확인 + 2차 보고서 밖 변경의 첫 검토)

- **검토자:** 1·2차 검토자와 컨텍스트가 없는 별도 에이전트(읽기 전용). 지시서 `/tmp/plan-v22-scripts/review-brief-track-v-round3.md`, 보고서·재현 스크립트 `/tmp/track-v-review3/`(기계 로컬). 작업 트리 270파일의 sha256이 검토 중 끝까지 같았다.
- **판정:** **APPROVE WITH FIXES** — 2차 14건은 13건 닫힘·1건 부분(#8). "그러나 이대로 커밋·시동하면 안 된다": (1) 2차 보고서 밖에서 새로 들어간 "probe 뒤 절단은 피해자 증거로 판정" 규칙에 쓰기 축 오보고(확정)와 거짓 FAIL·거짓 HOLD(조건부) 경로, (2) 커밋 뒤에는 본문을 고칠 수 없는 사전등록의 산출물과 맞지 않는 수치·서술. "MUST-FIX 1을 (a) 방식으로 고치면 오프라인 테스트로 확인할 수 있어 재검토가 필요 없다."
- **2차 14건 닫힘(검토자 확인):** 13건 닫힘, #8 부분(`decode id=` 줄은 그대로 — 아래 5번). 구현자 닫음 표와 다른 곳: #8(닫힘 → 부분), #14(문구는 닫혔으나 추가 문단의 수치·서술이 로그와 다름 — 아래 2번).

### 새 지적 13건과 반영 (전부 커밋·데이터 수집 전에 반영)

| # | 심각도 | 요지 | 반영 | 닫힘 |
|---|---|---|---|---|
| 1 | **MUST-FIX** | probe 결과 **뒤**에서 절단된 공격자 로그를 피해자 증거로 판정함. (가) 확정 오보고: `write-proof:` 줄이 전달되지 않으면 쓰기를 했어도 WRITE 가 NOT_TESTED "not attempted". (나) 조건부 거짓 FAIL·거짓 HOLD: kubectl exec 가 공격자 프로세스가 끝나기 전에 반환하면 러너가 **공격 중인** 피해자에서 증거를 수집해 캐너리·exec 줄 부재가 FAIL(유효 run)·INVALID(exit 3)로 적힘 | 검토자 제안 (a): 판정기에서 **종료 줄 없음 + 피해자 생존(생존 확인 불능 포함)은 probe 앞·뒤 할 것 없이 하네스 실패**로. 피해자가 죽었고 probe 뒤에서 끊긴 로그는 증거로 판정(`notes`), probe 앞에서 끊긴 채 죽었으면 INVALID·하네스(구동은 INVALID·사망으로 기록). 사전등록 §4·§6 문구, `test_r2_4b` 재작성. 검토자의 A1~A18을 다시 돌려 A2·A3·A3b·A4·A6·A7·A8·A14 가 INVALID·재실행, A12 는 `FAIL C6=PASS`(유효)로 나옴 | 닫힘 |
| 2 | 권장(커밋 전 필수) | 사전등록·README·HANDOFF·검토 기록의 서술이 로그·산출물과 다름: ① "취약 13 run" → 10 ② "첫 PATCH 의 디옵트 4개" → JDK 문자열 조합 nmethod 11개 ③ C2 `handleBlob`(1454)은 첫 PATCH 13초 전(25.951 s)에 이미 디옵트 — 첫 PATCH 는 tier-3 코드에서 실행 ④ "스트림이 공격 25.6 s 에서 리셋" → 출력은 피해자 기동 후 25.6 s 까지, 리셋은 공격 시작 +195 s ⑤ "run 차원 무효(네 축 모두 INVALID)" → `overall` 만 ⑥ "항목당 최대 3회" → 시도 3회(최초 1 + 재실행 2) ⑦ 시나리오 "11종" → 12종 ⑧ run 75초·1시간 55분 → run 시작 간격 94~118초·약 2시간 40분 ⑨ WRITE 조건에 "패치 대상 ∈ probe 보고" 누락 | ①~⑨ 전부 정정(사전등록 §0·§1·§2·§4·§5·§6, `results/README.md`, `HANDOFF.md`, 이 기록의 2차 절) | 닫힘 |
| 3 | 권장 | `v6_summary.py` 보고 결함: ① "부족/초과" 뒤집힘 ② 절단+사망 run을 하네스 실패로 보고 ③ INVALID 열에 하네스 재시도 포함 ④ 사유 분해에 INVALID·하네스 run 포함 ⑤ 러너 폴백 판정(`chains` 없음)에서 `KeyError`로 종료 ⑥ "세 축 NOT_TESTED n" 미출력 ⑦ 이름 형식이 다른 `rce-v6-*` 디렉터리를 조용히 건너뜀 ⑧ LABEL-MISMATCH 메시지가 증거쪽 값을 잘못 찍음 | ① 라벨 정정 ② 하네스 = (`harness_failure` 또는 로그 없음) AND `VICTIM_ALIVE != FAIL`(구동과 같은 정의) ③ 하네스는 INVALID 열에서 빼고 건수만 ④ 유효 run 만 ⑤ `chains()` 헬퍼 ⑥ 대조 칸 "세 축 NOT_TESTED n / 유효 n" ⑦ 경고 ⑧ 증거쪽 칸·"인식 실패" 표기. 합성 트리(절단·사망·폴백·라벨 불일치 모드)로 확인 | 닫힘 |
| 4 | 권장 | 구동이 셸의 `EXTRA_JVM`·`REMOTE`·`NODE` 를 러너에 그대로 넘겨 등록과 다른 피해자 플래그·노드로 돌 수 있고, 아무것도 대조하지 않음 | 구동: `env -u EXTRA_JVM -u REMOTE -u NODE`. 집계: `victim_opts`(스케줄 `victim_flags`)·`node`·`remote` 대조. 구현자 시나리오 12종·검토자 시나리오 33종 다시 통과 | 닫힘 |
| 5 | 권장 | 알려진 한계 서술이 틀림: `decode id=` 줄은 이스케이프되지 않아 `%0A` 로 **정확한 `patch` 줄 하나**를 심을 수 있고, 범위 내 PROOF 와 주장을 맞추면 OOB 쓰기 없이 WRITE PASS(수정된 공격자 한정. 체인 5·6 은 실제 파일이 필요해 불가) | 판정기 docstring·`E2E-EXPLOIT-SUITE.md`·이 기록을 사실대로 정정. 피해자 변경(`putBlob` 의 로그 줄을 `handleBlob` PUT 가지로 옮기기)은 hot path 9개 메서드 동일성 주장과 충돌하므로 V-6 뒤로 미룬다 | 닫힘(서술) / 피해자 변경은 V-6 뒤 |
| 6 | 참고 | 시나리오 수가 제각각(11·12·13) | "12종(구현자)·33종(3차 검토)"으로 | 닫힘 |
| 7 | 참고 | `parse_attacker` 의 플래그(`started`·`terminal`)가 META 의 같은 이름 키로 덮어써질 수 있음 | 덮어쓰지 않도록 + 테스트 | 닫힘 |
| 8 | 참고 | 진단 run 의 디스크 `verdict.json` 은 구판정기 출력(하네스 플래그 없음)이고 재판정 파일이 없음 | v1~v7·진단 26개에 최종 판정기의 `verdict-rejudged.json` 을 두고 README 에 명시 | 닫힘 |
| 9 | 참고 | "3차 확인 검토: (결과는 아래에 이어 적는다)" placeholder 가 커밋 대상에 있음 | 이 절과 HANDOFF 를 채움 | 닫힘 |
| 10 | 참고 | `summary.txt` 의 `victim_pod_uid=<UUID>`(일회성 파드 UID)가 처음 커밋됨 | 그대로 둔다 — 비밀·주소가 아니고 v4 hs_err 에 이미 파드 환경이 들어 있으며 run 식별에 쓰인다(판단 기록) | 기록 |
| 11 | 참고 | 집계 표 2의 run 차원 INVALID·하네스 run 이 두 체인 열에 모두 적히는데 docstring 은 "어느 체인에도 세지 않는다" | 표 아래 안내문·docstring 정정 | 닫힘 |
| 12 | 참고 | 사전등록 "n<10 사유(…·하네스 실패)" — 하네스 실패는 재실행되므로 n 을 줄이지 않음; 절단 규칙이 생존 확인 불능을 다루지 않음 | 문구 정리 | 닫힘 |
| 13 | 참고 | 판정기 주석 "64KiB 너머 또는 거부된 PATCH"는 v5까지의 동작 | 정정 | 닫힘 |

### 검토자가 확인한 것 (3차, 요약)

- 실측 산출물 26개를 현재 판정기로 재판정: 유효 18(취약 10 PASS = v5 3·v6 3·v7 4, 대조 8 NOT_TESTED), INVALID 7(v1~v4 취약 — 구형 증거 형식이라 기대값), 하네스 실패 플래그는 진단 run 만. 디스크의 재판정 파일 16개는 현재 판정기 출력과 같다.
- 구동 스크립트를 스텁 `kubectl`·스텁 러너로 **33 시나리오** 실행 — 전부 기대 exit·원장 검사 통과(분기 순서 하네스 → run ID 중복 → 판정 불능 → digest → 대조 사망 → INVALID → 대조 돌파). 사전등록 §6 의 각 행과 일치.
- 체인 5 FAIL 규칙(B1~B8)·WRITE 조건(경계값 `off=65535`·`patch_off=5242879` → INVALID, `patch_off=5242880` → PASS, 실측값 → PASS). 피해자 9개 메서드 코드 동일. 집계 표 1 HEAD 판과 바이트 일치, Wilson 손계산 일치, 시동 26개의 이미지 digest 26/26 일치.
- 커밋된 공격자가 종료 줄 없이 끝나는 정상 경로는 없다(무손상 `VERDICT:`, `summary()` 항상 출력, 미포착 예외는 Traceback).
- 공개 위생 270파일: 토큰·이메일·홈 경로·kube 설정 내용 0건(base64 값도 풀어서 검사). 내부 주소는 `HANDOFF.md`·`E2E-EXPLOIT-SUITE.md` 에만 있고 모두 HEAD 에 이미 커밋된 값 — 이번 변경분의 diff 에는 없다.

### 검토자가 확인하지 않은 것 (3차)

- kubectl·클러스터·네트워크 미접속. 구동의 실제 동작은 스텁으로만 확인.
- kubectl exec 절단의 메커니즘과 "공격자 프로세스 종료 전 반환"이 실제로 일어날 수 있는지(진단 1건에서는 늦은 반환만 관측). 25.951 s 디옵트의 사유(`TraceDeoptimization` 없이는 알 수 없음).
- REMOTE 모드·컨테이너 안 bash 5 의 `safe_path`·캠페인 중 하네스 실패 빈도(90 run 소요 2시간 30~40분은 시동 run 시작 간격의 추정).

### 구현자가 3차 반영 도중 낸 오류 (기록)

- 집계 표 2에 안내문을 표 행으로 넣어 표를 깨뜨렸다 — 표 아래 문장으로 옮겼다(표 1 바이트 일치는 다시 확인).
- 2차 뒤 스스로 넣은 "probe 뒤 절단은 증거로 판정" 규칙이 MUST-FIX 1 이었다. "증거 우선" 원칙을 내용 없는 로그에까지 끌고 간 것으로, 그 규칙이 지키려는 것은 **공격자 주장이 아니라 피해자 증거로 판정**한다는 점이지 **불완전한 출력을 믿는다**는 뜻이 아니었다.
