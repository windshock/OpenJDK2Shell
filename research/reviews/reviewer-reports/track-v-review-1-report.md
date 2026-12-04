> **등록본 (2026-12-05)** — 트랙 V 1차 독립 검토 (12/02 — REQUEST CHANGES 22건). 검토자가 직접 쓴 보고서 원문을 마스킹만 하여 옮겼다(홈 경로·사설 주소·노드·클러스터 이름). 항목별 반영·닫힘 상태는 `research/reviews/` 의 감사 기록이 기준이다. 원문에 적힌 `/tmp/…` 은 당시 작업 PC 의 스크래치다.

## 판정

**REQUEST CHANGES** — 판정기가 체인 5의 권한 경로(`ops exec`)로 만들어진 체인 6 마커를 구별하지 못하고(Issue #2 실행 계약 "Chain 6만의 성립 여부는 앱의 ops 기능 사용 여부와 구별" 미충족), 실제로 성립한 체인이 FAIL·INVALID로 집계되는 현실적 경로가 있으며, 집계 스크립트가 같은 JDK 빌드를 두 행으로 갈라놓는다. 수정량은 각각 수 줄이지만 V-6(측정) 착수 전에는 반드시 닫혀야 한다.

검토 대상은 커밋되지 않은 작업 트리(`main`, `d606850` 위)다. 검토 중 `/tmp/track-v-review/reviewed-hashes.txt`의 6개 파일 해시가 끝까지 바뀌지 않았다. 실행한 것: `python3 -B exploit/tests/test_verdict.py`(20건 OK), `bash -n exploit/j4s_rce.sh`(OK), `agg_chain_results.py` 기본·`--shakedown --all`·`--all`, 그리고 `/tmp/track-v-review/` 안 스크립트에서 `verdict.judge`·`parse_attacker`를 호출(기저 입력은 실제 산출물 `rce-shake-v2-20261202-130607/run1`의 `evidence.tsv`·`attacker.log`를 최소 변경). kubectl·클러스터·공격자는 쓰지 않았다.

## 지적 목록

| # | 심각도 | 위치 | 요지 | 제안 수정 | 실현 가능성 |
|---|---|---|---|---|---|
| 1 | MUST-FIX | `exploit/verdict.py:188-204`, `:170-171`; `exploit/j4s_rce.sh:205` | **체인 6 PASS가 권한 경로로 만든 마커를 구별하지 못한다.** `ops exec` 1건의 명령이 체인 5 캐너리와 함께 `touch /tmp/J4S_JVM_RCE_CANARY_<run>`까지 하면 `exec_count==1`(체인 5 PASS라 기대값 1)·`job_count==1`을 모두 만족해 CHAIN6=PASS·overall=PASS. 판정기는 그 명령이 마커를 언급하는지 보지 않는다(170-171은 긍정 부분 문자열만). 러너는 `grep 'ops exec' \| tail -1`로 첫 줄까지만 `ops_exec_cmd_b64`에 넣어 개행 뒤 명령은 증거에 없다(`shell_checks.sh`). Issue #2 계약 5번 미충족. | 피해자가 exec 명령을 한 줄로 기록(개행 이스케이프)하고 전체를 증거에 넣는다. judge에서 `a["canary6_file"]` 또는 `e["canary6_path"]`가 exec 명령에 나오면 CHAIN6=INVALID. 피해자가 `/actions/*` 성공 호출도 로그하게 하고 judge가 그 줄로 호출 출처를 확인한다(#9와 공유). | **중간(위협모형 안)**. 현재 공격자(`j4s_rce.py:1022`)는 하지 않는다. 공격자 명령 한 줄 변경 또는 조작된 로그로 성립 — 재현 A1·A1''. |
| 2 | MUST-FIX | `exploit/verdict.py:174-175`, `:205-208`, `:176-178`; `exploit/j4s_rce.py:873-879`, `:1034-1043` | **마커가 있어도 공격자 주장이 FAILED·없음이면 FAIL/INVALID — 실제 성공이 실패로 집계된다.** (i) dispatcher 호출 뒤 복원 PATCH(`jvm_exec`의 `finally`, 876-878)가 실패하거나 응답이 500이면 공격자는 `jvm_exec=FAILED`를 출력하고, judge는 마커를 보지 않고 FAIL(205-206). (ii) 체인 성공 뒤 피해자가 죽으면 공격자는 `VERDICT-SUMMARY`를 출력하지 못한다(1034의 `/health`가 예외) → judge는 `crashed` 분기(207-208)로 CHAIN6=FAIL, CHAIN5=NOT_TESTED. 지시서가 "정상 기록"이라 부른 PASS+생존 FAIL은 SUMMARY가 살아남을 때만 나온다(B9). | 각 체인을 피해자 증거로 먼저 판정한다 — 신선한 run 고유 마커 + 권한 경로가 만들지 않았음(#1)이면 주장과 무관하게 PASS. 공격자 주장은 반증으로만 쓴다. 공격자는 SUMMARY를 `finally`에서 출력. 단계별 줄(JCALL 200·LEAK·WPROOF)을 주장 원천으로 쓰면 뒤 단계 사망에도 앞 체인 기록이 남는다. | **높음(실측)**. 사망이 잦은 조건에서 바로 나온다 — 구형 표에서 `rce-vuln-nocds` 10회 중 `victim_crash` 4. 재현 B1·B1b·B7·B8·B12. |
| 3 | MUST-FIX | `research/analysis/agg_chain_results.py:119` | `{v: k for k, v in BUILDS.items()}.get(mode)`는 뒤집힌 조회다(딕셔너리 키는 빌드 문자열이라 `mode="vuln"`→None). 이미지 태그 `17.0.21_9`가 조건명이 되어 `ORDER`의 `17.0.21+9`와 다른 행. `--shakedown` 실측: `17.0.21_9 · CDS 기본 \| 2`가 별도 행. V-6 결과가 들어오면 같은 빌드가 구형·신형 두 행으로 갈라진다. `img` 모드도 TAG로 빌드를 찾지 않는다. | `BUILDS.get(mode)`; `img` 모드는 결과 디렉터리의 TAG(`rce-<TAG>-…`)를 `BUILDS`에서 조회하고 `_`→`+` 정규화. | **확정** — 이미 출력에 나타남. |
| 4 | MUST-FIX | `exploit/j4s_rce.sh:220-225`; `exploit/verdict.py:166-167`, `:39-40` | ops 컨테이너의 `/tmp/ops.log`를 읽지 못하거나 ops 클라이언트가 로그인하지 못하면 `TOK_ADMIN=""` → `admin_fp=sha256('')[:16]=e3b0c44298fc1c14`(상수, `shell_checks.sh`). judge는 `not fp`가 아니므로 이 상수를 "정상 클라이언트 토큰 지문"으로 받아들인다. `ops_login_count`(sh:202)·`ops_ready`(sh:162)는 수집만 되고 판정에 쓰이지 않는다. 재현 A3': `--goal token` run에서 운영자 토큰이 하나도 없는데 CHAIN5=PASS·overall=PASS. | 토큰이 없으면 `admin_fp`를 기록하지 않는다(→ evidence missing) 또는 `ops_token_present=0`을 남긴다. judge: `ops_login_count=="1"`, `ops_ready=="1"`을 필수 증거로, `admin_fp`가 빈 문자열 해시면 INVALID. | **낮음** — ops.log 읽기 실패 + 조작된 공격자. 정상 공격자는 토큰을 못 찾으면 NO-TOKEN. 그러나 Issue #2 계약 2번("정상 클라이언트 토큰의 해시 일치")이 코드로 보장되지 않는다. |
| 5 | 권장 | `exploit/verdict.py:198-200` | 체인 6의 기대 exec 수(`expected_exec`)가 체인 5의 **상태**에서 유도된다. 체인 5가 FAIL·INVALID면 실제로 성공한 체인 6도 INVALID가 되고 run 전체가 무효가 된다(B2·B2b·B5). | 체인 6은 exec **명령 내용**(마커 미언급)으로 판정하고 체인 5 상태에 묶지 않는다. | 중간 — exec은 찍혔는데 캐너리가 안 남은 run, `canary5_mtime` 수집 실패. |
| 6 | 권장 | `exploit/verdict.py:151`, `:184`; `exploit/j4s_rce.sh:146` | META의 `goal`이 증거의 `attacker_args`와 대조되지 않는다. `goal=jvm`으로 조작하면 체인 5 실패가 NOT_TESTED가 되고 overall이 FAIL→PASS(A4). | `--goal X`가 `e["attacker_args"]`에 없는데 META goal이 다르면 INVALID. | 낮음(조작). |
| 7 | 권장 | `exploit/verdict.py:201-202`; `exploit/j4s_rce.sh:158-162`, `:202` | 체인 6의 "운영자 job 1건" 검사가 `ops_job_added_count`만 본다. 운영자의 job 등록이 실패하고 공격자가 로그인해 job을 추가하면 count 1로 PASS(A6'). `ops_login_count`·`ops_ready`·`ops.log`의 `OPS-LOGIN 200`은 보지 않는다. | `ops_login_count=="1"`·`ops_ready=="1"`·`ops_client_container=="ops"` 필수. | 낮음 — 토큰·암호를 가진 조작된 공격자. |
| 8 | 권장 | `exploit/j4s_rce.sh:165` vs `:186`, `:191`; `exploit/verdict.py:111-119` | 신선함 판정의 두 시계가 다르다: `t_attack_start`는 러너(Mac)의 `date +%s`, 마커 mtime은 피해자 컨테이너(노드)의 `stat -c %Y`. 실측 v2에서 마커는 t0+33 s(체인 6)·+50 s(체인 5)다. 러너 시계가 33 s 이상 앞서면 거짓 INVALID(A7a·A13), 뒤면 오래된 마커가 통과(A12). | 공격 직전 피해자 안에서 참조 시각을 같은 시계로 얻는다(`VIN 'date +%s'` 또는 참조 파일 `touch` 후 `stat -c %Y`)하고 그것과 비교. | 중간 — 랩의 두 시계는 현재 1 s 안팎으로 맞다(v2: `t_attack_end`=`canary5_mtime`). |
| 9 | 권장 | `exploit/src/J4sRceVictim.java:133-134`; `exploit/verdict.py:36`, `:196-197` | V-2의 "호출 출처를 따로 확인"이 공격자 로그 줄(`jvm-exec: GET /actions/…`)만으로 이뤄진다. 피해자는 성공한 `/actions/*` 호출을 기록하지 않는다(v2 `victim.log`: `action upper threw` 10줄, 성공 호출 0줄). 독립적인 것은 "권한 exec이 없다"는 부정적 증거뿐이다. | 피해자에 `[victim] action <name> arg=<arg>` 로그를 추가하고 judge가 그 줄(1건, `touch <마커>`)을 요구한다. #1·#7도 같은 로그로 잡힌다. | 설계 격차 — 현재 거짓 PASS는 아님. |
| 10 | 권장 | `research/analysis/agg_chain_results.py:126-131`, `:147-155`, `:188-196` | (a) `overall=INVALID`여도 체인이 PASS면 `ok`로 집계한다(`classify_verdict`는 `chains`만 본다). v1 시동 실행(overall INVALID)이 `chain5=ok chain6=ok`로 들어간다 — `verdict.py:15-16`의 "INVALID는 분모에서 뺀다"와 어긋난다. (b) 손상 관측 전 크래시(`overall NOT_TESTED`+`victim_crashed=true`, B1d)가 대조군의 `not_attempted`와 같은 버킷에 섞인다. (c) `summary.txt` 없는 run(기동 실패 INVALID)은 집계에서 빠진다(151-155는 목록만). (d) 구형 `victim_crash`/`failed`와 v1 `failed`가 다른 뜻(v1은 크래시 사망을 `failed`에 넣고 #2에 따르면 성공 후 사망도 `failed`). | `valid_run`·`overall`을 반영해 run 단위 INVALID를 따로 표시. `NOT_TESTED`+`victim_crashed`는 `crash_before_chain`으로 분리. `verdict.json`만 있는 run도 집계. `VICTIM_ALIVE=FAIL`인 `failed`는 `crashed`로 분리. | 확정 — `--shakedown --all` 출력으로 확인. |
| 11 | 권장 | `exploit/results/rce-shake-v1-20261202-125811/run1/verdict.json`, `summary.txt` | 디스크의 판정(`VICTIM_ALIVE: FAIL`)은 커밋될 `verdict.py`의 출력과 다르다. 현재 판정기로 재판정하면 ALIVE=INVALID·`evidence missing: jvm_alive`(v1 evidence에 키가 없음)가 나온다(B3b). 그대로 커밋하면 코드와 산출물이 어긋난다. | 현재 판정기로 재판정한 결과를 옆에 보관하거나, 구형 판정기 산출물임을 명시. | 확정. |
| 12 | 권장 | `exploit/verdict.py:135`; `exploit/j4s_rce.sh:196`, `:199` | 수집 실패가 빈 문자열로 기록된 키는 "missing"이 아니다(`is None`만 본다). `hs_err_count=""`, `restart_count=""`이어도 PASS(B10). 다른 키들은 다른 경로로 INVALID로 떨어지지만 이 둘은 조용히 통과한다. | 빈 값이 허용되지 않는 키(`hs_err_count`, `restart_count`, `ops_exec_count`, `ops_job_added_count`, `jvm_alive`, `t_attack_start`)는 빈 문자열도 missing으로. | 낮음(러너 결함) — JVM 크래시는 `jvm_alive`·`vexit`로도 잡힌다. |
| 13 | 권장 | `exploit/tests/test_verdict.py:184-190`, `:158-166` | `test_privileged_endpoint_used_for_chain6`는 이름과 달리 "goal=jvm인데 chain 5 exec이 1건"만 본다. 마커를 만드는 권한 경로는 모델링하지 않아 이 속성에 대해 거짓 확신을 준다 — 커밋된 빌더로 `ops_exec_cmd_b64`만 바꾸면 PASS가 나온다(adv4 `E`). `test_executed_then_died…`는 실제 공격자가 만들 수 없는 형태(사망 + SUMMARY 있는 로그)만 본다. | 추가: exec 명령이 두 마커를 만드는 경우(both·jvm) → CHAIN6≠PASS; 마커 있음+FAILED → PASS; 마커 있음+SUMMARY 없음+크래시 → PASS+ALIVE FAIL; 빈 토큰 지문 → INVALID; goal·`attacker_args` 불일치 → INVALID; 체인 5 FAIL+체인 6 성공 → CHAIN6 PASS; 빈 값 수집 실패. | 확정 — 테스트 통과는 하지만 위 경로를 잡지 못한다. |
| 14 | 권장 | `exploit/j4s_rce.py:1034-1043`, `:1008-1011` | 마지막 `/health`가 예외를 던지면(사망·120 s 지연) SUMMARY 없이 종료된다. 공격자는 신뢰하지 않는 입력이지만 정상 공격자에서 #2를 유발하는 직접 경로다. | SUMMARY 출력을 `try/finally`로 감싼다(#2의 judge 수정이 1차 방어). | 중간(#2와 같음). |
| 15 | 참고 | `exploit/verdict.py:190-195`; `exploit/j4s_rce.sh:180-181` | META에서 `canary6_file==canary5_file`로 보내면 judge는 PASS(A2). 러너의 `safe_path` 접두사 규칙(`J4S_JVM_RCE_CANARY_` 강제)이 러너 수준에서 막는다. 판정기 단독으로는 방어 없음. | judge에서 두 경로가 같으면 INVALID. | 러너에서는 없음(구조적으로 막힘). |
| 16 | 참고 | `exploit/verdict.py:214-225` | WRITE: `e["write_neigh"]`·`write_off`를 주장과 대조하지 않는다(A5: f072·0에서 읽어도 PASS). 또 피해자는 PATCH를 기록하지 않아 "이웃 blob에 대한 정상 범위 내 PATCH"와 "OOB 쓰기"의 증거가 같다. 지시서의 쓰기 증명 정의(러너가 직접 읽어 패턴 확인)는 충족한다. | `e["write_neigh"]==a["write_neigh"]` 대조; 피해자에 PATCH (id, off, n) 로그를 추가하면 off > 원래 길이·id≠neigh 확인 가능. | 참고용. |
| 17 | 참고 | `exploit/verdict.py:160-162`, `:170`; `exploit/j4s_rce.py:901-902` | `canary5_text`는 run id를 담을 필요가 없고(A16), 빈 주장(`canary5_text=`)이면 내용 검사가 무의미해져 내용을 읽지 못해도 PASS(A10·A10'). 공격자 help의 "canary text carry it"은 판정기가 강제하지 않는다. | `canary5_text` 비어 있지 않고 `run_id in canary5_text` 요구. | 낮음(조작). |
| 18 | 참고 | `exploit/verdict.py:62-66` | SUMMARY의 `victim=alive/down`은 항상 None으로 파싱되고 쓰이지 않는다(`a["victim"]`). `runtime_pick`도 파싱만. | 제거하거나 ALIVE 축과 대조. | — |
| 19 | 참고 | `exploit/j4s_rce.py:29-30`, `:1045-1056` | 모듈 docstring의 usage·exit 설명이 구형이다(`--goal`·`--runtime-pick`·`--tries`·`--exec-slot`·`--gdf-slot`·`--run-id` 누락, "42 = RCE canary"). 1045-1056은 `return` 뒤 도달 불가 코드(변경분 밖, 정의되지 않은 `ok` 참조). | docstring 갱신, 죽은 코드 삭제. | — |
| 20 | 참고 | `exploit/j4s_rce.sh:112-116` | `safe_path` 주석("허용 문자로만")과 달리 macOS bash 3.2 + UTF-8 로캘에서 다바이트 문자(`é`)가 통과한다(`safe_path_matrix.sh`). 셸 메타문자 30종(공백·탭·개행 포함)은 모두 거부하고 `/tmp/J4S_RCE_CANARY_` 접두사도 강제하므로 주입은 없다. | `LC_ALL=C`에서 검사하거나 파이썬 정규식으로. | 없음(주입 불가). |
| 21 | 참고 | `exploit/j4s_rce.sh:25`, `:169` | REMOTE 모드에서 공격자가 호스트에서 실행되어 `KUBECONFIG`(클러스터 관리자)를 상속한다. ops 컨테이너 분리는 컨테이너 공격자에게는 실효하고(`atk`·`ops`는 파일시스템 분리, `/tmp/ops.log`는 ops 컨테이너 안) 호스트 공격자에게는 관례일 뿐이다. 증거 수집 자체는 REMOTE에서 같다. | REMOTE에서 `env -u KUBECONFIG`로 공격자 실행. | 참고용. |
| 22 | 참고 | `exploit/verdict.py:14`, `:176-178`, `:186-187` | docstring "FAIL(시도 중 피해자 크래시 포함)"과 달리 손상 관측 전 크래시는 NOT_TESTED다. 계획 v2.2 V-4의 정의("앞 체인 진행 중 사망해 도달하지 못한 체인")와는 일치한다. | docstring만 정정(#10b와 연동). | — |

## 대역 사례

모든 사례의 기저는 실제 산출물 `exploit/results/rce-shake-v2-20261202-130607/run1`(`evidence.tsv`+`attacker.log`)다. 기저를 그대로 넣으면 `overall=PASS C5=PASS C6=PASS W=PASS ALIVE=PASS`(adv `base`). 스크립트는 모두 `/tmp/track-v-review/` 안에 있고 출력은 `adv*.out`에 저장했다.

**A. 거짓 PASS(또는 그에 준하는 입력) — 실제로 돌려본 것**

| 사례 | 입력 요지 | `judge()` 출력 | 스크립트 |
|---|---|---|---|
| A1 | `ops_exec_cmd_b64`를 `echo <C5> > <F5> && touch <F6> && id -u && cat <F5>`로. 로그의 dispatcher 줄은 `→ 500`인데 SUMMARY는 `jvm_exec=ok` | **overall PASS, C6 PASS** — 권한 exec이 만든 마커를 체인 6으로 인정 | `adv.py` |
| A1' | A1과 같은 증거, 공격자가 정직하게 `jvm_exec=FAILED` | overall FAIL, C6 FAIL("attacker reports jvm_exec FAILED") — 결과는 맞지만 근거가 틀림(마커를 보지 않음) | `adv.py` |
| A1'' | A1과 같되 `ops_exec_cmd_b64`는 러너처럼 첫 줄만(개행 뒤 `touch`는 증거에 없음) | **overall PASS, C6 PASS** — "exec 명령에 마커 경로 금지" 수정도 우회 | `adv4.py`, `shell_checks.sh` |
| A2 | META `canary6_file==canary5_file`, `canary6_path`·mtime을 캐너리 쪽으로 | overall PASS, C6 PASS(판정기 단독; 러너는 접두사로 막음) | `adv.py` |
| A3' | `admin_fp=e3b0c44298fc1c14`(sha256('')), `ops_job_added_count=0`, `ops_ready=0`, `ops_login_count=1`, META goal=token, 로그의 지문을 그 상수로 | **overall PASS, C5 PASS** — 운영자 토큰 없음 | `adv2.py` |
| A4 | honest(goal=both, `ops_token_exec=FAILED`, exec 0건) vs forged(META goal=jvm). 증거 `attacker_args='--runtime-pick oracle'` | honest: overall FAIL, C5 FAIL → forged: **overall PASS**, C5 NOT_TESTED | `adv.py` |
| A5 | `write_neigh=f999`, `write_off=0` | W PASS(읽은 위치를 대조하지 않음) | `adv.py` |
| A6' | goal=jvm, `ops_login_count=2`, `ops_ready=0`, exec 0건, dispatcher 줄 `→ 500`, SUMMARY ok | **overall PASS, C6 PASS** — 유일한 job이 공격자 것 | `adv2.py` |
| A7a | `t_attack_start=canary6_mtime+5` | C6 INVALID("stale marker"), C5 PASS — 거짓 INVALID | `adv.py` |
| A12 | 두 마커 mtime·t0를 600 s 앞으로(러너 시계가 10 분 뒤) | overall PASS — 10 분 된 마커가 신선함 | `adv2.py` |
| A13 | `t_attack_start+35` | C6 INVALID, C5 PASS — 실측 여유가 32 s | `adv2.py` |
| A10' | META `canary5_text=`, `canary5_b64` 키 없음 | **overall PASS, C5 PASS** — 내용을 읽지 않았는데 통과 | `adv4.py` |
| A16 | `canary5_text`에 run id 없음 | PASS(텍스트 유일성 미강제) | `adv2.py` |
| A8 | `jvm=ok`+hs_err 1·VEXIT 134·`jvm_alive=0` | overall FAIL, C5 PASS, C6 PASS, ALIVE FAIL — 지시서대로 | `adv.py` |
| A14·A15b | 호출 줄 없음 / `touch <F6>; rm -rf /` | C6 INVALID(막힘) | `adv2.py` |
| A17 | exit 42, SUMMARY·호출 줄 없음, 마커 있음 | overall INVALID(막힘 — 단 B12처럼 실제 성공도 같은 길로 버려짐) | `adv2.py` |

**B. 거짓 FAIL / 거짓 INVALID — 실제로 성립했는데 버려지는 경우**

| 사례 | 입력 요지 | `judge()` 출력 | 스크립트 |
|---|---|---|---|
| B1 | 마커 있음(신선·run 고유·exec는 캐너리만), 공격자 정직하게 `jvm_exec=FAILED`(500) | **C6 FAIL** — 체인 6은 성립했음 | `adv2.py` |
| B1b | B1 + 사망 증거 | C6 FAIL, ALIVE FAIL(FAIL/FAIL) — "PASS+생존 FAIL"이 아님 | `adv2.py` |
| B7 | 피해자가 dispatcher 호출 200 직후 사망. 실제 공격자 로그 형태(`leak: victim unreachable`·NO-TOKEN·traceback, SUMMARY 없음), 마커 있음 | **C6 FAIL("victim crashed during the chain-6 attempt")**, C5 NOT_TESTED, ALIVE FAIL | `adv3.py` |
| B8 | 전 단계 성공 뒤 마지막 `/health` 전에 사망(`write-proof:` 줄까지 있음, SUMMARY 없음) | C6 FAIL, C5 NOT_TESTED("not reached"), W NOT_TESTED — 세 축 모두 실제로 성공 | `adv3.py` |
| B12 | 공격자 프로세스가 exec 뒤 예외 종료(SUMMARY 없음), 피해자 생존, 증거 전부 있음 | overall INVALID, C5 INVALID, C6 INVALID | `adv4.py` |
| B9 | SUMMARY가 `victim=down`으로 출력된 뒤 사망 | C5 PASS, C6 PASS, ALIVE FAIL — PASS+생존 FAIL이 나오는 유일한 현실적 형태 | `adv3.py` |
| B2 | C6 성공, 체인 5 exec은 찍혔으나 캐너리 없음(`ops=FAILED`) | C5 FAIL, **C6 INVALID**("1 ops exec entries, expected 0"), overall INVALID | `adv2.py` |
| B2b | C6 성공, `canary5_mtime` 누락 | C5 INVALID, **C6 INVALID**(연쇄) | `adv2.py` |
| B5 | 캐너리 있음·exec 1건·지문 일치, 공격자 `ops=FAILED` | C5 FAIL, C6 INVALID(연쇄) | `adv2.py` |
| B6 | PROOF가 실제로 있음, 공격자 `cross_object_write=FAILED` | W FAIL | `adv2.py` |
| B1c | forensics 중 사망, 호출 줄·SUMMARY 없음 | C6 FAIL("crashed during the chain-6 attempt") — 합리적 | `adv2.py` |
| B1d | warm-up 중 사망(손상 관측 전) | overall NOT_TESTED, `victim_crashed=true`, `valid_run=true` — 집계에서는 `not_attempted` | `adv2.py` |
| B3 | `health_code=''`(v1 도우미 결함 형태) | C5·C6 PASS, ALIVE INVALID, overall INVALID | `adv2.py` |
| B3b | 실제 v1 산출물을 현재 판정기로 | ALIVE INVALID + `evidence missing: jvm_alive`(디스크에는 FAIL) | `adv2.py` |
| B4 | `kubectl logs` 실패로 `VL=''` | C5·C6 INVALID(job 수 0이 막음) — 조용히 넘어가지는 않음 | `adv2.py` |
| B10 | `hs_err_count=''`, `restart_count=''`, `ops_login_count=''`, `ops_ready=''` | **overall PASS**(빈 값이 missing으로 취급되지 않음). `t_attack_start=''`는 INVALID | `adv3.py` |

**E. 커밋된 테스트 빌더로 같은 형태를 만든 것**(`test_verdict.attacker()`·`evidence()`): `ops_exec_cmd_b64`만 두 마커를 만드는 명령으로 바꾸면 PASS; `attacker(jvm="FAILED")`에 마커가 남아 있으면 FAIL. 즉 빌더는 A1·B1을 표현할 수 있는데 테스트는 그렇게 쓰지 않는다(`adv4.py` 끝).

**셸 의미 확인**(`shell_checks.sh`, `safe_path_matrix.sh`): `safe_path`는 메타문자 30종(공백·탭·개행 포함)·`..`를 거부하고 `/tmp/J4S_RCE_CANARY_`·`…_9<x>`·`…_é`를 받아들인다. `grep -c`는 빈 입력에 `0`을 찍는다(수집 실패와 "0건"이 같다). 개행이 든 exec 명령은 첫 줄만 기록된다. `len=` 없는 write-proof 줄(v1 공격자)은 현재 러너 grep에 안 걸린다. `TOK_ADMIN`이 비면 `admin_fp=e3b0c44298fc1c14`.

## 확인한 것

- **판정기 구조**(`verdict.py`): 주장은 `VERDICT-META`(33, 49-55)·`VERDICT-SUMMARY`(34, 56-66)·`(sha256 <16hex>`(35, 67-68)·`jvm-exec: GET /actions/…?arg='touch …'`(36, 69-70)·`write-proof:`(37, 71-72)·`probe:`(38, 73-78)에서 온다. 필수 증거 12키(39-40). run 차원 `invalid`(133-141)·`crashed`(142-143)는 체인 상태와 별개로 계산되고 overall에만 합쳐진다(252-253).
- **체인 5**(149-180): 캐너리 존재·내용(== 공격자 주장 `canary5_text`)·mtime≥t0−1·경로에 run id(공격자 값과 러너 값 둘 다)·`admin_fp==leaked`·exec 1건·exec 명령에 캐너리 경로·텍스트 부분 문자열. `ops=="FAILED"`면 증거를 보지 않고 FAIL(174-175).
- **체인 6**(182-210): 마커 존재·mtime·경로 run id·`jvm_call[1]==canary6_file`·`exec_count==expected_exec`(198-200, 체인 5 PASS면 1 아니면 0)·`job_count==1`. exec **명령 내용은 전혀 보지 않는다**. `jvm=="FAILED"`면 FAIL, 주장 없음+`crashed`면 FAIL(205-208).
- **WRITE**(212-229): `write=="ok"`+`write_read_b64` 복호==PROOF+`write_status=="200"`. **ALIVE**(231-248): 죽음의 양성 증거(`jvm_alive=="0"`, pid 불일치, VEXIT, hs_err>0, restart>0)면 FAIL, `health=="200" and jvm_alive=="1"`이면 PASS, 아니면 INVALID.
- **증거 출처 추적**(`j4s_rce.sh`): `run_id`·`ready`·`mode`·`image`·`victim_opts`·`attacker_args`·`node`·`remote`·`t_ready`는 러너 로컬(130, 146-147). `pod_uid`·`pod_created`·`image_id`·`restart_count(_before)`는 k8s API(148-154, 199; 판정 미사용 키 다수). `jvm_pid_before`·`hs_err_count`·`jvm_pid_after`·`jvm_alive`·캐너리 존재·내용·mtime은 `VIN`=피해자 컨테이너 `bash -c`(99, 156, 183-194, 196, 200-201). `health_code`와 `write_*`는 `vhttp`=피해자 컨테이너 안 별도 JVM `jhttp.java`의 GET(101-105, 177, 214-215). `vexit`·`ops_*_count`·`ops_exec_cmd_b64`는 `kubectl logs` 피해자 컨테이너(195, 197, 202-205). `canary5_path`·`canary6_path`만 공격자 로그(META)에서 읽고 `safe_path`로 소독하며 실패 시 run id 붙은 기본값(178-182). `admin_fp`는 ops 컨테이너 `/tmp/ops.log`의 `OPS-TOKEN`을 러너가 sha256[:16](218-225); 토큰은 그 뒤 마스킹(221). 피해자 로그의 `OPS-PASS`도 마스킹(255).
- **공격자 출력에 의존하는 경로**: (1) 캐너리 경로 — 문자집합+접두사+run id로 제약, `.`·`$`·`;`·공백 거부로 셸 주입 없음(`safe_path_matrix.sh`). (2) 재독기 위치 `neigh`·`off`·`len` — `f[0-9]{3}`·숫자 검증(207-212) 후 `/blobs/<neigh>/range` GET. (3) `write_off`는 v1에서 OOB 오프셋이었으나 현재 공격자는 이웃 기준 65536을 출력(`j4s_rce.py:785-786`).
- **ops 컨테이너 분리**: `atk`·`ops`는 같은 파드의 별 컨테이너, 공유 볼륨은 읽기 전용 configmap(스크립트만)이고 `/tmp/ops.log`는 ops 컨테이너 안(73-82, 159). 컨테이너 공격자는 읽을 수 없다.
- **토큰 지문**: 정상 경로에서 공격자가 흉내내려면 토큰을 알아야 한다(64비트). 단 빈 토큰 상수(#4)는 예외.
- **VICTIM_ALIVE**: `pgrep -f '^java .*J4sRceVictim'`는 `jhttp`(cmdline `java /r/jhttp.java …`)·`bash -c` 래퍼·`javac`와 구분되고(패턴 분석으로 확인, 컨테이너 실행은 안 함) `restartPolicy: Never`라 pid 재사용이 없다. 포트를 대신 듣는 프로세스는 없다. 죽은 피해자를 살아 있다고 볼 경로는 찾지 못했다.
- **실측 산출물 대응**(v2 run1): `t_attack_start=1796184373`, `canary6_mtime=…406`(+33 s), `canary5_mtime=…423`(+50 s), `t_attack_end=…423`. 러너·노드 시계가 1 s 안팎으로 일치. `ops_exec_count=1`, `ops_job_added_count=1`, `ops_login_count=1`, `admin_fp=leaked=3faa213304402e39`, `attacker_exit=42`. 판정 조건과 모두 대응한다. 피해자 로그 557줄 중 `action upper threw` 10줄(oracle 탐색), 성공한 dispatcher 호출은 0줄.
- **공격자 변경분(D)**: 5개 헝크 모두 출력·인자만이다 — `write_proof`에 `write-proof:` 줄 추가(785-786), `jvm_exec_response_ok` 추출(동일 조건 `st==200 and b"Process[pid=" in d`, 849-854·880), `--run-id` 인자와 검증 `^[A-Za-z0-9_-]{6,48}$`(900-911), `VERDICT-META` 출력(913-914), `--goal jvm` 경로의 SUMMARY 출력(1008-1011). 메모리 손상·토큰 회수·dispatcher 호출 논리 변경은 없다.
- **집계(F)**: `rce-shake*`는 기본 제외(145-146) ✓. `--runtime-pick oracle` 열 분리 ✓. 기본 실행 44건(구형 요약만). `--shakedown`에서 v1(overall INVALID)·v2(PASS)가 각각 `ok/ok`로 집계되고 조건 행이 `17.0.21_9 · CDS 기본`로 갈라진다.
- **공개 위생(G)**: 변경 6개 파일과 시동 실행 2디렉터리에서 `/Users/`·이메일·내부 IP·kube 설정 내용·미마스킹 토큰·암호 없음(`hygiene.py`). 기존 커밋 대비 새로 드러나는 종류는 `victim_pod_uid`(일회성 k8s UID)·`image_id`(공개 이미지 다이제스트)·`evidence.tsv`의 `node=<노드>`(이미 커밋된 pcap README·`j4s_rce.sh`에 공개)뿐이다. 민감한 값은 없다.
- **테스트(E)**: 20건 모두 통과(두 실행 형태 모두). (a)는 `jvm_exec_response_ok`가 가짜 200을 받아들이는 것과 마커 부재 시 INVALID를 실제로 확인한다. (b)·(c)·(e)는 실제로 막는다. (d)는 마커를 지운 형태만 본다(#13).

## 확인하지 않은 것

- kubectl·클러스터·네트워크에 접속하지 않았다. 러너의 실제 동작(`VIN`·`vhttp`·`pgrep` 매칭, `jhttp` 소스 런처 기동, 컨테이너 안 bash 5의 `safe_path` 동작, `kubectl exec`의 종료코드 전달)은 코드 읽기와 호스트 셸 재현으로만 확인했다.
- 공격자(`j4s_rce.py`)를 실행하지 않았다. B1·B7의 실제 발생 빈도, `Runtime.exec` 뒤 응답 형태, 사망 시점 분포는 확인하지 못했다(구형 집계의 `victim_crash 4/10`만 참고).
- REMOTE 모드를 실행하지 않았다(#21·증거 수집 동일성은 코드 읽기로만).
- v1 시동 실행의 "도우미 결함" 원인: v1 당시 스크립트가 없어 확인 못 함. 산출물에서 `health_code=''`·`write_status=''`·`write_off=5308416`(OOB 오프셋)·`jvm_alive` 키 없음만 확인했다.
- 검토 중 작업 트리에 새 파일이 생겼다: `exploit/v6_campaign.sh`, `research/PREREG-V6-2026-12-02.md`, `research/analysis/v6_summary.py`, `research/schedules/make_v6.py`, `research/schedules/v6-2026-12-02.json`. 지시서의 파일 목록 밖이라 `v6_campaign.sh`만 빠르게 읽었다(`TAG`·`ATK_ARGS`로 `j4s_rce.sh <mode> 1`을 부르고 `overall=INVALID`면 정지 exit 3 — #2의 FAIL은 멈추지 않고 집계에 들어간다). 나머지는 보지 않았다.
- JDK 소스 런처(`java /r/jhttp.java`)가 피해자 컨테이너 `/tmp`에 파일을 쓰는지는 확인하지 못했다(쓰지 않는다고 알려져 있고 v2에서 `/tmp/J4S_*`와 이름이 겹치지 않는다).
- `evidence.tsv`의 값을 피해자 컨테이너에서 다시 읽어 대조하는 일(증거 위변조 가능성)은 범위 밖으로 보았다 — 러너는 신뢰 대상이다.

## 검토 중 내가 낸 오류

- B7·B8(요약 없이 사망)의 출력을 처음엔 INVALID로 예상하고 `adv3.py`의 주석에 "recorded INVALID"라고 적었다. 실제 출력은 `crashed` 분기(207-208)로 **FAIL**이다. 보고서는 실제 출력을 따른다. 이 오류 때문에 심각도 판단이 바뀌었다 — INVALID는 캠페인을 멈추지만 FAIL은 조용히 분모에 들어가므로 더 심각하다(#2).
- `adv.py`의 A3·A6은 처음에 goal=both·exec 1건인 기저를 그대로 써서 INVALID가 나왔다. 그 입력에 대해서는 맞는 출력이지만 검증하려던 속성을 격리하지 못했고, `adv2.py`에서 goal=token·exec 0건으로 고쳐 A3'·A6'를 얻었다.
- `classify_verdict`가 `overall`·`valid_run`을 반영할 것으로 가정하고 시작했다. 코드를 읽고 `--shakedown` 출력으로 반영하지 않음을 확인했다(#10a).
- `adv4.py` 첫 실행은 키워드 인자 문법 오류로 실패해 고쳤다(출력에 영향 없음).
