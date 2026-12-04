> **등록본 (2026-12-05)** — 트랙 V 3차(확인) 독립 검토 (12/03 — APPROVE WITH FIXES 13건). 검토자가 직접 쓴 보고서 원문을 마스킹만 하여 옮겼다(홈 경로·사설 주소·노드·클러스터 이름). 항목별 반영·닫힘 상태는 `research/reviews/` 의 감사 기록이 기준이다. 원문에 적힌 `/tmp/…` 은 당시 작업 PC 의 스크래치다.

# 트랙 V 3차(확인) 독립 검토 보고 — 2026-12-03

- **대상:** `<저장소>` `main`, HEAD `d606850` 위의 커밋되지 않은 작업 트리 270파일. 지시서 `/tmp/plan-v22-scripts/review-brief-track-v-round3.md`.
- **검토자:** 1·2차 검토자의 컨텍스트가 없는 별도 에이전트(읽기 전용). 스크래치는 `/tmp/track-v-review3/`만. kubectl·클러스터·네트워크·공격자는 쓰지 않았고, 구동 스크립트는 스텁 `kubectl`·스텁 러너를 둔 스크래치 안에서만 실행했다(실제 kubectl이 있는 `/opt/homebrew/bin`·`/usr/local/bin`을 PATH에서 빼고, 거부용 가드 stub도 앞세움 — 가드는 한 번도 불리지 않았다).
- **실행한 것:** `python3 -B exploit/tests/test_verdict.py`(53건 OK, 2회), `bash -n` 두 스크립트 각각 OK, 집계 2종(HEAD 판도 `/tmp`에서), 실측 산출물 전부 재판정(`attacker.log` 70개 = 시동 26 + 11/24~25 44), 2차 검토자의 재현 스크립트 4종 재실행, 구동 스크립트 스텁 시나리오 33종(내 것) + 구현자 `run_tests3.sh`의 경로만 바꾼 복사본, 진단 `victim.log` 파싱, 피해자 9개 메서드 동일성, 270파일 위생 스캔.

## 1. 판정

**APPROVE WITH FIXES** — 2차 14건은 13건 닫힘·1건 부분(#8)이고, 2차 보고서 밖 변경 중 구동 스크립트(실제 스크립트로 33 시나리오)·실측 재판정(시동 26 run 가운데 하네스 실패는 진단 run 1개뿐, 정상 run의 오분류 0)·새 체인 5 FAIL 규칙과 WRITE 조건(실측값·경계값)은 사전등록과 맞다. **그러나 이대로 커밋·시동하면 안 된다.** (1) 2차 보고서 밖에서 새로 들어간 "probe 뒤 절단은 피해자 증거로 판정" 규칙에 쓰기 축 오보고(확정)와 거짓 FAIL·거짓 HOLD(조건부) 경로가 있고(MUST-FIX 1), (2) 커밋 뒤에는 본문을 고칠 수 없는 사전등록에 산출물과 맞지 않는 수치·서술이 있다("취약 13 run"→10, "디옵트 4개"→9개, C2 `handleBlob` 타임라인, "네 축 모두 INVALID", 재시도 횟수 문구). 둘 다 수 줄 수정이고 측정기(러너·피해자·공격자)는 손대지 않아도 된다. MUST-FIX 1을 아래 (a) 방식으로 고치면 오프라인 테스트 53건으로 확인할 수 있어 재검토가 필요 없다. (b) 러너 게이트를 택하면 시동 1회가 필요하다.

실측 산출물 26개를 현재 판정기로 재판정한 결과: 유효 18(취약 10 PASS = v5 3·v6 3·v7 4, 대조 8 NOT_TESTED), INVALID 7(v1·v2·v3 취약 2·v4 취약 3 — 구형 증거 형식이라 기대값), 하네스 실패 플래그는 **진단 run만**. 디스크의 `verdict-rejudged.json` 16개는 현재 판정기 출력과 모두 같다.

## 2. 2차 14건 닫힘표

| # | 2차 심각도 | 닫힘 | 근거 |
|---|---|---|---|
| 1 | MUST-FIX | 닫힘 | `exploit/v6_campaign.sh:86` `img="${img##*@}"`, `research/analysis/v6_summary.py:119` `split("@")[-1]`. 실측: 시동 26개 `evidence.tsv`의 `image_id`를 같은 규칙으로 정규화해 스케줄 digest와 비교 → 26/26 일치. 스텁: `digest_stop5` → exit 5 `image digest sha256:deadbeef != schedule sha256:acf4…`, `emptyimg_stop5` → exit 5 `image digest <none>`, 90 항목 정상 완료(원장 91줄·16열). 2차 `campaign_checks.sh`의 (1)은 **옛 비교식을 옮겨 적은 것**이라 지금도 5/5 NOT EQUAL로 나온다 — 현재 코드와는 무관하다. |
| 2 | MUST-FIX | 닫힘 | `v6_summary.py:138-142`. 2차 검토자의 합성 트리 구성(7 PASS·사망 FAIL 1·INVALID+사망 1·하네스 1)을 내 스크래치에 재생성해 돌림 → `7/8 (88%) [0.53, 0.98]`(2차에는 8/9). |
| 3 | MUST-FIX | 닫힘 | `v6_campaign.sh:107-109`. 스텁 `ctrldead_stop4` → exit 4 `control breach — the victim died under patched`. 대조 조건에서 INVALID+사망(`ctrl_invdead_stop4`), 절단+사망(`ctrl_truncdead_stop4`)도 exit 4(대조 사망 블록이 INVALID 블록보다 앞). 사전등록 108행 "VICTIM_ALIVE PASS" 추가 확인. |
| 4 | 권장 | 닫힘 | `exploit/verdict.py:244-245`, `v6_campaign.sh:91`. 2차 `r2_cases3.py` N8 재실행 → `INVALID … valid_run=False`(플래그 `harness_failure=True`). 스텁 `nostart_then_ok`·`nostart_noverdict`(판정 파일도 없음) → 하네스로 재실행 뒤 9 valid. |
| 5 | 권장 | 닫힘 | `rce-shake-v7-c6b`·`v7-c6b-b`를 현재 판정기로 재판정 → `PASS C5=NOT_TESTED C6=PASS W=NOT_TESTED AL=PASS`. 2차 N10 재실행: `--goal jvm --runtime-pick build` 2건(2차에는 0건). |
| 6 | 권장 | 닫힘 | `verdict.py:344-350`(`exec_call`은 200만 "도달", 346행). 2차 N1·N1b 재실행 → `FAIL C5=FAIL`(2차에는 INVALID). 아래 대역 사례 B2·B3·B4·B6도 의도대로. |
| 7 | 권장 | 닫힘 | `verdict.py:427-432`. 2차 N3·N3b 재실행 → `W=INVALID`(2차에는 PASS). 아래 C: `off=65535`·`patch_off=5242879` → INVALID, `patch_off=5242880` → PASS, 실측값 `off=65536 patch_off=5308416` → PASS. |
| 8 | 참고 | **부분** | action·patch 줄은 `logSafe`(`exploit/src/J4sRceVictim.java:137·140·143·328`) — 아래 D. 남은 것: `decode id=`(235·245행)는 그대로인데, `verdict.py:36-38`의 "`decode` 줄만으로는 어느 판정도 PASS가 되지 않는다"가 WRITE 축에 대해 틀리다(아래 D·D1, 새 지적 5). 구현자 닫음 표의 "닫힘(decode 줄은 제외)"은 "부분"이어야 한다. |
| 9 | 참고 | 닫힘 | `exploit/results/README.md:20` "디옵티마이즈된 것은 C2 `patchBlob` nmethod". |
| 10 | 참고 | 닫힘 | `verdict.py:433·473`(`status == 200`), `exploit/j4s_rce.sh:275`(`→ 200$`). 실측 `summary.txt`: v7 6·6·47·1(v6는 수정 전이라 전부 0). 현재 판정기의 v6-token `patches_ok` = 1. |
| 11 | 참고 | 닫힘 | `exploit/tests/test_verdict.py:192-205` — 첫 `r`을 덮어쓰지 않고 검사한다. 53건 통과. |
| 12 | 참고 | 닫힘 | `v6_campaign.sh:105`(stop 3 "cannot read the verdict")가 `:106`(digest)보다 앞. 스텁 `unreadable_stop3` → exit 3. `attacker.log`도 없으면 하네스로 재실행(`unreadable_nolog`). |
| 13 | 참고 | 닫힘 | `research/analysis/agg_chain_results.py:120-135`. 증거 없는 합성 `rce-v6-patched-c6b-*` → "패치" 행 `harness 1`. |
| 14 | 참고 | 닫힘(문구) | 사전등록 98·107행 "유효 run n건 중", §1 32-39행에 계측기 문단. 단 그 문단에 사실 오류가 있다(새 지적 2). |

구현자의 닫음 표와 다른 곳: #8(닫힘 → 부분), #14(닫힘은 맞지만 추가 문단의 수치·서술이 로그와 다르다).

## 3. 새 지적 목록

MUST-FIX 기준: 이대로 V-6를 돌리면 거짓 PASS·거짓 FAIL 또는 잘못된 수치가 나올 수 있거나, 사전등록 규칙의 한 항목을 코드가 만족하지 않는다.

| # | 심각도 | 위치 | 요지 | 제안 | 실현 가능성 |
|---|---|---|---|---|---|
| 1 | **MUST-FIX** | `exploit/verdict.py:246-251`; `exploit/v6_campaign.sh:92`; `exploit/j4s_rce.sh:186-191`; 사전등록 91행·118행 | probe 결과 **뒤**에서 절단된 공격자 로그를 피해자 증거로 판정한다. **(가) 확정 오보고:** token run에서 `write-proof:` 줄이 전달되지 않으면 쓰기를 했어도 `W=NOT_TESTED`, 사유 "write proof not attempted"(A2) — 보고용 ④와 사유 분해가 틀린 숫자를 싣는다(`notes`에 흔적은 남는다). **(나) 거짓 FAIL·거짓 HOLD:** kubectl exec가 공격자 프로세스가 끝나기 전에 반환하면 러너는 10초 뒤 **공격 중인** 피해자에서 증거를 수집한다(`t_attack_end`는 exec 반환 시각이다). 그러면 캐너리·exec 줄이 아직 없어 `C5 FAIL`(유효 run, "통과 아님"으로 k/n에 들어감, A3b), exec 줄이 상태 코드까지만 전달되면 `INVALID` → exit 3 → HOLD(A3), 캐너리 검사와 로그 읽기 사이에 캐너리가 생기면 `INVALID`(A4), 체인 6도 같은 형태(A7), 대조 run은 시도 2·3이 관측되지 않았는데 유효 NOT_TESTED로 집계된다(A8). 거짓 PASS 경로는 없다(PASS는 마커·캐너리 파일을 요구한다). 발생 조건: 절단이 probe 줄 뒤(실측 26 run 중 0회 — 유일한 절단은 probe 앞)이고 kubectl이 조기 반환(진단 run은 출력이 멈춘 약 160초 뒤인 공격 시작 +195 s에 반환했으므로 해당 없음). 사전등록 §3 "공격 종료 10초 뒤부터 증거 수집"도 이 경우 지켜지지 않는다. | **(a) 권장:** 판정기에서 "종료 줄 없음 + 피해자 생존"을 모두 하네스 실패로. `judge()`의 생존 축 계산(276-298행) 뒤에 `a["started"] and not a["terminal"] and alive`이면 `invalid`에 사유를 더하고 `harness_failure=True`로 하는 분기(약 4줄)를 넣고, 250-251행의 notes는 사망 run에만 남긴다. 피해자가 죽었으면 지금처럼 증거로 판정한다. 사전등록 §4·§6 문구를 "출력 스트림 절단: 공격자 로그에 종료 줄이 없음(피해자 생존) → 재실행; 피해자 사망이면 피해자 증거로 판정"으로, `test_r2_4b`의 두 번째 단언(probe 뒤 절단 → PASS 기대)을 INVALID·재실행 기대로 고친다. 구동은 손대지 않아도 된다(92행: 플래그이고 `VICTIM_ALIVE`≠FAIL → 재실행). 러너·피해자·공격자 무변경이라 재시동이 필요 없다. 비용: probe 뒤 절단 + 생존 run은 증거가 성립했어도 버려지고 재실행된다 — 절단은 결과와 무관한 인프라 사건이라 측정값에 편향은 없고, 하네스 실패 건수와 항목당 3회 초과 시 exit 5만 늘어난다. **(b)** 러너가 exec 반환 뒤 atk 컨테이너의 `j4s_rce.py` 프로세스가 사라질 때까지 상한을 두고 기다린 뒤 10초 대기·수집(시동 1회 필요). | (가) 확정 — A2로 재현. (나) 논리 재현(A3·A3b·A4·A7·A8). 클러스터에서 kubectl이 조기 반환하는지는 **확인 못 함**. |
| 2 | 권장(커밋 전 필수 — 이후 본문 수정 금지) | 사전등록 20행·34-38행·49행·65행·87행·91행·118행; `exploit/results/README.md:24`; `HANDOFF.md:42`; 검토 기록 91-92행 | 로그·산출물과 맞지 않는 서술. ① "v5~v7 취약 13 run 크래시 0" → 취약(vuln 모드) run은 v5 3 + v6 3 + v7 4 = **10**(진단 포함 11; 사전등록 §0 표 자체가 3·3·4다). ② "첫 기록 PATCH에서 디옵티마이즈된 것은 JDK 메서드 4개뿐" → 39.019–39.020 s에 `made not entrant` **9개**(L17326-17345: `String::charAt`, `String::isLatin1`, `StringBuilder::append`, `AbstractStringBuilder::append`, `StringConcatHelper::prepend` ×3, `String::getBytes`, `StringConcatHelper::newString`; 전부 곧바로 tier-3로 재컴파일 = 디옵트), 39.040 s까지 넓히면 16개. 구현자가 든 4개는 그 일부. ③ `patchBlob`·`logPatch`를 인라인한 C2 `handleBlob`(id 1454)은 **25.951 s에 이미 `made not entrant`**(L16046; fill 마지막 `decode id=f139` 줄 바로 뒤 — 공격자 로그에서는 그 뒤가 groom DELETE다 — 이고 C2 `handle` 1629와 같은 밀리초)이며 첫 PATCH(39.020 s, L17347)보다 13초 앞선다. 그 뒤 `handleBlob`은 tier-3(id 1684, 36.642 s)로만 재컴파일됐고 거기서 `patchBlob`은 "callee is too large"(L16557), `logPatch`만 인라인. 즉 **첫 PATCH 시점에 C2 `handleBlob` 코드는 없었고**, 저장은 tier-3 `handleBlob` → tier-3 `patchBlob`(id 1182, 7.148 s, run 내내 not-entrant 없음)에서 실행됐다. "C2 코드의 차가운 로그 가지를 처음 타면 … 디옵티마이즈될 수 있다"는 진단 run에서 일어나지 않은 상황이고, 실제로 일어난 일(C2 nmethod가 저장 코드 복사본을 담은 채 공격 중에 디옵트)은 적혀 있지 않다. 결론 "저장은 컴파일된 코드"는 1182로 성립한다. ④ "kubectl exec 스트림이 공격 25.6 s에서 리셋" → `t_victim=25.6s`는 피해자 기동 후 시각(공격 시작 후 약 22 s)이고, `connection reset by peer` 오류 줄은 07:52:25 = `t_attack_end`(공격 시작 +195 s)에 찍혔다. 마커는 정상 run과 같은 +34 s. ⑤ 91행 "run 차원 무효(네 축 모두 INVALID)" → `judge()`는 축 상태를 두고 `overall`만 INVALID로 바꾼다(네 축 모두 INVALID는 `judge_no_evidence`만). 96행 "(축별 상태와 무관)"과 충돌. ⑥ 118행 "다시 실행(항목당 최대 3회, 3회째도 실패하면 중단)" → 코드는 시도 3회(최초 1 + 재실행 2, `for try in 1 2 3`). ⑦ 49행 "시나리오 11종" → 스텁 스크립트는 12종(+원장 확인 1회). ⑧ 65행 "run 1회 약 75초 → 1시간 55분±20분" → 시동 run 시작 시각 간격 94 s(체인 6·체인 5)~118 s(대조) → 90 run은 약 2시간 30~40분. ⑨ 87행 WRITE 조건에 코드가 요구하는 "패치 대상 ∈ 공격자 probe 보고의 손상 블롭"(`verdict.py:438-439`)이 없다. | 커밋 전 본문 수정. ③은 "C2 `handleBlob`(1454)이 25.951 s(fill 직후)에 디옵트되었고 저장은 tier-3 `patchBlob` nmethod(1182)에서 이루어졌다. 첫 PATCH 시각의 디옵트 9개는 모두 JDK 문자열 조합"으로. | 확정(로그·산출물로 재현) |
| 3 | 권장 | `research/analysis/v6_summary.py:105·138-142·167-170·175-181·197-203`; `agg_chain_results.py:156` | k/n은 맞지만 보고문이 틀리다. ① 168-170행 "등록 분량" 라벨이 뒤집힘: `x = done − n_per_cell`인데 `x > 0`을 "부족"으로 찍는다 → run 0개인 칸에 "10초과", 8/10인 칸에 "2초과". ② 105행이 `harness_failure` 플래그만 보고 생존을 보지 않는다: 절단+사망 run(`VICTIM_ALIVE` FAIL)을 "하네스 실패(…재실행됨)"로 보고하고 INVALID·사망 목록(한도 3)에서 뺀다. 구동은 그 run을 재실행하지 않고 `inv_dead`로 센다(스텁 `truncdead_invdead`: `INVALID with a dead victim — 1 of max 3`, 8 valid). 사전등록 118행 "INVALID·사망으로 본다"는 구동 쪽이 맞다. `agg`의 `classify_verdict`(156행)도 같은 버킷. ③ 142행 INVALID 열 = 하네스 재시도까지 포함(합성 트리: 열 3 = 하네스 2 + INVALID·사망 1) — 사전등록 96행은 둘을 구분한다. ④ 175-181행 사유 분해는 INVALID·하네스 run의 축 상태도 센다(표의 NOT_TESTED 0인데 분해에는 "NOT_TESTED …: 3"). ⑤ 178행: 러너 폴백 판정(`{"overall":"INVALID","reasons":["verdict.py failed"]}`, `chains` 없음)이 하나 있으면 `KeyError: 'chains'`로 종료(exit 1) — HOLD 상황에서 정확히 필요할 때 죽는다. ⑥ 사전등록 §5.3 "세 체인 축이 모두 `NOT_TESTED`인 run 수(기대 10)"를 출력하지 않는다(대조 칸의 NOT_TESTED 열로 우회만 가능). ⑦ 16행 `DIR` 정규식에 안 맞는 `rce-v6-*` 디렉터리를 경고 없이 건너뛴다. ⑧ 115행 LABEL-MISMATCH 메시지가 증거쪽 값 대신 `r["cell"]`을 찍어 "이름 vuln-c5, 증거 vuln-c5"처럼 나온다. | ① `"부족" if x < 0 else "초과"`. ② 하네스 정의를 구동 92행과 맞춘다: `(harness_failure 또는 attacker.log 없음) and VICTIM_ALIVE != "FAIL"`. ③ INVALID 열을 "INVALID n(+하네스 k)"로. ④ 유효 run만. ⑤ `(r["v"].get("chains") or {})`. ⑥ 대조 칸에 "세 축 NOT_TESTED n / 유효 n" 한 줄. ⑦·⑧ 경고 한 줄. | 확정(합성 트리 `summary_synth3.py` base·fallback·label 모드로 재현) |
| 4 | 권장 | `exploit/v6_campaign.sh:79`; `exploit/j4s_rce.sh:32·47·48`; `v6_summary.py:42`; `research/schedules/v6-2026-12-02.json`의 `victim_flags` | 구동은 `TAG`·`ATK_ARGS`만 넘기고 러너의 `EXTRA_JVM`·`REMOTE`·`NODE`를 상속받는다. 진단 run이 `EXTRA_JVM`로 PrintCompilation을 넣었듯 셸에 값이 남아 있으면 V-6 피해자가 등록과 다른 플래그·노드·원격 모드로 돈다. 증거에 `victim_opts`·`node`·`remote`가 남지만 아무것도 대조하지 않는다(집계는 완화 플래그 유무만 본다; 스케줄의 `victim_flags`는 생성기에만 있고 아무도 읽지 않는다). PrintCompilation이면 첫 run이 INVALID(exit 3)로 걸리지만 다른 플래그는 조용히 넘어간다 — §7 범위 밖 조건의 침범을 못 잡는다. | 구동: `env -u EXTRA_JVM -u REMOTE -u NODE TAG=… ATK_ARGS=… ./j4s_rce.sh`. 집계: `victim_opts == sched["victim_flags"][조건]`, `node`, `remote == "0"` 대조. | 논리 확정(코드). 실제 셸 환경에 값이 있는지는 **확인 못 함** |
| 5 | 권장 | `exploit/verdict.py:36-38`; `exploit/src/J4sRceVictim.java:235·245`; 검토 기록 81행 | 알려진 한계 서술 "`decode` 줄만으로는 어느 판정도 PASS가 되지 않는다"가 틀리다. `decode id=`는 이스케이프되지 않아 `PUT /blobs/x%0A[victim]%20patch%20id=f071%20off=5308416%20%E2%86%92%20200%0A`가 **정확한 `patch` 줄 하나**를 심는다(러너의 `grep -F '] patch id='` → `sed` 결과가 판정기 정규식에 일치 — 아래 D). 이웃 블롭을 PROOF를 담은 내용으로 PUT(범위 내)하고 주장만 맞추면 OOB 쓰기 없이 `W=PASS`(D1). 체인 5·6 PASS는 캐너리·마커 파일이 필요해 이 경로로는 안 된다. V-6(공격자 고정)에서는 실현되지 않는다. | 문서를 사실대로: "`decode` 줄로 어떤 피해자 기록 줄이든 정확히 위조할 수 있어 WRITE PASS를 만들 수 있다(수정된 공격자 한정; 체인 5·6은 파일이 필요해 불가)". 또는 V-6 뒤에 `println`을 `putBlob` 밖(`handleBlob`의 PUT 가지)으로 옮기고 id를 `logSafe`로 — 그때는 9개 메서드 동일성 주장을 포기. 2차 #8은 "부분". | 확정(셸 파이프라인 재현 + 판정기) |
| 6 | 참고 | 사전등록 49행, 지시서 | 시나리오 수가 제각각: 사전등록 "11종", 스텁 스크립트 12종(+원장 확인 1회), 지시서 "13종". | "12종"으로. | — |
| 7 | 참고 | `exploit/verdict.py:86-98` | `parse_attacker`의 반환 dict에 플래그(`started`·`terminal`)와 META 키가 같이 들어 있어 META에 `started=…`가 있으면 덮어쓴다(커밋된 공격자는 그런 키를 찍지 않는다). | 플래그를 다른 이름으로. | V-6에서 없음 |
| 8 | 참고 | `exploit/results/README.md:24`·26행 | 진단 run을 "INVALID(하네스 실패)"로 적었지만 디스크의 `verdict.json`은 구판정기 출력(하네스 플래그 없음, 사유는 "unparseable patch line")이고 `verdict-rejudged.json`이 없다. | 현재 판정기로 재판정한 파일을 함께 두거나 README에 "재판정 기준"임을 명시. | — |
| 9 | 참고 | `HANDOFF.md:49`, 검토 기록 115-117행 | "3차 확인 검토: (결과는 아래에 이어 적는다)" placeholder가 커밋 대상 파일에 있다. | 이 보고의 판정으로 채운 뒤 커밋. | — |
| 10 | 참고 | `exploit/results/rce-shake-*/run1/summary.txt` 26개 | `victim_pod_uid=<UUID>`(일회성 파드 UID)가 커밋 결과물에 처음 들어온다(HEAD의 결과물에는 0건). 비밀·주소는 아니나 클러스터 식별자다. | 그대로 두어도 됨(판단 기록만). | — |
| 11 | 참고 | `agg_chain_results.py:153-156` | run 차원 INVALID·하네스 run을 양쪽 체인 열에 모두 센다(체인 6 전용 run의 하네스 실패가 체인 5 열에도 `harness 1`). 2차 설계 그대로이나 docstring "어느 체인에도 세지 않는다"와 어긋나는 출력. | 열 머리글에 "(run 차원 포함)" 표기. | — |
| 12 | 참고 | 사전등록 98행·118행 | 98행 "n<10 사유(사망 뒤 증거 미수집·하네스 실패)": 하네스 실패는 재실행되므로 n을 줄이지 않는다(3회 실패는 중단). 118행의 절단 규칙이 생존 확인 불능(`VICTIM_ALIVE` INVALID)을 다루지 않는다 — 구동은 재실행으로 처리한다(스텁 `truncaliveinv_harness`). | 문구 정리. | — |
| 13 | 참고 | `exploit/verdict.py:200` | 주석 "64KiB 너머 또는 거부된 PATCH"는 v5까지의 동작(v6부터 오프셋만으로 걸러낸다). | 주석 정정. | — |

## 4. 대역 사례

기저는 실제 산출물이다. T = `rce-shake-v6-token-20261202-142000/run1`(체인 5, `PASS C5=PASS W=PASS AL=PASS`), J = `rce-shake-v7-jvm-20261203-073612/run1`(체인 6 oracle, `PASS N PASS N PASS`), Jb = `rce-shake-v7-c6b-20261203-073117/run1`(빌드 상수), C = `rce-shake-v6-mitig-20261202-142146/run1`(대조, NOT_TESTED). 스크립트와 출력은 모두 `/tmp/track-v-review3/`에 있다.

**A. 출력 절단 규칙** (`r3_cases.py` → `r3_cases.out`; 절단 로그는 마커 줄 앞에서 자르고 마지막 줄을 반쪽 남긴 모양)

| 사례 | 입력 요지 | 출력 |
|---|---|---|
| A1 | T, probe 줄 앞에서 절단(반 쪽 줄) | INVALID, hf=True → 재실행 |
| A2 | T, probe 뒤·exec 줄 앞에서 절단, 피해자 증거 완비 | PASS, C5=PASS, **W=NOT_TESTED**("write proof not attempted"), notes에 절단 기록 |
| A3 | 같은 절단(반 쪽 exec 줄에 `→ 200` 포함), 증거를 공격 중에 수집(캐너리·exec 줄 없음) | **INVALID** C5=INVALID → 구동 exit 3 → HOLD |
| A3b | 같은 절단(exec 줄 통째로 유실), 증거를 공격 중에 수집 | **FAIL C5=FAIL**(유효 run) → k/n에서 "통과 아님" |
| A4 | 절단 뒤 캐너리 검사와 로그 읽기 사이에 캐너리가 생긴 증거 | INVALID C5=INVALID → HOLD |
| A5/A5b | 절단 + 공격자 프로세스가 스트림과 함께 죽음 | INVALID / FAIL (유효) |
| A6 | J, probe 뒤·dispatcher 호출 줄 앞에서 절단, 증거 완비 | PASS C6=PASS |
| A7 | J, 같은 절단 + 마커 없음 | **FAIL C6=FAIL**(유효) |
| A8 | C, `none` probe 줄 뒤·`VERDICT: NO-CORRUPTION` 앞에서 절단 | NOT_TESTED, corruption=none, 유효 → 대조에 집계 |
| A9 | C, probe 앞에서 절단 | INVALID hf=True |
| A10 | J, probe 앞 절단 + 피해자 사망 | INVALID, hf=True, **ALIVE=FAIL** → 구동은 INVALID·사망(한도 3), 집계는 하네스 버킷 |
| A11 | J, probe 앞 절단 + 생존 확인 불능 | INVALID hf=True ALIVE=INVALID → 구동은 재실행 |
| A12 | J, probe 뒤 절단 + 사망 + 마커·호출 줄 있음 | FAIL C6=PASS AL=FAIL(유효) |
| A13 | J, 웜업 중 사망 + 실제 Traceback 헤더 | FAIL(유효) — 2차 때와 같음 |
| A14 | J, probe 뒤에서 종료 줄 없이 끝남(KeyboardInterrupt 모양) | PASS, notes |
| A15·A16 | META만 / META 뒤 kubectl 오류 | INVALID hf=True |
| A17 | 정상 로그 | PASS |
| A18 | META 없는 정상 로그 | INVALID hf=True(미시작) |

2차 `r2_cases.py`의 B1c·B1d가 2차 때와 다르게 INVALID로 나온 것은 그 스크립트가 쓴 약식 `Traceback …` 텍스트(실제 헤더 아님)와 2차 검토자 자신의 구성 오류(사망 형태에서 호출 줄을 지우지 않음, 2차 보고서에 기록됨) 때문이고, 실제 헤더로는 FAIL이 나온다(A13, `r2rerun/r2_cases*.out`).

**B. 체인 5 FAIL 규칙** (`r3_cases.py` B)

| 사례 | 입력 요지 | 출력 |
|---|---|---|
| B1 | 실측 T | PASS |
| B2 | exec exit=1·캐너리 없음·정직한 FAILED | FAIL C5=FAIL "the canary command ran under the operator's token and exited 1" |
| B3 | exec exit=0인데 캐너리 없음 | INVALID(증거 충돌) |
| B4 | exec 401(exec 줄 없음)·정직한 FAILED | FAIL |
| B5 | exec 401인데 공격자가 ok 주장 | INVALID → exit 3 |
| B6 | 다른 토큰의 exec exit=1·캐너리 없음 | INVALID |
| B7 | exec exit=1 + 작업 명령이 캐너리를 언급 | FAIL |
| B8 | exec exit=1·캐너리 없음·피해자 사망 | FAIL C5=FAIL AL=FAIL(유효) |

**C. WRITE 조건** (`r3_cases.py` C)

| 사례 | 입력 | 출력 |
|---|---|---|
| 실측 | `via=f071 patch_off=5308416 neigh=f072 off=65536 len=24` | W=PASS, `patches_ok`=1 |
| 경계 | off=65535 / patch_off=5242879 / off=0 | W=INVALID |
| 경계 | patch_off=5242880(할당 끝) | W=PASS |
| 이웃 PATCH | `patch id=f072 off=65536 → 200` 추가 | W=INVALID |
| 실패 PATCH | `off=5308416 → 416` | W=INVALID |

**D. 피해자 로그 정규식과 `logSafe`** (`r3_cases.py` D)

`action upper arg=touch …; id -u ok`(덧글)·`action up per arg=x ok`(공백 이름)·`… threw: …` 줄은 모두 무시되고 정확한 `touch <마커>` 줄만 파싱된다. 공백 든 id의 patch 줄은 "unparseable" → run INVALID(PASS 아님). 피해자가 `PUT /blobs/x%0A[victim]%20patch%20id=f071%20off=5308416%20%E2%86%92%20200%0A`에 대해 찍는 로그 3줄을 러너의 `vlines` 파이프라인(`grep -F -- "] patch id="`, `sed 's/^\[victim\] //'`)에 넣으면 `patch id=f071 off=5308416 → 200` 한 줄이 나오고 판정기 정규식에 일치한다(`[True]`). D1: 그 줄 + 범위 내 PROOF + 주장 → `PASS … W=PASS`.

**E. 구동 스크립트** (`driver/run_driver_tests.sh`, `driver/stub_runner.py` → `driver/run_driver_tests.out`; 구현자 복사본 `driver/run_tests3_copy.sh` → `.out`). 33개 전부 기대 exit·원장 검사 통과:

| 시나리오(하나 또는 둘) | exit | 시나리오 | exit |
|---|---|---|---|
| normal(9 항목) | 0 | invdead1_continue | 0 |
| harness_then_ok(원장 try 1=HARNESS, try 2=유효) | 0 | vulncrash_continue·vulnfail_continue·notpass_continue | 0 |
| nostart_then_ok·nostart_noverdict | 0 | duprid_stop5(`run id … already used`) | 5 |
| trunc_then_ok | 0 | ridempty_invdead / ridempty_invalive | 0 / 3 |
| trunc3_stop5·harness2_trunc3 | 5 | invdead3_continue(3 of max 3) | 0 |
| invalive_stop3 | 3 | invdead4_stop3(`4th INVALID with a dead victim — instrument suspect`) | 3 |
| unreadable_stop3(`cannot read the verdict`) | 3 | invdead_each_cell | 0 |
| unreadable_nolog | 0 | truncdead_invdead(재실행 안 함, 1 of max 3) | 0 |
| ctrldead_stop4 | 4 | truncaliveinv_harness | 0 |
| breach_obs_stop4·breach_chain_stop4 | 4 | ctrl_truncdead_stop4·ctrl_invdead_stop4 | 4 |
| ctrlunknown_stop5(`no probe result`) | 5 | ctrl_invalive_stop3 | 3 |
| digest_stop5·emptyimg_stop5 | 5 | harness_then_digestbad_stop5·trunc_digestbad_stop5 | 5 |

원장: 90 run에서 91줄(머리글 1)·모든 줄 16필드, digest 열은 `sha256:…`로 정규화. 하네스 행은 `HARNESS-FAILURE`와 `-` 채움으로 16열에 들어가고 `n`에서 빠지며 `harness`로 센다. kubectl 호출은 스텁의 `delete ns`(EXIT 트랩)만. 구현자 `run_tests3.sh` 복사본도 12 시나리오 전부 기대 exit. 전체 90 run 실행 시각 간격은 스텁이라 의미 없다.

**F. 집계** (`r2rerun/summary_synth.py` → `.out`, `r2rerun/summary_synth3.py` → `summary_synth3-*.out`, `agg_head.out`·`agg_new.out`)

- `agg_chain_results.py` 표 1 몸통(머리글+8행)은 HEAD 판과 바이트 일치. 꼬리글만 다르다(HEAD "합계 44건, 집계 제외: rce-shake-* …"; 현재 "합계: 표 1 44건, 표 2 0건, 요약·판정 모두 없는 run: …"). 현재 판은 `rce-shake*`를 기본 제외.
- 2차 합성 트리(vuln-c5): `7/8 (88%) [0.53, 0.98]`; "등록 분량과 다른 칸: **vuln-c5 1초과**"(1건 부족인데 초과).
- 확장 트리 base(vuln-c6o 11디렉터리: PASS 6 + 하네스 2(같은 항목의 try 1·2) + 절단+사망 1 + probe 뒤 절단 1): 표 `8/8 [0.68, 1.00]`, INVALID 열 3, "하네스 실패(…재실행됨) 3건 — 000201, 000202, **000204**"(000204는 절단+사망), INVALID·사망 문장 없음, "등록 분량 … vuln-c6o 2초과", 사유 분해 "NOT_TESTED no probe result …: 2"(표의 NOT_TESTED는 0). agg 표 2: `harness 3 | – | ok 8, harness 3`.
- 확장 트리 fallback(러너 폴백 판정 1개 추가): `v6_summary.py` exit 1, `KeyError: 'chains'`(178행) + "LABEL-MISMATCH (이름 vuln-c5, 증거 vuln-c5)". agg는 죽지 않음.
- 확장 트리 label(이름 mitig-c6o, 증거 `--goal token`): `LABEL-MISMATCH (이름 mitig-c6o, 증거 vuln-c5)` ✓; agg는 조건을 증거에서 읽어 취약 행에 `ok 1`(라벨 불일치 미표시).
- 13번 확인: 증거 없는 `rce-v6-patched-c6b-*` → agg 표 2 "패치 · 17.0.21.1+2 | 1 | harness 1 | harness 1".

**G. 진단 run** (`diag_log.py` → `diag_log.out`, `timelines.py`, `ev.py`)

- `victim.log` 17,924줄 중 `[victim]` 617줄, 컴파일 헤더 2,122줄(동시 출력으로 1,668줄은 통째로 파싱 불가).
- `patchBlob`·`logPatch`를 다룬 줄 전부: L4414(929 t3: patchBlob too large), L4417(logPatch inline), L6871(`7148 1182 ! 3 J4sRceVictim::patchBlob (121 bytes)`), L8768·L8770(다른 C2의 트리, NodeCountInliningCutoff), L11422(`11644 1454 4 J4sRceVictim::handleBlob`), **L11525 `@ 192 J4sRceVictim::patchBlob (121 bytes) inline (hot)`**, **L11681 `@ 203 J4sRceVictim::logPatch (27 bytes) inline (hot)`**, L16046(`25951 1454 4 …handleBlob … made not entrant`), L16047(`25951 1629 ! 4 …handle … made not entrant`), L16516(`36642 1684 3 …handleBlob`), L16557(patchBlob "callee is too large"), L16560(logPatch inline). `invokeAction`·`logSafe`·`handleOps`·`runJob`의 컴파일 사건은 없다(차가운 경로).
- L16040-16045 `[victim] decode id=f134…f139 … stored=136…141`(fill) 바로 뒤가 25.951 s 디옵트. L17347 첫 `[victim] patch id=f071 off=475563340 → 200`, PATCH 줄 47개(전부 `→ 200`), L17470 `[victim] action upper arg=touch /tmp/J4S_JVM_RCE_CANARY_rce-20261202T224903Z-d57093 ok`.
- 시각: `t_attack_start`=1796251750(22:49:10Z), `t_attack_end`=1796251945(22:52:25Z) → 195 s; 공격자 마지막 줄 `[*] t_victim=25.6s groom: dropped f070 → 200`; kubectl 오류 3줄(`Unhandled Error … read tcp <client>:<port>-><api-server>:6443: read: connection reset by peer`, `error: error reading from error stream: …`) `E1203 07:52:25`; `attacker_exit=1`; `canary6_mtime` − t0 = 34 s; `ops_job_run_count`=13(정상 체인 6 run은 2~3). 정상 oracle run의 공격 시간은 32~34 s, 체인 5 run 47~48 s, 대조 54~57 s.
- 현재 판정기: INVALID, hf=True, 사유 "attacker output ends before any probe result …" + "victim log: unparseable patch line '39028 1722 4 [victim] patch id=… → 200'"(PrintCompilation 출력이 섞인 줄).

**H. 피해자 동일성·위생·수치** (`victim_identity3.out`, `hygiene3.out`, `rejudge3.out`, `hashcheck-*.out`)

- `patchBlob`·`putBlob`·`rangeRead`·`handle`·`readBody`·`validate`·`json`·`opsAuthed`·`runCmd` 9개 메서드 코드 동일(`patchBlob`은 Javadoc만 변경). 바뀐 것: `handleBlob`(212-214행), `invokeAction`(137·140·143), `handleOps`(372-373), `runJob`(406·412·418), 상수 `PATCH_LOG_FROM`; 추가: `logPatch`·`logSafe`·`sha256_16`.
- 270파일: `OPS-PASS=<hex>`·`OPS-TOKEN <hex>`·`X-Ops-Token` 값·`"token":"<hex>"`·digest 아닌 64자리 hex·이메일·홈 경로·사용자명·kube 설정 내용 0건(`evidence.tsv`의 base64 값을 풀어서도 0건). 내부 주소 `<ip>`·`<ip>`·`<ip>`은 `HANDOFF.md`(108·110행)와 `E2E-EXPLOIT-SUITE.md`(297·298·305·460·467행)에만 있고 **모두 HEAD에 이미 커밋된 값**(HEAD 각 6·9·10파일). 이번 변경분의 diff에는 IP가 없다. 새 파일에 새로 등장하는 내부 이름은 노드명 `<노드>`(사전등록 28행; HEAD에 이미 7파일)과 kube **경로** `../kube/<클러스터>.conf`(`v6_campaign.sh:25`; HEAD에 이미 23파일, 경로만)이다. `kube/`는 `.gitignore`에 걸려 있고 추적되지 않는다. hs_err 2개의 "10."은 `gcc 10.3.0`. 구현자의 판단("HEAD에 이미 있던 값, 이번 변경분 아님")은 맞다.
- 수정 시각: run 뒤 15분 넘게 고쳐진 파일은 `verdict-rejudged.json`(v1~v5, 16개)과 진단 `attacker.log`(+18분)뿐 — README 설명과 같다.

## 5. 확인한 것 / 확인하지 않은 것 / 검토 중 내가 낸 오류

**확인한 것**

- 작업 트리: 검토 시작과 끝에 `reviewed-hashes.txt`의 270파일 sha256을 다시 계산 — **270 동일, 변경 0, 누락 0**, `git status --short --untracked-files=all`의 목록(270)과 해시 목록이 같고 새 파일 0, HEAD `d606850` `main`. 2차 검토자의 해시 목록과 비교하면 2차 뒤 바뀐 파일은 11개(`E2E-EXPLOIT-SUITE.md`·`j4s_rce.sh`·`results/README.md`·`J4sRceVictim.java`·`test_verdict.py`·`v6_campaign.sh`·`verdict.py`·`PREREG`·`agg_chain_results.py`·`v6_summary.py`·검토 기록). 공격자 `j4s_rce.py`·`jhttp.java`·스케줄 2개는 2차 때와 같다.
- 판정기: `parse_attacker`의 `started`·`terminal`·`corrupted`를 시동 26개 로그에 적용 — 진단만 `terminal=False`(probe 앞). 커밋된 공격자가 종료 줄 없이 끝나는 정상 경로는 없다(`j4s_rce.py`: 무손상 1000행 `VERDICT: NO-CORRUPTION`, `summary()` 907-911행 SUMMARY+VERDICT 항상 출력, 미포창 예외는 Traceback, argparse 오류는 META 앞이라 미시작). 예외: KeyboardInterrupt(1066-1067행, 출력 없음), 신호로 죽는 경우.
- 구동 스크립트 분기 순서(E): 하네스(91-99) → 원장 행(100-101) → run ID 중복(103, exit 5) → 판정 불능(105, exit 3) → digest(106, exit 5) → 대조 사망(107-109, exit 4) → INVALID(110-118: 생존 exit 3 / 사망은 `inv_dead` 3건까지, 4번째 exit 3, 재실행 안 함) → 대조 손상(119-121, observed exit 4 / unknown exit 5) → 대조 체인 축(122, exit 4) → `n++`. 구동의 분기는 사전등록 §6의 각 행과 일치한다. 사전등록 본문이 모호한 두 곳(재시도 횟수, 생존 확인 불능)은 새 지적 2 ⑥·12에 적었다.
- 실측 산출물 재판정·재판정 파일 16개 일치·digest 26/26·`patches ok=`·v7 빌드 상수 2/2.
- 집계: k/n 분모(`overall != INVALID`), Wilson 손계산 일치(10/10 [0.7225, 1.0], 7/8 [0.5291, 0.9776], 8/9 [0.5650, 0.9801]), 표 1 바이트 일치.

**확인하지 않은 것**

- kubectl·클러스터·네트워크 미접속. 구동 스크립트의 실제 동작(러너 호출, `before/after` 디렉터리 차분, 실제 종료 시 트랩)은 스텁으로만 확인했다.
- kubectl exec 절단의 메커니즘과 "공격자 프로세스 종료 전에 반환"이 일어날 수 있는지(새 지적 1의 (나) 조건). 진단 run 1건에서는 늦은 반환만 관측.
- 25.951 s 디옵트의 사유(`-XX:+TraceDeoptimization` 없이는 알 수 없음. 시점이 fill 마지막 `decode` 줄 직후라는 정황만). PrintCompilation 줄이 서로 섞여 있어 인라인 트리 줄의 소속 컴파일에 오차 가능 — 다만 `handleBlob`·`patchBlob`의 컴파일 헤더와 not-entrant 줄은 온전하여 새 지적 2의 ③은 확정.
- REMOTE 모드, 컨테이너 안 bash 5의 `safe_path`, JDK 런처의 `/tmp` 사용, 캠페인 중 하네스 실패 빈도(90 run 소요 2시간 30~40분은 시동 run 시작 간격에서의 추정).
- 구현자 셸에 `EXTRA_JVM` 등이 남아 있는지.
- 2차 해시 목록에 없던 v1~v6 결과 파일(`victim.log`·`gc.log` 등)의 "원자료 불변"은 수정 시각으로만 확인.

**검토 중 내가 낸 오류**

- `timelines.py`의 서식 슬롯이 값보다 하나 적어 첫 표의 열이 밀렸다 — TSV로 고쳐 다시 찍었다.
- 구동 테스트 하네스 첫 판: 구동 스크립트가 자기 디렉터리로 `cd`한다는 것을 놓쳐 결과를 다른 곳에서 읽었고, 스텁 카운터가 리셋되지 않아 모든 시나리오가 "정상"으로 나왔다. 작업 디렉터리 하나로 고쳤다.
- 스텁의 `digestbad`·`imgempty`가 미정의 동작으로 빠져 하네스 실패처럼 보였고, 2블록 스케줄에서 네 번째 취약 항목의 호출 번호를 틀렸으며(11 → 10), 검사식이 정지 유발 행을 빼지 않아 MISMATCH가 거짓으로 찍혔다. 모두 고쳐 33/33.
- 절단 로그 만드는 `cut()`이 남긴 반 쪽 줄에 `→ 200`이 들어 있어 A3가 FAIL이 아니라 INVALID로 나왔다 — 반 쪽 줄을 뺀 A3b를 따로 만들어 둘 다 기록했다.
- D1 첫 실행에서 `write-proof:` 줄을 실수로 지워 W=NOT_TESTED가 나왔다. 줄을 살려 다시 돌려 W=PASS를 확인했다.
- 합성 트리 재키 함수가 `v_action_lines`를 빠뜨려 PASS run이 INVALID로 나왔고, 합성 디렉터리 이름 두 개가 5자리 시각이라 `v6_summary.py`가 조용히 건너뛰었다(이것이 새 지적 3 ⑦을 알게 한 계기). 둘 다 고쳤다.
- 위생 스크립트의 "HEAD에 이미 있나" 검사에서 패턴을 이중 이스케이프해 전부 "없음"으로 나왔다 — `git grep -F`로 직접 다시 확인했다.
- 이 기기의 `grep`은 ugrep이라 괄호 정규식 하나가 오류를 냈다(hs_err 머리글). `/usr/bin/grep -F`로 다시 했다.
- 테스트 첫 실행은 시스템 `TMPDIR`를 그대로 썼다(테스트 안의 임시 파일, 즉시 삭제). 스크래치 `TMPDIR`에서 다시 실행해 같은 결과를 얻었다.
- 2차 `r2_cases.py`의 B1c·B1d가 INVALID로 바뀐 것을 처음에는 판정기 변경의 결과로 의심했다 — 2차 스크립트의 약식 Traceback 텍스트와 2차 검토자의 구성 오류였다(A13).

**작업 트리 해시:** 검토 종료 시각(2026-12-03 08:46 KST, 보고서 작성 뒤 08:51 KST에 재확인) 기준 `/tmp/track-v-review3/reviewed-hashes.txt` 270파일 전부 시작 때와 같은 sha256(`hashcheck-end.out`: same=270 changed=0 missing=0). 저장소에 쓴 것은 없다.
