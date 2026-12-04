> **등록본 (2026-12-05)** — 트랙 V 4차(초점) 독립 검토 (12/03 — APPROVE WITH FIXES 11건). 검토자가 직접 쓴 보고서 원문을 마스킹만 하여 옮겼다(홈 경로·사설 주소·노드·클러스터 이름). 항목별 반영·닫힘 상태는 `research/reviews/` 의 감사 기록이 기준이다. 원문에 적힌 `/tmp/…` 은 당시 작업 PC 의 스크래치다.

# 트랙 V 4차(초점) 독립 검토 보고서 — V-6 캠페인 1 HOLD 처리와 러너 수정 (2026-12-03)

- 대상: `<저장소>` `main` HEAD `63a646d5c092c1420d8654da1fd259827dce6e63` 위의 커밋되지 않은 작업 트리(888파일). 지시서 `/tmp/plan-v22-scripts/review-brief-track-v-round4.md`.
- 저장소는 읽기 전용으로 다뤘고 스크래치는 `/tmp/track-v-review4/` 에만 두었다. 다만 내 실수로 경계를 벗어난 일이 세 가지 있다(4절 "검토 중 내가 낸 오류"): 진짜 `kubectl` 이 한 번 실행된 것, 내 스크립트가 저장소 안에 바이트코드 캐시 1개를 만든 것(지웠다), Go 빌드가 도구 자체 telemetry 카운터를 갱신한 것.

## 1. 판정

**APPROVE WITH FIXES** — MUST-FIX 는 없다. 러너 수정은 캠페인 1 의 실패 형태(공격자 출력을 받던 장수 `kubectl exec` 스트림의 정지)를 실제로 제거하고 공격·피해자·판정·집계의 뜻을 바꾸지 않으며, HOLD 처리는 §5 HOLD 행·§6 과 어긋나지 않고 문서 수치가 원장·산출물과 일치한다. 커밋 전에 정리하면 좋은 것은 세 가지다: ① `ktimeout` 이 kubectl 에는 시간 제한이 되지 않는다는 점(구현 교체 또는 서술 정정), ② 사전등록 §1 의 이미지 digest 오타 정정 기록, ③ 4차 검토의 감사 기록 등재.

- **러너 수정을 커밋하고 캠페인 2 를 시작해도 되는가:** 된다. 새 러너로 거짓 PASS·거짓 FAIL·잘못된 수치가 나오는 경로는 찾지 못했다. 권장 1 을 고치지 않고 가면 남는 것은 "멈춘 호출 하나당 최대 ~17분" 의 시간 손해뿐이다(관측된 확률은 낮다).
- **HOLD 처리는 그대로 커밋해도 되는가:** 된다. 참고 7 의 시각 표기 소오차 하나만 있다.

## 2. 새 지적 목록

| # | 심각도 | 위치 | 요지 | 제안 | 실현 가능성 |
|---|---|---|---|---|---|
| 1 | 권장 | `exploit/j4s_rce.sh:125`(정의)·`:197`·`:201`·`:206`, `research/PREREG-V6-2026-12-02.md:149`, `research/RESULTS-V6-2026-12-03.md:37`, `HANDOFF.md:60` | `ktimeout` 은 `perl -e 'alarm shift; exec @ARGV'` 즉 SIGALRM 이다. Go 런타임은 `os/signal` 로 등록하지 않은 SIGALRM 을 잡고 아무 조치도 하지 않는다(os/signal 문서 "Other signals will be caught but no action will be taken"; 이 머신 Go 소스 `runtime/sigtab_linux_generic.go:24` 의 SIGALRM = `_SigNotify`). kubectl 은 Go 프로그램이라 이 상한에 죽지 않는다. 즉 D-1·RESULTS §2·HANDOFF 의 "시간 제한이 있는 짧은 exec 호출"과 코드 주석 "SIGALRM → exit 142" 는 kubectl 에는 실효이 없고, 15분 상한도 정지한 호출 하나가 연결 장애로 돌아올 때까지(캠페인 1 에서 16~17분) 밀린다. 판정과 수치는 지켜진다(빈 `AE`·복사 재시도 경로가 하네스 실패로만 끝난다) | 둘 중 하나. (a) 부모 perl 이 자식을 감시하다 TERM→KILL 을 보내는 래퍼로 바꾸고(대역 사례 2 의 대안, 로컬 검증됨) 시동 실행 1회로 재확인, 또는 (b) 코드는 두고 서술·주석을 "kubectl 이 연결 장애로 돌아올 때까지 기다림(캠페인 1: ~17분), 상한은 loop 조건뿐" 으로 정정 | 래퍼가 Go 프로그램을 죽이지 못하는 것은 확실하다(간접: Go 사양 + Go 1.27.4 스탠드인 재현. kubectl 직접 실행은 금지라 **확인 못 함**). 캠페인 2 에서 실제 손해를 보려면 짧은 exec 이 정지해야 하는데 캠페인 1 에서는 단발 호출 약 3,700회 중 0회 — 낮음 |
| 2 | 권장 | `research/PREREG-V6-2026-12-02.md:47` | 취약·완화 이미지 digest 가 **65글자**다: `sha256:acf46b4e…95c54669bcd80d44…`. 정확한 값은 64글자 `…95c54669bc80d44…`(스케줄 JSON·`research/image-digests-2026-11-23.txt`·증거 `image_id` 97건이 모두 이 값). `63a646d` 부터 있던 본문 오타다. 측정은 스케줄 JSON 과 증거를 비교하므로 영향 없음 | 본문은 손대지 말고 Deviation 로그에 정정 오탈로 적을 것 | 확실(대역 사례 6) |
| 3 | 권장 | `research/README.md:21`, `research/reviews/2026-12-02-track-v-review.md`(작업 트리에서 변경 없음) | README 는 감사 기록에 "러너 수정·HOLD 처리 검토"가 포함된다고 적었지만 기록 파일에는 4차 절이 없다. 계획 v2.2 §6 은 감사 항목과 닫힘 여부를 파일로 남기라고 한다. 새 잠금 커밋에 이 검토의 항목·닫힘 상태가 들어가지 않으면 선행 서술이 된다 | 잠금 커밋 전에 4차 절을 추가할 것 | 확실 |
| 4 | 권장 | `exploit/j4s_rce.sh:197`(기동 exec 의 stderr 를 `/dev/null` 로)·`:201`·`:206` | 예전 코드는 kubectl 의 stderr 이 `attacker.log` 에 남아 캠페인 1 의 원인 분석(`Unhandled Error … connection reset by peer`)이 가능했다. 새 코드는 기동·종료 파일 poll·로그 복사 세 호출의 stderr 을 모두 버린다. 캠페인 2 에서 비슷한 에피소드가 나도 `attacker: no exit file within 15 min` 과 소요 시간만 남는다 | 세 호출의 stderr 을 run 디렉터리의 별도 파일(예 `kubectl-stderr.log`)로 남길 것. 내부 주소가 들어갈 수 있으니 공개 전 마스킹 대상으로 표시 | 낮음(진단 가능성의 문제 — 판정 영향 없음) |
| 5 | 권장 | `research/PREREG-V6-2026-12-02.md:148-151`(D-1), `exploit/j4s_rce.sh:198-213` | `t_attack_end` 의 뜻이 바뀌었다. 예전 = kubectl 복귀 시각(공격자 종료 뒤 0~1초), 지금 = 종료 파일 발견 시각(공격자 종료 뒤 1.2~2.4초, v8 실측). 그 뒤에 `sleep 10` 이라 피해자 쪽 증거 수집이 실제 종료 뒤 11~13초에 시작된다. §3 "공격 종료 10초 뒤부터"의 문자는 지키고 방향도 보수적이지만 D-1 에 이 변화가 없다 | D-1 에 한 문장: "`t_attack_end` 는 종료 파일 발견 시각(실제 종료 뒤 3초 이내)이고 증거 수집은 그 뒤 10초" | 확실(영향은 보수적 방향) |
| 6 | 참고(누적) | `exploit/j4s_rce.sh:157`·`:241`(`get pod`), `:105`(`VIN`), `:110`·`:264`(`vhttp`), `:237`(`logs`), `:269`(ops.log) — 모두 `63a646d` 부터 있던 코드 | 시간 제한·재시도 없는 단발 증거 호출이 남아 있다(아래 표). 같은 스트림 문제를 만나면 대부분 INVALID 또는 digest 불일치로 **또 하나의 HOLD**(exit 3·5)가 난다. 거짓 PASS·거짓 FAIL 은 되지 않는다: 증거가 빠지면 PASS 조건이 성립하지 않고 INVALID 로 간다(4절 A-10) | 캠페인 2 전에는 손대지 않아도 된다(더 고치면 검토 범위가 다시 늘어난다). 뒤 버전에서 증거 호출에 `vhttp` 와 같은 재시도를 | 낮음: 캠페인 1 의 단발 호출 약 3,700회 중 정지 0회. 정지한 것은 50~60초짜리 공격자 exec 92회 중 3회(그날 아침 진단 1회 포함 4회) |
| 7 | 참고 | `exploit/results/hold-v6-campaign1-20261203/README.md:25` | "89항목(00:11~02:52Z)" — 89번째 유효 run(`v6-b10-mitig-c6b`)은 02:53:02Z 시작·02:54:59Z 기록이다 | "~02:55Z" 로 | 확실(표기) |
| 8 | 참고 | `research/PREREG-V6-2026-12-02.md:145`, `research/RESULTS-V6-2026-12-03.md:16`, HOLD README 24행 | "작업 PC 와 API 서비스 사이의 장수 연결 문제이며" 는 사실 서술형이다. 산출물이 보여주는 것은 (i) 클라이언트↔API(가상 IP) TCP 읽기가 마지막 줄 뒤 16~17분 만에 RST/timeout 으로 끝났다는 것, (ii) 피해자와 공격자는 끝까지 돌았다는 것까지다. 정체가 클라이언트 쪽 경로인지 API 서버·kubelet 의 exec 릴레이인지는 산출물로 가릴 수 없다 | "가장 가능성 높은 설명" 으로, 원인 미확정으로 적을 것 | 서술 문제 |
| 9 | 참고(공개 위생) | `exploit/E2E-EXPLOIT-SUITE.md:298`·`:305`·`:460`·`:467` | 지시서는 HANDOFF 의 2개만 언급했는데 E2E 문서에도 내부 주소 5종이 있다: 작업 PC `<ip>`, 노드 SNAT `<ip>`, 노드 `<ip>`, 파드 `<ip>`·`<ip>`. 전부 `63a646d` 에 이미 있던 값이고 이번 변경으로 새로 들어온 주소는 0건이다 | 공개 전 마스킹 목록에 E2E 문서도 넣을 것. 범위 밖이라 확인만: HEAD 가 이미 추적하는 `exploit/results/a1-*`·`c2-*` 로그에도 내부 IP 가 다수 있다 | 확실 |
| 10 | 참고 | `exploit/j4s_rce.sh:209`·`:289`, REMOTE 가지(`:185-190`) | `attacker_exit` 의 뜻: 예전 = kubectl 종료코드(스트림이 건강할 때만 공격자 코드와 같다. 캠페인 1 세 실패 run 의 `1` 은 kubectl 오류 코드다), 지금 = 종료 파일에 적힌 공격자 코드. 상한 초과 시 빈 값이 되어 `summary.txt` 는 `attacker_exit=` 로 인쇄된다. `attacker_log_bytes` 는 REMOTE 모드에서는 기록되지 않는다. 판정·집계 영향 없음 — 두 키의 소비자는 없다(`agg_chain_results.py:158` 의 `attacker_exit is None` 분기는 그대로) | 그대로 두어도 된다. REMOTE 를 다시 쓸 때 같이 맞출 것 | 영향 없음 |
| 11 | 참고 | `research/RESULTS-V6-2026-12-03.md:21-33`, HOLD README 31-42행 | "분석 제외"인 89 run 의 요약표에 대한 의견은 표 아래 | — | — |

**요약표 의견(지시서 질문).** 싣는 것은 타당하다고 본다. §5 HOLD 행이 "보존·표시"를 명시하고, 원장 92행이 어차피 전부 커밋되므로 표를 빼도 정보는 숨겨지지 않는다. 전체를 빠짐없이 보여주므로 사후 선택의 여지는 없고 투명성은 올라간다. 남는 위험은 고정(anchoring) 하나다: 취약 3칸의 "10 | 10" 은 1차 지표의 분자·분모 그대로라서, 캠페인 2 가 다르게 나오면 비교·해명 압박이 생긴다. 지금 문서는 "결정 규칙은 캠페인 2 에만 적용", "이 89 run 의 경향은 어떤 주장의 근거로도 쓰지 않는다"고 못 박았으므로 충분하다. 더 조이고 싶으면 `RESULTS-V6` §1 에서는 칸별 유효 run 수와 하네스 실패만 두고 PASS 열은 HOLD README 로 옮기는 정도가 적절하다(강제 아님). 캠페인 2 결과(§3)를 적을 때 캠페인 1 표와 나란히 비교하는 문장은 쓰지 않을 것.

**지적 6 의 뒷받침 — 러너에 남은 kubectl 호출과 같은 증상을 만났을 때의 결과.**

| 호출 | 행 | 시간 제한 | 정지·실패 시 결과 | 실현 가능성 |
|---|---|---|---|---|
| 공격자 기동 exec | 197 | `ktimeout 60`(지적 1: 실효 의문) | 공격자가 이미 떴으면 poll 로 정상 진행, 안 떴으면 빈 로그 → 하네스 실패 → 재실행(안전한 방향). 최대 ~17분 정지 가능 | 낮음 |
| 종료 파일 poll | 201 | `ktimeout 40`(〃), 3초 간격 | 한 번 멈춰도 다음 poll 이 성공; 상한을 넘으면 `AE` 빈 값 → 로그 복사 → 종료 줄이 있으면 정상 run | 낮음 |
| 로그 복사 | 206 | `ktimeout 120`(〃) ×3 | 3회 연속 실패 → 빈 로그 → "attack did not start" → 하네스 실패 → 재실행 | 매우 낮음 |
| `get pod -o json`(`image_id`) | 157 | 없음 | 실패·정지 → `image_id` 빈 값 → 구동 `stop 5` "image digest <none> != schedule" → HOLD | 낮음 |
| `VIN`(피해자 컨테이너 exec) 증거값 — `t_attack_start_victim`·캐너리 존재/mtime·`jvm_alive`·`hs_err_count` | 105, 165, 183, 225-243, 280 | 없음 | 빈 값 → "evidence missing" 또는 생존 확인 불능 → INVALID + 피해자 생존 → `stop 3` → HOLD | 낮음 |
| `vhttp /health` | 215-218 | 3회 재시도 | 3회 실패 → 생존 INVALID → `stop 3` → HOLD | 매우 낮음 |
| `vhttp` 범위 읽기(쓰기 증명) | 264 | 없음(1회) | WRITE INVALID → `stop 3` → HOLD(`vuln-c5` 칸만) | 낮음 |
| `kubectl logs`(`VL`) | 237 | 없음 | 잘린 로그 → 건수 불일치·필수 줄 누락 → INVALID → `stop 3`. 거짓 PASS 는 안 됨(4절 A-10) | 낮음 |
| `get pod`(`restart_count`) | 241 | 없음 | 빈 값 → INVALID → `stop 3` | 낮음 |
| ops.log 복사 | 269 | 없음 | `admin_fp` 빈 값 → 체인 5 run 은 INVALID → `stop 3`; `--goal jvm` 칸은 판정 영향 없음 | 낮음 |
| `victim.log`·`gc.log`·hs_err 복사 | 307-312 | 없음 | 기록만 누락(판정 영향 없음) | 낮음 |
| `create ns`·configmap·`apply` | 64, 129-132 | 없음, 실패 검사 안 함 | 파드 미기동 → "victim not ready" → 하네스 실패 → 재실행 | 낮음 |
| 운영 클라이언트 기동 exec | 168 | 없음 | 멈추면 ~17분 정지 뒤 진행 또는 "operator client not ready" → 하네스 실패 | 낮음 |

## 3. 대역 사례

모두 `/tmp/track-v-review4/` 안의 스크립트이고 클러스터 호출은 없다(사례 0 은 예외 — 4절 오류 1번).

| # | 입력 요지 | 출력 | 스크립트 |
|---|---|---|---|
| 0 | (오류 기록) 러너 196~209행을 셸 함수 가짜 `kubectl` 로 흉내냈다. `ktimeout` 의 `perl … exec` 에는 셸 함수가 보이지 않아 진짜 kubectl 1.32.0 이 실행됐다(`KUBECONFIG` 없음, `~/.kube/config` 없음). 약 2분 뒤 중지 | 기동 exec 1회 + `cat <종료 파일>` poll 약 40회. 클러스터 접속은 없었을 것으로 판단(사후 환경 확인 — 직접 증거는 없다). 이후 가짜를 `PATH` 첫 자리의 실행파일로 바꾸고 확인 문장을 넣었다 | `runner_sim/sim.sh`(초판) |
| 1 | 러너 196~209·211~212행을 `sed` 로 그대로 뽑아 경로만 바꾸고 가짜 `kubectl`(실행파일)·가짜 공격자로 로컬 실행(`bash` 3.2.57) | **S1**(exit 1): 기동 즉시 복귀, poll 3회 만에 `attacker_exit='1'`, 로그 566바이트·종료 줄 완전. **S2**: `attacker_exit='42'`. **S3**(상한을 6초로): `attacker: no exit file within 15 min — the log is copied as it is`, `attacker_exit=''`, 로그는 종료 줄 없이 427바이트. **S4**(기동 exec 실패): 복사 3회 실패(`sleep 5` 간격), 로그 0바이트 → 구동은 "attack did not start" 으로 재실행. 전개된 원격 문자열: `rm -f …; nohup sh -c 'python3 -u … --run-id rce-… --goal jvm --runtime-pick build; echo $? > …done' > …log 2>&1 < /dev/null &` | `runner_sim/sim.sh`, `runner_sim/fake_attacker.py` |
| 2 | `ktimeout` 원문을 `sleep 30`·Go 스탠드인(`signal.Notify` 없음 = kubectl 과 같은 상태)·Go 스탠드인(`Notify(SIGALRM)` 있음)에 적용 | `[1 sleep, alarm 2] exit=142 elapsed=2s` · `[2 go plain, alarm 3] exit=0 elapsed=12s`(**안 죽음**) · `[3 go notify, alarm 3] exit=142 elapsed=3s`(alarm 은 exec 뒤에 남는다) · `[4 exit code 42 kept] exit=42`. 대안(TERM→KILL 래퍼): `[대안: go 스탠드인, 3s 상한] exit=142 elapsed=6s`, 종료코드 42·7 보전, 출력 캡처 정상 | `ktimeout/test_ktimeout.sh`, `ktimeout/test_ktimeout_alt.sh`, `ktimeout/gosleep.go` |
| 3 | 세 하네스 실패 run 과 정상 대조 89run 의 `gc.log` 시각·소요·종료 줄 비교 | 세 실패 run 모두 young GC 6회 @ 7.7/11/15/34/46/58.5초 — 정상 `patched-c6b` 9run(33~35.5/46~47.7/58~59.7초)과 같은 패턴. 즉 스트림이 멈춘 뒤(4.0·23.9·34.0초)에도 pump 2·3회차가 돌았다. `t_end−t_start`: 정상 88~119초, 세 실패 975/1041/1065초 | `scripts/cmp_gc.py` → `gc_compare.txt` |
| 4 | 원장 92행 ↔ run 디렉터리 92개 ↔ `verdict.json`·`evidence.tsv` ↔ 스케줄 90항목 대조 | 데이터 행 92 = 유효 89 + HARNESS 3. 디렉터리 누락·과잉 0. try 분포: 유효 `{'1': 89}`, 하네스 `{'1':1,'2':1,'3':1}`(id `v6-b10-patched-c6b` 만). try=1 행 순서 = 스케줄 순서(True). tag·mode·args·digest·node·remote 불일치 0. run ID 중복 0. 칸별 수치가 HOLD README·RESULTS §1 표와 일치 | `scripts/ledger_check.py` → `ledger_check.txt` |
| 5 | 현재 `verdict.py` 의 `judge()`·`parse_attacker()`로 마스킹된 세 `attacker.log` 포함 92run(+v8 5run)을 재판정해 디스크 `verdict.json` 과 비교 | `run 92개: 디스크 verdict.json == 현재 판정기 재판정 92개, 다름 0개`, v8 5개도 0개. 마스킹은 판정·사유를 바꾸지 않는다 | `scripts/rejudge.py` |
| 6 | PREREG 본문·스케줄 JSON·증거의 digest 길이·일치 | PREREG 본문: `len=65 acf46b4e…`(취약·완화), `len=64 39a7842f…`(패치). 스케줄 JSON: 취약·완화 `len=64 acf46b4e…69bc80d44…` (`same-as-PREREG=False`). 증거: 64글자 값 64건·패치 33건, 모두 스케줄과 일치 | `scripts/digests.py` |
| 7 | 집계의 합산 방지: 기본 경로로 두 집계 실행 | `v6_summary.py`(기본): `run 0개(공격 시작 0, 하네스 실패 0)`. `agg_chain_results.py`: `표 2 0건`. 캠페인 1 은 `--results exploit/results/hold-v6-campaign1-20261203` 를 **명시적으로** 줘야만 보인다(그때 `run 92개 … 하네스 실패 3`) | 저장소 스크립트 실행(읽기만) |
| 8 | 888파일 공개 위생: 본문과 base64 조각(1,428개, 2단계)을 풀어 검색 | IPv4 는 5종 11곳(HANDOFF 2종·E2E 5종, 전부 HEAD 값). 이메일·JWT·Bearer·`OPS-TOKEN` 값·`OPS-PASS` 값·홈 경로·kube 설정 흔적 0건. 32자 이상 hex 는 이미지 digest 와 토큰 지문(`token=<16자>`, 설계상)뿐. 64자 hex 는 이미지 digest 뿐 | `scripts/hygiene.py` → `hygiene.txt`, `scripts/hex64.py` |
| 9 | 문법·회귀: `bash -n` 두 스크립트, `python3 -B exploit/tests/test_verdict.py` | 둘 다 syntax OK. `Ran 53 tests … OK` | — |

## 4. 확인한 것 / 확인하지 않은 것 / 검토 중 내가 낸 오류

### 확인한 것

**A. 러너 수정**
1. **인용·전개**: 197행의 셸 인자는 대역 사례 1 의 문자열 그대로다. `$RUN_ID`·`${ATK_ARGS:-}` 는 로컬에서 한 번만 전개되고 원격에서는 작은따옴표 안이라 재전개되지 않는다. `\$?` 는 원격 안쪽 `sh` 가 `python3` 뒤에 평가한다(S1·S2: 1·42). `ATK_ARGS` 에 `'` 가 들어가면 깨지지만 스케줄의 세 가지 값에는 없다.
2. **분리 실행**: 배경 프로세스의 fd 0·1·2 가 `/dev/null`·로그 파일로 향해 exec 세션 파이프를 붙잡지 않는다. 기동 exec 는 즉시 복귀한다(시뮬레이션: 기동 뒤 3초에 첫 poll, 8초 공격에 총 9초). 운영 클라이언트 기동(168행)이 같은 패턴이고, v8 5회가 실제 환경에서 확인한다(종료 줄까지 완전한 로그·종료코드 42·1·`command terminated` 줄 0개·`attacker_log_bytes` = 파일 크기).
3. **종료 파일 경주**: 없다. 종료 파일은 `python3` 이 끝난 뒤에 쓰이고 `-u` 라 그 시점에 로그는 완전하다. 파일이 비었거나 숫자 아닌 값이면 `AE=""` 으로 두고 3초 뒤 다시 읽는다. 파드는 run마다 새로 생기고 기동 때 `rm -f` 도 한다.
4. **빈 `AE` 경로·상한·복사 재시도**: S3·S4 대로. 빈 `attacker_exit` 는 INVALID 를 만들지 않는다(`REQUIRED`·`NONEMPTY` 에 없다). 판정은 오직 로그의 종료 줄 유무를 본다. `for i in 1 2 3 … && break; [ "$i" = "3" ] || sleep 5` 오탈 없음.
5. **`ktimeout`**: 종료코드는 보존되고(42) alarm 은 exec 뒤에도 남지만(Notify 스탠드인 3초에 사망) Go 프로그램은 기본 설정에서 SIGALRM 에 죽지 않는다(지적 1).
6. **REMOTE 모드**: 185~190행은 그대로이고 `AE=$?` 만 가지 안으로 들어갔다. `attacker_log_bytes` 는 REMOTE 에서 기록되지 않는다.
7. **공격·판정의 의미**: 표준입력 `/dev/null`(공격자는 stdin 을 읽지 않는다), 표준출력 파일(`-u` 라 버퍼 차이 없음), 작업 디렉터리 `/`(둘 다 같고 공격자는 상대 경로를 쓰지 않는다 — `open()` 은 `--dev` 전용 두 곳). `attacker_log_bytes`·`attacker_exit`·`t_attack_end` 의 소비자를 코드에서 찾았다: 판정기는 `attacker_exit` 를 복사만 하고 집계는 쓰지 않는다. `sleep 10` 뒤 증거 수집 순서는 그대로다(시작 시각만 1.2~2.4초 늦어진다 — 지적 5).
8. **실패 형태를 막는가**: 관측된 형태에 대해서는 막는다. 세 실패 run 모두 공격자 로그가 파일에 남았다면 종료 줄까지 있었을 것이고(3번 근거), 멈춘 뒤의 단발 exec·logs 는 모두 성공했다(세 run 의 증거가 완전하다). 남는 것은 지적 1(시간 제한)과 지적 6(단발 증거 호출)이다.
9. **본문과 코드**: 사전등록 본문은 한 글자도 바뀌지 않았다(`git diff -U0` 의 첫 변경 라인 135 = Deviation 로그). 공격자·피해자·판정기·구동·집계·스케줄·테스트는 `63a646d` 과 바이트가 같다(스케줄 sha256 `d26f96cf…` 양쪽 동일). §3 의 "공격 1회 → 종료 10초 뒤 증거 수집", §4 의 종료 줄 규칙, §6 의 하네스 실패 행과 코드(`v6_campaign.sh:93-99`, `verdict.py:249-252`·`304-310`)가 어긋나지 않는다. 종료 줄이 없는 로그의 **원인**만 바뀌었다(스트림 절단 → 공격자 미완료·복사 불완전) — 분류는 같다.
10. **잘린 증거로 거짓 PASS 는 안 된다**: `VL`(`kubectl logs`)이 잘리면 PASS 에 필요한 줄이 빠지므로 INVALID 또는 올바른 FAIL 로 간다(`verdict.py` 의 PASS 조건은 전부 긍정 증거를 요구). 체인 6 의 잘린 `action` 줄은 조용히 버려지지만(`verdict.py:199` 의 `re.match`) 마커 파일은 `VIN` 으로 따로 읽히므로 `positive` 가 되어 INVALID 다.

**B. 원인 분석과 HOLD 처리**
11. 세 하네스 실패 run(`…-115459`·`121346`·`123553`의 `run1`): 피해자 pid 29→29, 재시작 0, hs_err 0, 마지막 `/health` 200, 운영 클라이언트 poll 이 마지막 번호 1020·960·1020까지 200 아닌 응답 0·오류 0, `ops job run count` 71·65·70(약 17분 동안 15초 간격). 피해자 GC 는 대조 run 과 같은 초(대역 사례 3). 공격자 출력은 피해자 기동 후 23.9·4.0·34.0초 까지 전해졌고 kubectl 오류는 공격 시작 뒤 1065·975·1041초(마지막 줄 뒤에도 975~1045초)에 `connection reset by peer`·`operation timed out`(클라이언트↔API 6443 TCP 읽기). — **"피해자·공격자는 정상이었고 스트림만 멈췄다"는 서술은 산출물과 맞다.**
12. 다른 설명: 노드 장애·피해자 정지는 아니다(멈춘 뒤 수집이 전부 성공, poll 지속). 판정기 오판도 아니다(세 run 모두 §4·§6 의 규칙대로: probe 결과 앞에서 끊김 ×2, probe 뒤 + 생존 ×1 → 하네스 실패). 공격자 사망은 GC(4)·GC(5) 로 시도 2·3회차가 돈 이상 설명력이 없지만, 마지막 줄을 찍고 exit 1 했다는 직접 기록은 없다(추론).
13. 중단 규칙: §6 하네스 실패 행("3회 모두 실패하면 중단 exit 5")과 설정 불일치 행의 "한 항목에서 3회 모두 하네스 실패". 구동 로그 `03:54:17Z STOP(exit 5): v6-b10-patched-c6b: the attack did not complete 3 times …`, `campaign done` 줄 없음, 시작 `00:11:14Z`. 재시도는 그 항목에 try 1·2·3 으로만, 나머지 89행은 모두 try 1.
14. 수치: 원장으로 계산한 칸별 값이 HOLD README 표와 `RESULTS-V6` §1 표와 같다(`vuln-c5`·`c6o`·`c6b` 유효 10·체인 PASS 10·생존 10·손상 10; `mitig` 3칸 10·10·10 / 생존 30 / 손상 0; `patched` 10·10·9 / 생존 29 / 손상 0; 쓰기 증명 PASS 는 `vuln-c5` 10). 러너 소요 300초 이상은 세 행(1127·1327·1104초)뿐.
15. 캠페인 1 의 숫자가 결과·성공률·결론으로 쓰인 곳은 없다: 바뀐 문서 6개·`RESULTS-V6`·HOLD README 에서 비율·백분율·Wilson·"검증됨/재현 안 됨/대조 유지" 적용 문장을 찾았고 전부 "캠페인 2 에만 적용" 범주다. 숫자는 HOLD 표시가 된 두 표 안에만 있다.
16. 이동·마스킹: HOLD 폴더에 run 디렉터리 92개 + README + 원장 + 구동 로그. 원장 `dir` 열과 로그 경로는 이동 전(`results/…`) 그대로이고 README 가 그렇게 적었다. 캠페인 종료(12:54:17) 뒤에 바뀐 파일은 4개(README 와 세 `attacker.log`)뿐이다(mtime 기준). 세 로그마다 `<client>:<port>` 3개·`<api-server>:6443` 3개, 남은 IPv4 는 `127.0.0.1` 뿐. 재판정 92/92 일치(대역 사례 5). 888파일 중 `.gitignore` 로 빠지는 것은 없다(`.DS_Store` 만 무시됨).
17. v8 시동 실행 5회: 취약 3 PASS(체인 6 빌드 상수·oracle, 체인 5), 완화·패치 NOT_TESTED — 서술과 같다.

**C. 재실행 계획**
18. 집계: `v6_summary.py:102` 는 `exploit/results/rce-v6-*` 만(비재귀 glob, 이름 정규식), `agg_chain_results.py:187` 은 최상위 `rce-*` 만 본다. HOLD 폴더는 어느 쪽에도 걸리지 않는다(대역 사례 7). 캠페인 2 의 `rce-v6-*` 는 표 2 에 들어가는데 그것은 설계대로다.
19. 새 잠금: D-1 "이 D-1 을 커밋한 해시 이후 데이터를 수집한다" 는 사전등록 머리말의 규칙과 같다. 커밋 전에 바로잡을 것은 지적 1~3 이고 MUST-FIX 는 없다. 사전등록 §1 의 digest 오타(지적 2)는 본문을 고칠 수 없으니 Deviation 로그에 남기는 것이 맞다.

**D. 공개 위생** — 대역 사례 8. 새로 들어온 값 중 공개 저장소에 두면 안 되는 것은 찾지 못했다. `kube/`·`*.conf` 는 `.gitignore` 에 걸려 888파일에 없다. 마스킹한 세 로그에는 내부 주소가 남아 있지 않다(2단계 base64 디코딩 포함).

### 확인하지 않은 것

- **kubectl 이 SIGALRM 을 무시한다는 직접 확인.** kubectl 실행이 금지라 Go 스탠드인(1.27.4)으로만 재현했다. kubectl 1.32.0 이 `os/signal` 로 SIGALRM 을 등록했다는 흔적은 모르지만 그런 의존성은 알려진 바 없다. 구현자가 1분 안에 확인하는 방법(루프백만): TLS 없이 받기만 하는 소켓을 열고(`python3 -c 'import socket,time;s=socket.socket();s.bind(("127.0.0.1",16443));s.listen(1);c,_=s.accept();time.sleep(60)'`) `perl -e 'alarm shift; exec @ARGV' 5 kubectl --kubeconfig=/dev/null --server=https://127.0.0.1:16443 --insecure-skip-tls-verify get ns` — 5초에 142 로 끝나면 현행대로, 계속 걸리면 지적 1 이 확정된다.
- **스트림 정지의 근본 원인과 위치**(클라이언트 경로 vs API 서버·kubelet 릴레이). 산출물로는 가릴 수 없다. 에피소드 진행 중에 단발 호출이 동작했는지도 관측이 없다(러너가 그동안 다른 호출을 하지 않았다).
- **캠페인 1 산출물이 "러너가 남긴 원본 그대로"라는 독립 대조.** run 시점의 해시가 없어 mtime 과 원장·판정·증거의 상호 일치로만 뒷받침된다.
- 세 로그의 마스킹 전 원문, 그리고 마스킹이 원문의 다른 형태(IPv6·호스트 이름)까지 덮었는지.
- 새 러너의 시간 제한 경로·정지 경로·기동 실패 경로의 **실제 클러스터** 동작. v8 5회는 모두 정상 경로만 지났다.
- 캠페인 2 자체(실행 전). 캠페인 2 에서 짧은 exec 이 정지할 확률.
- 범위 밖: `jdk17u/`, HEAD 가 이미 추적하는 다른 결과 로그의 위생 전체(지적 9 에서 존재만 확인).

### 검토 중 내가 낸 오류

1. **진짜 kubectl 실행(경계 위반).** 첫 시뮬레이션에서 `kubectl` 을 셸 함수로 가짐을 썼는데, 러너의 `ktimeout`(`perl … exec @ARGV`)은 셸 함수가 보이지 않아 `/opt/homebrew/bin/kubectl`(1.32.0) 이 그대로 실행됐다. `KUBECONFIG` 도 unset 이었다. 약 2분간(중지할 때까지) `kubectl -n j4s-rce-e2e exec victim -c atk -- sh -c "rm -f /tmp/track-v-review4/…; nohup … fake_attacker.py … &"` 1회와 `… exec victim -c atk -- sh -c "cat /tmp/track-v-review4/…done"` poll 약 40회가 나갔다. 사후 확인: 환경에 `KUBE*`·`KUBERNETES*` 변수 없음, `~/.kube/config` 없음(`~/.kube/<클러스터>.yaml` 은 자동으로 읽히지 않는다), in-cluster 파일 없음 — kubectl 이 접속할 서버 주소를 얻은 경로가 없어 즉시 오류로 끝났을 것으로 판단하며, 가능한 최대 범위는 localhost:8080 연결 시도까지다. **kubectl 의 오류 출력은 스니펫의 리다이렉트로 버려져 직접 증거는 없다.** 명령 문자열은 `/tmp/track-v-review4/` 아래 경로만 담았다. 가짜를 `PATH` 첫 자리의 실행파일로 바꾸고 `command -v kubectl` 확인 문장과 `KUBECONFIG=/dev/null` 을 넣어 다시 돌렸다(그 뒤 시뮬레이션은 가짜만 호출 — `calls.log` 로 확인).
2. **저장소 안에 파일 1개를 만들고 지웠다.** `scripts/rejudge.py` 를 `python3 -I` 로 돌렸는데 `-I` 는 `-B` 를 뜻하지 않아, `exploit/verdict.py` 를 import 하며 `exploit/__pycache__/verdict.cpython-314.pyc`(45,219바이트, 13:30:35) 가 생겼다(`.gitignore` 의 `__pycache__/` 로 걸려 888파일·`git status` 에는 안 보인다). 확인 즉시 그 파일과 빈 디렉터리를 지웠다. 저장소 트리에 해시 목록보다 나중에 만들어진 파일은 없다(아래).
3. **스크래치 밖에 도구 부수물.** Go 스탠드인을 빌드하면서 `GOCACHE`·`GOPATH` 는 스크래치로 지정했지만 Go 도구의 local telemetry 카운터(`~/Library/Application Support/go/telemetry/local/`, 6파일)가 갱신됐다. 저장소와 무관하고 `upload/` 는 비어 있다.
4. 시뮬레이션 스크립트 오류로 두 번 더 멈춤(가짜 kubectl 스크립트의 unset 변수; 뽑은 구간에 짝이 없는 `fi`) — 각각 약 2분·즉시, 모두 가짜 경로에서만.
5. `ledger_check.py` 가 하네스 3행을 "불일치"로 오탐(내 비교식 오류: 첫 열이 `HARNESS-FAILURE` 인데 8개의 `-` 를 기대). 데이터는 맞다.
6. `cmp_gc.py` 첫 실행은 구문 오류(`errors=` 인자)로 실패 — 고쳐서 재실행.

### 작업 트리 해시

`/tmp/track-v-review4/reviewed-hashes.txt`(sha256 888줄)를 검토 시작 직후·중간·끝에 세 번 다시 계산했다(`scripts/hash_recheck.py`). **끝: 같음 888, 바뀜 0, 사라짐 0. `git status --short -uall` 888항목, 목록 밖 새 파일 0, 목록에 있는데 사라진 파일 0. HEAD `63a646d5…` 그대로.** 저장소 트리에서 해시 목록(13:11)보다 나중에 수정된 파일은 0개다(위 오류 2 의 캐시 파일을 지운 뒤 확인). 남은 프로세스 없음.
