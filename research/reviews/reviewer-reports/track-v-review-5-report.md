> **등록본 (2026-12-05)** — 트랙 V 5차 독립 검토 (12/04 — APPROVE WITH FIXES 9건). 검토자가 직접 쓴 보고서 원문을 마스킹만 하여 옮겼다(홈 경로·사설 주소·노드·클러스터 이름). 항목별 반영·닫힘 상태는 `research/reviews/` 의 감사 기록이 기준이다. 원문에 적힌 `/tmp/…` 은 당시 작업 PC 의 스크래치다.

# 트랙 V-6 캠페인 2 결과 — 5차 독립 검토 보고 (2026-12-04)

대상: `<저장소>` — `main`, HEAD `d02fb7d`(원자료 902파일의 로컬 커밋; 원격 미공개) 위의 문서 4개 추적 변경(`HANDOFF.md`·`README.md`·`exploit/E2E-EXPLOIT-SUITE.md`·`research/RESULTS-V6-2026-12-03.md`). 지시서 `/tmp/plan-v22-scripts/review-brief-v6-results.md`. 스크래치는 `/tmp/track-v-review5/` 만.

## 1. 판정

**APPROVE WITH FIXES** — k/n·Wilson·판정·run별 증거·잠금 무결성은 원자료와 직접 재계산해 모두 맞고 주장도 결과를 넘지 않으나, 결과 문서 §3.3 의 run 수 오기 2곳("체인 6 run 30건/30/30" → 20건/20/20, "손상 관측 60건 중 대조는 0건" → 대조 60건 중 0건)과 표현 몇 곳을 고친 뒤 공개해야 한다. 원자료(902파일)는 그대로 두면 된다.

## 2. 새 지적 목록

| # | 심각도 | 위치 | 요지 | 제안 | 실현 가능성 |
|---|---|---|---|---|---|
| 1 | **MUST-FIX** | `research/RESULTS-V6-2026-12-03.md:110–111` (§3.3 의 6) | "체인 6 run 30건은 권한 경로 ops exec 0건 — … 피해자 시계로 신선하다(30/30)". 취약 체인 6 run 은 **20건**(vuln-c6o 10 + vuln-c6b 10)이고 ops exec 0·`touch` dispatcher 줄·마커 신선 모두 **20/20**. 30은 체인 PASS 30건(체인 5 10건 포함)의 수인데 체인 5 run 은 ops exec 1건·마커 없음이라 이 문장에 들어갈 수 없다. | "체인 6 run 20건 … (20/20)" 으로 고친다. (대조 체인 6 run 40건도 ops exec 0임을 적으려면 따로.) | 확정 — `b_judge.py` 출력 "체인 6 칸 run 수: 취약 20, 대조 40; ops exec 0건: 취약 20, 대조 40; 마커 존재·신선 20" |
| 2 | **MUST-FIX** | `research/RESULTS-V6-2026-12-03.md:104` (§3.3 의 2) | "손상 관측 60건 중 대조는 0건" — 글자 그대로면 손상 관측 60건(산출물: 손상 관측 30건 전부 취약, 대조 0건). 어순이 뒤집힌 수치 오류. | "대조 60건 중 손상 관측은 0건" | 확정 — `a_cells.py` 손상관측 열(취약 10·10·10, 대조 0×6) |
| 3 | 권장 | `research/RESULTS-V6-2026-12-03.md:102` (§3.3 의 1) | "사유는 60건 전부 'no corruption observed - chain not reached'" 는 **칸의 체인 축만**의 사유다. 같은 run 의 다른 축은 "goal excludes …"(체인 5 대조 20건은 "write proof not attempted" 도)라, 세 축 전체의 사유로 읽히면 산출물과 다르다. | "(칸의 체인 축 기준; 나머지 축은 goal excludes …)" 를 덧붙인다. | 확정 — 대조 60건의 축 전체 사유 집합은 두 가지(20건·40건) |
| 4 | 권장 | `exploit/E2E-EXPLOIT-SUITE.md:439–445` | V-6 절 표에 "쓰기 증명 10/10"이 있는데 알려진 한계(`decode id=` 줄 위조로 수정된 공격자가 WRITE PASS 를 꾸밀 수 있음 — 체인 5·6은 불가; `RESULTS-V6` §3.5 에는 있음)가 없다. "원격 실행은 범위 밖"도 명시돼 있지 않다(RESULTS §3.5·HANDOFF 에는 있음). | 한 문장 추가: "쓰기 증명의 PATCH 기록 줄은 `decode id=` 위조로 꾸밀 수 있다(체인 5·6은 실제 파일이 필요해 불가)"; 범위 밖 목록에 "원격 실행" 추가. | 해당 없음(문서) |
| 5 | 참고 | `research/RESULTS-V6-2026-12-03.md:117–118, 121–122` (§3.4) | "GC 1.6~2.5초 뒤 dispatcher 호출, 체인 5 은 15~17초 뒤 exec 요청", "트리거는 피해자 기동 후 33~35초" — 공격자의 `t_victim`(피해자 `upSec` 정수 내림 + 경과 시간 추정)과 `gc.log` 의 JVM uptime 을 섞은 값이다. 구현자 정의(마지막 동작 정수 스탬프 − 마지막 GC uptime)로는 재현된다(1.56~2.51초, 15.15~16.85초). 그러나 두 시계는 0.2~0.9초 어긋나 트리거 스탬프 − 마지막 GC uptime 이 −0.87~−0.01초다(트리거는 인과적으로 GC 뒤). "손상 뒤 GC 0회" 자체는 `gc.log` 로 확정이다(취약 30run 모두 young GC 4회, GC(4) 없음). | "(공격자 시계 추정, ±1초)" 를 덧붙인다. | 확정 — `a_obs.py` |
| 6 | 참고 | `exploit/E2E-EXPLOIT-SUITE.md:444`, `HANDOFF.md:69–70` | "손상 뒤 GC가 없는 구간(공격자의 groom 단계가 **보장**)" — 보장이 아니라 관측이다(groom 이 일으킨 young GC 뒤, 30/30 에서 마지막 동작까지 GC 없음). | "groom 이 일으킨 young GC 직후라 30/30 에서 GC 가 없었던 구간" | — |
| 7 | 참고 | `research/RESULTS-V6-2026-12-03.md:57` | "첫 run 은 그 21초 뒤(05:00:36Z)에 시작됐고" — 커밋 05:00:14Z + 21초 = 05:00:35Z(구동 로그 첫 줄·원장 디렉터리 이름). 05:00:36Z 는 run ID 시각(22초 뒤)이라 괄호 안 시각과 초수가 1초 어긋난다. | "(05:00:35Z, run ID 는 05:00:36Z)" | 확정 |
| 8 | 참고 | `README.md:16` | "Temurin 17.0.21+9·CDS 기본에서 …, 완화·패치 6칸은 대조 유지" — 패치 3칸은 17.0.21.1+2 다(E2E 표에는 명시). 같은 칸에 레거시 수치(오라클 보강 전)와 이번 수치가 나란히 있으나 합산·비교 문장은 없고 라벨은 명확하다(사전등록 §0 "비교 참고용" 범위 안). | "(패치는 17.0.21.1+2)" 추가 | — |
| 9 | 참고 | 원자료 902파일 | 노드 이름 `<노드>`(구동 로그 90줄 평문, `evidence.tsv` 의 `node` 는 base64)·pod UID(`summary.txt` 평문, `evidence.tsv`)·kubectl 프로세스 번호 1건(`kubectl-stderr.log`)이 들어 있다. 노드 이름은 사전등록 §1 에 이미 공개된 값이라 조치가 불필요하다고 보지만, 공개 여부 판단은 PI 몫. | — | — |

MUST-FIX 2건은 모두 한 줄 수정이고 판정(검증됨 ×3·대조 유지 ×6)·k/n·구간에는 영향이 없다. 앞선 1~4차 검토의 49+11건과의 중복 여부는 컨텍스트가 없어 확인하지 못했다(위 항목은 모두 이번에 새로 쓰인 §3·문서 변경 줄에 대한 것이다).

## 3. 대역 사례

| 입력 요지 | 출력 | 스크립트 |
|---|---|---|
| 해시 목록의 줄 순서가 다른 두 파일(시작: 미추적 902파일이 앞에 옴 / 끝: 추적 파일이 앞에 옴) | 목록 파일의 sha256 은 다르지만(`b37e788b…` vs `473766a5…`) 경로→해시 사전은 3567건 전부 동일, `LC_ALL=C sort` 뒤 sha256 도 같음(`434f286a…`) | `hash_tree.sh`, `cmp_hash.py` |
| `victim.log` 가 증거의 작업 줄보다 1줄 더 가진 run 3건(v6-b04·b07·b09-vuln-c5: 증거 3줄, victim.log 4줄) | 증거 줄 모음이 `victim.log` 의 접두사임(추가분은 `ops job run name=uptime … cmd=uptime`, 두 `kubectl logs` 사이 15초 작업 틱). 판정 무관 | `b_judge.py` |
| 취약 run 의 "트리거 스탬프 − 마지막 GC uptime" | −0.87~−0.01초(공격자 시계가 JVM uptime 보다 늦음) → §3.4 간격 수치는 두 시계 혼합 값 | `a_obs.py` |
| 쓰기 증명 경계값 | 읽은 위치 65536 = 기록 최소 오프셋(조건 `≥` 통과), `patch_off` 5308416 − 5 MiB = 65536, 패턴 24바이트 — 10run 동일 | `a_cells.py`, `b_judge.py` |
| Wilson 경계 | k=n=10: 상한 1.000000(반올림 1.00), k=0: 하한 0.000000·상한 0.277533 | `a_cells.py` |
| 위생 검사의 오탐 | `17.0.21.1`·`17.0.20.1`(버전 문자열이 IPv4 정규식에 걸림), `OPS-TOKEN <redacted>` 90줄(내 검사의 실수, 아래 4 참조), 64자 16진수는 이미지 digest 2종만 | `f_hygiene.py` |
| `kubectl-stderr.log` 가 비어 있지 않은 run 1건(v6-b06-patched-c6o) | `websocket.go:296] Unknown stream id 1, discarding message`; 공격자 로그 완결(META 첫 줄·VERDICT 마지막 줄), 유효 run, 119초 — 문서 §3.4 와 일치 | `inventory.py`, `b_judge.py`, `a_obs.py` |

## 4. 확인한 것 / 확인하지 못한 것 / 검토 중 내가 낸 오류

### 확인한 것 (모두 원자료에서 직접 재계산)

**A. 산출물 ↔ 문서**
- 칸별(원장과 `verdict.json` 에서 따로 센 결과가 같음): 유효 run 10×9, PASS k = 10·10·10·0·0·0·0·0·0, FAIL 0, NOT_TESTED 0(취약)·10(대조), INVALID 0. §3.1 표와 `v6_summary.py` 출력이 일치.
- Wilson 95%(decimal 손계산): k=10,n=10 → [0.722467, 1.000000] → [0.72, 1.00]; k=0 → [0, 0.277533] → [0.00, 0.28].
- 생존: `VICTIM_ALIVE` PASS 90 / FAIL 0; `hs_err_count` 0×90, `restart_count` 0×90, pid before==after 90/90, `vexit` 빈 값 90/90, `/health` 200×90, `health_tries` 1×90.
- 쓰기 증명(체인 5 칸 10/10): 10run 모두 via=f071·patch_off=5308416·neigh=f072·off=65536·len=24·status 200, 러너 재읽기 = `J4S-OOB-WRITE-PROOF-7f3a`(24바이트), 피해자 기록 `patch id=f071 off=5308416 → 200` 정확히 1줄, 이웃 블롭(f072) PATCH 없음, 5308416 > 5 MiB(초과 65536), 읽은 위치 ≥ 64 KiB.
- 공격자 주장 ≠ 증거 0건, notes 0줄.
- §3 머리: 소요 05:00:35Z~07:49:24Z = 2시간 48분 49초; 러너 호출 96~123초·중앙값 118; 공격 시작→종료 파일 발견 체인 6 34~35초·체인 5 47~51초·대조 54~58초.
- §3.4: 취약 30run young GC 4회·대조 60run 6회(groom 3회), young 외 GC·Full·Concurrent Mark 0회; 요청 29,711~29,922·연결 2·송신 2,263~2,281 MiB·최대 본문 6.67 MiB·수신 449(체인 5)/179~191(체인 6); 공격 전체 46.4~48.0초/31.7~33.7초; oracle run마다 `action upper threw: java.lang.NoSuchFieldException: currentRuntime` 10줄(`asked: 11`) 뒤 성공, 빌드 상수 run 은 0줄; kubectl stderr 1건(v6-b06-patched-c6o, 119초).

**B. 판정의 근거**
- 디스크의 `evidence.tsv`+`attacker.log` 90건을 지금의 `verdict.py` 로 재판정 → 디스크 `verdict.json` 과 90/90 완전 일치(`exploit/tests/test_verdict.py` 53개 OK).
- 체인 5(취약 10건): 캐너리 존재·내용 일치(run ID 포함)·경로 = `/tmp/J4S_RCE_CANARY_<run ID>`·신선(피해자 시계 mtime − 공격 시작 47~48초)·ops exec 정확히 1건·exit 0·그 명령이 캐너리 명령·토큰 지문 = 운영 지문 = 공격자 회수 지문·작업(uptime) 경로에 캐너리 없음·로그인 1·작업 1·체인 6 마커 없음·dispatcher ok 줄 없음 — 10/10.
- 체인 6(취약 20건): 마커 존재·신선(32~34초)·경로·`action upper arg=touch <마커> ok` 1줄·ops exec 0·작업에 마커 없음·로그인 1·작업 1·체인 5 캐너리 없음 — 20/20.
- 대조 60건: 캐너리·마커 없음, ops exec 0, action 줄 0, patch 줄 0, `VERDICT: NO-CORRUPTION`, 트리거 3회·probe none 3회, 종료코드 1.
- 거짓 PASS 가능성 탐색: `victim.log` 의 `decode id=` 48,810줄의 id 가 warm/f###/trig# 뿐이고 형식 밖·주입 줄 0, 미분류 줄 0; 피해자 소스에는 파일 쓰기 경로가 없어(명령 실행만) 캐너리·마커는 실제 파일; run마다 새 파드·run ID 고유·mtime 신선으로 이전 run 잔존 없음; 증거의 줄 모음·건수 ↔ `victim.log` 일치(위 대역 사례 3건은 뒤 캡처 1줄 차이); 공격자 로그 90개 모두 META 첫 줄·VERDICT 마지막 줄로 완결, `attacker_log_bytes` = 디스크 크기; 체인 5 run 에 로그인이 1건뿐이라 공격자가 스스로 로그인한 경로는 아님(로그인 2건이면 INVALID).

**C. 사전등록 준수**
- §5 결정 규칙 문구: "체인 검증됨 (이 조건에서)"·등급 `INDEPENDENTLY_REPRODUCED`·k/n 과 구간 그대로, "대조 유지" = 유효 10/10 손상 없음·세 축 NOT_TESTED·생존 PASS, HOLD 없음 — RESULTS §3.2 와 일치.
- 사후 선택 없음: 원장 90행 = 스케줄 90항목(순서·block/seq·id 일치), try 전부 1, run 디렉터리 90개 = 원장 90행(양쪽 차집합 0), 구동 로그에 run 머리줄 90·`NS-CLEAN` 90, STOP·하네스 실패·not ready·"no exit file" 줄 0. `results` 아래 v6 원장은 캠페인 1(HOLD 폴더)·캠페인 2 두 개뿐.
- 캠페인 1 격리: HOLD 폴더의 run ID 92개와 캠페인 2 90개 교집합 0(시각대도 다름). `v6_summary.py` 기본 경로는 run 90개만, `agg_chain_results.py` 기본 표 2 는 verdict 90건 전부가 캠페인 2(캠페인 1·시동 실행 0건; `--shakedown` 은 명시할 때만).
- §6 중단 규칙이 발동했어야 할 run 없음(하네스 실패 0, INVALID 0, 대조 돌파 0, run ID 중복 0, digest 불일치 0, 대조 조건 probe 결과 없음 0).
- 사전등록 본문(§0~§7)은 두 잠금 사이에 바뀌지 않음(`git diff 63a646d e61dbf7` — Deviation 로그의 "(없음)" 1줄만 D-1·D-2 30줄로 대체), 작업 트리의 PREREG = e61dbf7.

**D. 잠금·무결성**
- `e61dbf7` 커밋 2026-12-03T14:00:14+09:00(05:00:14Z); 구동 로그 첫 줄 05:00:35Z; 첫 run ID 05:00:36Z; 구현자의 실행 스크립트(`/tmp/plan-v22-scripts/campaign2.sh`)은 시작 전 작업 트리가 깨끗한지·`results` 에 `rce-v6-*`/`v6-campaign-*` 이 없는지 확인하고 잠금 해시를 찍며(`v6-campaign2-stdout.log` 첫 줄 `lock e61dbf7c0295…`).
- `git diff 63a646d e61dbf7` 에서 계기 중 바뀐 것은 `exploit/j4s_rce.sh` 하나(공격자·피해자·판정기·구동·ops 클라이언트·jhttp·회귀 테스트·집계 2종·스케줄은 변경 없음). `git diff e61dbf7 -- <계기·PREREG·.gitignore>` 빈 출력. `git diff --name-only e61dbf7 HEAD`(= d02fb7d)는 정확히 902파일.
- 계기 파일 mtime 은 전부 첫 run(14:00:35 로컬) 이전(가장 늦은 것 PREREG 13:59:24, 러너 13:55:24); 원장·구동 로그 mtime 16:49:24(= 캠페인 끝).
- 90run 의 `mode`·`attacker_args`·`victim_opts`·이미지 digest·이미지 이름·`node`·`remote=0` ↔ 스케줄 90/90 일치; `java_version` 17.0.21(취약·완화)/17.0.21.1(패치) 90/90; run ID 중복 0(results 트리 전체 verdict.json 217개도 모두 고유); 피해자 시계 − 러너 시계 0초 90/90.

**E. 주장의 크기** — RESULTS §3.2("10/10 은 '매번 된다'는 뜻이 아니다", 조건 명시), §3.4("이 측정은 손상 뒤에 GC 가 온 경우를 시험하지 않았다"), §3.5(랩 모델·범위 밖 목록·`decode id=` 한계·계측기 영향 해당 없음·레거시는 서술만), README 한계 글머리표(23행), E2E·HANDOFF 의 한계 문장이 결과를 넘지 않는다. 추가된 줄에 "항상/always/100% 확실행" 류의 표현 없음("보장"은 #6).

**F. 공개 위생** — 902파일: `victim.log` 의 `OPS-PASS=<redacted>` 90/90, `ops.log` 의 `OPS-TOKEN <redacted>` 90/90; 32자 이상 16진수는 이미지 digest 2종만(토큰 64·암호 32 16진수 없음); IPv4 는 `attacker.log` 의 127.0.0.1 만; 이메일·홈 경로·kubeconfig·기기 로컬 경로(`/var/folders`·`/opt/homebrew`·`/Users`) 0건; `evidence.tsv` 값(1회)·`v_*_lines`/`*_b64`(2회) 디코딩분과 텍스트의 base64 처럼 보이는 토큰의 디코딩분도 같음. 문서 4개의 추가 줄: 이메일은 `README.md:3`(첫 커밋부터 있던 소유자 연락처 — 범위 밖, 존재만 기록), kubeconfig 경로 언급(`HANDOFF.md:180`·`E2E-EXPLOIT-SUITE.md:371`)은 기존 줄이며 `kube/` 에 추적된 파일 없음.

### 확인하지 못한 것
- 클러스터 쪽 사실(파드가 실제로 `<노드>` 에서 돌았는지, 이미지 digest) — 러너가 `evidence.tsv` 에 남긴 기록만 근거(클러스터 접속 금지).
- 피해자 JVM 의 실제 명령줄 — `victim_opts` 는 러너 변수이고 `ps` 기록은 없다(같은 변수로 파드 YAML 을 만들므로 구조상 일치; `gc.log` 로 G1·2048M 만 부분 확인).
- `admin_fp` 의 해시 자체 — `ops.log` 의 토큰은 디스크에서 마스킹돼 있어 다시 계산 불가. "피해자 exec 줄의 지문 = 증거 `admin_fp` = 공격자 회수 지문"의 일치만 확인.
- 러너의 독립 재읽기(`write_read_b64`) 재수행 불가 — 내부 정합성만 확인.
- "90 run 전부 그 해시의 계기로 돌았다"는 위 D 의 정황 증거로 뒷받침되지만, 파일을 고친 뒤 mtime 만 되돌렸을 가능성까지는 산출물로 배제 못 함.
- RESULTS §1·§2(캠페인 1 경위, 시동 실행 v8~v10, "kubectl 은 SIGALRM 을 무시")는 e61dbf7 에 이미 있던 문장이라 다시 검증하지 않았다. README·`PUBLIC-POC-CROSSCHECK` §5 의 레거시 수치도 범위 밖.
- 앞선 검토 49+11건의 반영 상태(특히 보류로 기록된 4차 지적 6·9·10).

### 검토 중 내가 낸 오류 (모두 `/tmp` 안 스크립트의 실수, 저장소에는 영향 없음)
1. `a_ledger.py`: UTC+9 환산의 날짜 이동 논리가 틀려 90줄의 "시각 불일치"를 잘못 출력 → 따로 계산해 run ID(UTC+9) − 디렉터리 이름 시각 = 0~1초 90건, `pod_created` − run ID 시각 = 0~1초.
2. `a_cells.py`: 축 이름 키 불일치로 1회 중단(KeyError) → 수정.
3. `b_judge.py`: 한 줄에 두 문장(구문 오류), `PROBE` 정규식에 `re.M` 누락(대조 60건·쓰기 증명 10건을 "불성립"으로 오탐), 작업 줄 비교 → 각각 수정(접두사 비교로 좁힘).
4. `a_obs.py`: GC 줄 정규식의 괄호 누락, 스탬프·트래픽 정규식 `re.M` 누락, `int('4.0')`, Counter 괄호 → 모두 수정 뒤 최종 출력(출력 라벨 `[대조] 마지막 GC uptime − groom drop 스탬프` 는 이름과 달리 취약 run 의 값).
5. `sanity.py`: `strptime` 서식 불일치 → 수정.
6. `f_hygiene.py`: `OPS-TOKEN ` 검사가 `strip()` 뒤 비교해 90줄의 `<redacted>` 를 "SECRET 키워드"로 분류(마스킹 분기 미실행) → 값 분포(90× `<redacted>`)로 따로 확인.
7. `find -newer` 한 번은 `bfs` 오류로 출력 없음 → `stat`·`git ls-files --others --ignored` 로 다시 확인.

### 작업 트리 해시
- 검토 시작 직후: 작업 트리 전체(`git ls-files -z --cached --others --exclude-standard`) 3567파일의 sha256 목록이 기존 `/tmp/track-v-review5/reviewed-hashes-start.txt` 와 **동일**(only-in-A 0·only-in-B 0·해시 차이 0; 목록 파일 자체도 바이트 동일, sha256 `b37e788b…`).
- 한도 중단 뒤 재개 직후(HEAD `d02fb7d`): 다시 찍은 목록도 시작 목록과 동일.
- 검토 끝: 3567파일 전부 시작 목록과 **동일**(경로→해시 사전 기준; 줄 순서만 다름 — 시작 목록은 미추적이던 902파일이 앞, 끝 목록은 추적 파일이 앞. 정렬 뒤 sha256 `434f286a…` 로 같음).
- 새 파일 없음: `git status --short` 는 문서 4개(` M`)만, 추적되지 않은 파일 0, 검토 시작 뒤에 생긴 ignored 파일 0. 바이트코드 캐시: `exploit/`·`research/`·`exploit/tests/` 에 `__pycache__` 없음; 저장소에 있는 유일한 캐시 `ops/__pycache__/`(2파일)는 11/19~20일자 git-ignored 기존 것이다. 저장소의 파이썬은 `python3 -B`(판정기는 소스를 `exec` 로 적재, import 기계 미사용), 나머지는 `python3 -I -B` 로만 돌렸다.
