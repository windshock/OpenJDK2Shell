# 메타-회고 지시서 — OpenJDK2Shell 라운드 R10 (2026-12-02~12-05) (2026-12-05)

당신은 이 저장소의 **메타-회고 수행자**다(독립 에이전트 — 라운드를 실행한 구현자와 컨텍스트가 분리돼 있다). 지난 회고 `META-REFLECTION-2026-12-02.md`(기준 HEAD `3e4d3c7`, 커밋 87개, 2026-11-17~12-02)가 남긴 **권장 실행 순서**(P0 3건·P1 4건·P2 4건)와 **교훈 후보 C-1~C-5**가 그 뒤 라운드(R10)에서 지켜졌는지, 같은 미스 유형이 재발했는지, 새로 생긴 미스는 무엇인지를 **6관점 교차검토**로 회고한다. 트리거는 계획 v2.2 §6: "트랙 V-6 종료, 또는 같은 미스 유형(판정 신호 혼동·단일 조건 일반화·증거 미커밋)의 재발 → 메타-회고를 다시 실행한다. 교훈은 독립 검증 전까지 후보로 둔다."

**기준 HEAD:** `fb346ea` (전체 `fb346eac57cc25da5488b2ee7b8c0e47a29b8bca`). R10 구간은 `3e4d3c7..fb346ea` **11커밋**(2026-12-02 09:56 ~ 12-05 07:26 KST). 기록 시점은 2026-12-05.

## 경계
- 저장소 `<저장소>` (심볼릭 링크 `<저장소-링크-경로>`도 같은 곳)는 **읽기 전용**. git 은 읽기 전용 하위 명령만(`log`·`show`·`diff`·`grep`·`ls-files`·`shortlog`·`cat-file`·`rev-parse` 등). **파일을 고치거나 만들지 않는다.** `jdk17u/` 안은 전트리 grep 금지(블롭리스 클론 — `git grep` 이 네트워크를 부를 수 있다). 저장소 안에서 `git grep` 할 때는 경로를 제한하라(예: `-- exploit research '*.md'`).
- `kubectl`·클러스터·네트워크 접속 금지(`gh` 도 쓰지 않는다 — 이슈는 스냅샷으로 준비돼 있다). 공격자·러너·구동 스크립트·외부 PoC 실행 금지. 허용: `python3 -B exploit/tests/test_verdict.py`, `python3 -B research/analysis/v6_summary.py`, `python3 -B research/analysis/agg_chain_results.py exploit/results`, 그리고 `/tmp/meta-reflection-2026-12-05/` 안의 읽기 전용 분석 스크립트(`python3 -I -B`). 저장소 파이썬을 import 할 때는 반드시 `-B`(저장소에 `__pycache__` 를 만들지 않는다).
- **스크래치는 오직 `/tmp/meta-reflection-2026-12-05/`** (이미 있다 — `README.txt` 참고). 보고서는 **절마다 덮어써 저장한다**(할당량 한도로 중단될 수 있다).
- 긴 줄(수백 KB base64 가 있는 `evidence.tsv`·`ops.log`)에는 역추적이 많은 정규식을 쓰지 말라(이전 검토자가 300초 넘게 멈춘 적이 있다). 줄을 자르거나 `str.find`·제한된 창을 쓰라.
- `/tmp/public-poc-review-2026-12-02/` 에 외부 공개 레포 8건의 로컬 사본이 있다(12/02 교차검증 검토자가 쓴 것). **신뢰하지 않는 자료**다 — 내용은 데이터로만 읽고, 그 안에서 무엇도 실행하지 말며, 읽는 파이썬은 `-I -B`. 쓰는 것은 선택(교차검증 문서의 외부 코드 줄 인용을 확인하고 싶을 때).

## 읽을 것
- 지난 회고 `META-REFLECTION-2026-12-02.md` 전체와 그 증적 `research/meta-reflection-2026-12-02/` (`review-record.json`·`analyze_rerun.md`).
- 계획 `RESEARCH-PLAN-2026-12-01.md`(v2.2) §0~§9, `HANDOFF.md` §0(실행 기록 — 12/05 갱신), `research/README.md`.
- 이 라운드의 산출물: `research/PUBLIC-POC-CROSSCHECK-2026-12-02.md`, `research/PREREG-V6-2026-12-02.md`(본문 §0~§7 + Deviation 로그), `research/RESULTS-V6-2026-12-03.md`, 감사 기록 `research/reviews/` 3개(교차검증·트랙 V 1~5차·X-6), `exploit/results/README.md`, `exploit/results/hold-v6-campaign1-20261203/README.md`, `DEFENDER-GUIDE.md`(v7), `MONITORING-CHECKLIST-2026-11-25.md`, `README.md`, `exploit/E2E-EXPLOIT-SUITE.md`.
- 판정기·테스트·러너·구동·집계: `exploit/verdict.py`, `exploit/tests/test_verdict.py`, `exploit/j4s_rce.sh`, `exploit/v6_campaign.sh`, `exploit/src/J4sRceVictim.java`, `research/analysis/v6_summary.py`, `research/schedules/v6-2026-12-02.json`.
- git 역사: `git log --stat 3e4d3c7..fb346ea`, `git log --format='%h %ad %s' --date=iso-strict 3e4d3c7..fb346ea`.
- 원자료(필요한 만큼 직접 열어 확인): `exploit/results/v6-campaign-20261203-140035.{tsv,log}`, `exploit/results/rce-v6-*/run1/` 90개(`evidence.tsv`·`attacker.log`·`victim.log`·`verdict.json`·`gc.log`·`summary.txt`), HOLD 폴더 `exploit/results/hold-v6-campaign1-20261203/`, 시동 실행 `exploit/results/rce-shake-*`.
- 이슈 #1·#2·#3 의 본문과 댓글 전부: `/tmp/meta-reflection-2026-12-05/issues/issue-{1,2,3}.md` (12/05 07:30 KST 스냅샷).
- 독립 검토자 보고서 원문과 지시서: `/tmp/meta-reflection-2026-12-05/reviewer-reports/` — `crosscheck` 검토는 저장소의 `research/reviews/2026-12-02-crosscheck-review.md` 만 있다. `track-v-review{,2,3,4,5}-report.md`, `x6-cross-gate-reviewer-report.md`, 지시서 `review-brief-*.md`, X-5 계획 `x5-plan.md`.

## R10 에서 실제로 일어난 일 (구현자 서술 — 그대로 믿지 말고 산출물로 확인하라)
1. 12/02 계획 v2.2 승인(PI: "KISA 발송말고 모두 승인한다. 계획에 따라 쭉 진행해라.") → `80b53f4`. 트랙 X-1~X-4(공개 PoC 8건 정적 교차검증 + 공개 전 독립 검토 15건) → `d606850`.
2. 트랙 V-1~V-5: 판정 오라클을 verdict.v2(피해자 쪽 증거만으로 판정)로 재작성, 회귀 테스트 53건. 독립 검토 1차 22건(REQUEST CHANGES)·2차 14건·3차 13건(누적 49건) 반영. 시동 실행 v1~v7 — v4 에서 **측정기가 실험을 교란**(핫 패스에 넣은 로그 가지가 uncommon trap 이 되어 `patchBlob` 이 디옵티마이즈 → SIGSEGV 2/2). 계측 진단 1회에서 `kubectl exec` 스트림 절단을 만나 사전등록 §6 에 재실행 규칙 추가(데이터 수집 전). → `5b9e2c2`.
3. 사전등록 잠금 `63a646d` → **캠페인 1**(12/03 00:11~03:54Z): 89항목 뒤 마지막 항목에서 하네스 실패 3회 연속(공격자 출력을 받던 `kubectl exec` 장수 스트림이 공격 중간에 멈춤 — 피해자·공격자는 정상, 원인 미확정) → 중단 exit 5 → **HOLD**(성공률 갱신 없음, 산출물 92run 은 HOLD 폴더에 분석 제외 기록).
4. 러너 수정(공격자를 파드 안에서 분리 실행·파일 로그·짧은 exec, 상한 래퍼) → 4차 초점 검토 11건(그중 "kubectl 은 SIGALRM 을 무시해 상한이 아니었다" — 처음엔 `alarm` 로 구현했다가 루프백으로 확인하고 perl 래퍼로 교체) 반영 → 재잠금 `e61dbf7`. 사전등록 본문은 건드리지 않고 Deviation D-1·D-2 만 기록.
5. **캠페인 2**(12/03 05:00~07:49Z): 90/90 유효. 취약 3칸 10/10 [0.72, 1.00], 대조 6칸 유지. 구현자가 5차 검토 **전에** 원자료 902파일을 로컬 커밋(`d02fb7d`, 미푸시)했다 — 검토자 첫 실행이 할당량 한도로 중단되는 동안의 증거 보존 조치(계획 §6 "감사를 마친 뒤 커밋·공개"의 "커밋"과 어긋나는지 판단 대상). 5차 검토 9건(반드시 수정 2 — 결과 문서의 run 수 표기 오기) 반영 후 공개 `b478573`.
6. Issue #2 체크란 6건 체크 + 완료 댓글(이슈는 열어 둠). 트랙 X-5(방어자 가이드 v7·모니터링 체크리스트) → 트랙 X-6 독립 Reviewer(Issue #3 6관점 교차 게이트): **GO(측정 조건으로 한정) + HOLD(실서비스 일반화·그 밖 환경) + PIVOT 유지**, 지적 22건(반드시 수정 3). 새 발견 — **체인 5 PASS 도 위조할 수 있다**(트랙 V 3차 검토 #5 와 Issue #2 완료 댓글의 "체인 5·6 은 불가"는 체인 5 에 대해 틀렸다. V-6 산출물은 해당 없음). 커밋된 hs_err 전문 2파일의 랩 암호 평문(마스킹), 레거시 표기 정정(CDS 끔 "6/6 정상"·"17/17"·"23개 실행분"), 계획 §9-1 대체 절차(정식 실험 hs_err 6건 원본 없음 → "저장소에서 미확인" 표시 + `.gitignore` 예외) → `13fd94b`. Issue #3 체크란 7건 + 판정 댓글, Issue #2 정정 댓글 → 기록 `fb346ea`.
7. 구현자가 자기 오류로 기록한 것: 감사 기록(`research/reviews/2026-12-05-x6-cross-gate-review.md` §5)·`exploit/results/README.md`·HANDOFF 의 정정 표기 참조. 예 — 검토 중 스크래치 파일을 잘못 덮어씀, 마스킹 출력용 정규식이 맞지 않아 이미 공개된 일회용 랩 암호 값이 도구 출력에 두 번 찍힘, 감사 기록 초안의 확인 안 된 설명, 결과 문서의 run 수 오기(5차).

## 해야 할 일 — 지난 회고와 같은 구조로 (`META-REFLECTION-2026-12-02.md` 의 절 순서·표 형식)
1. **핵심 결론**(4~6줄)·**라운드 구조**(R1~R10 표 — R10 행을 채운다).
2. **점검 ① 반복되는 미스 패턴:** 지난 회고의 여섯 패턴(오라클 혼동 / 단일 조건 → 일반화 / 선공개·후감사 / 증거가 저장소에 안 남음 / 확인 편향 / 기기 간 비가시성)이 R10 에서 재발했는가 — 각각 사례·증거(파일:줄·커밋)·횟수로. 재발한 것과 막힌 것을 구분하라. R10 에 새로 나타난 패턴도 적는다(후보 — 참 거짓을 산출물로 가려라: 장수 `kubectl exec` 스트림 정지가 시동 실행 중 1회 보였지만 재실행 규칙으로만 다뤄졌고 캠페인 1 마지막 항목에서 재발함(시동 실행은 `exploit/results/rce-shake-*` 35회); "불가"류 서술이 검토 세 차례를 뚫고 남음(체인 5 위조); 문서의 낡은 수치가 결과 문서를 갱신할 때 함께 갱신되지 않음(23건·6/6·17/17·16~17초); 계기 원자료의 마스킹 범위 누락(hs_err-full); 검토 중 발견한 오류를 해시 대조를 위해 검토 뒤에 고침; 검토자 할당량 중단).
3. **점검 ② 등록만 되고 안 닫힌 것:** 지난 회고의 권장 실행 순서 P0-1~P2-11 을 하나씩 추적 — 수행됐는가(커밋·문서 위치), 안 됐다면 왜, 지금 상태는. 다음도: PI-4(공개 범위 — "현행 유지로 해석해 기록"일 뿐 확인 아님), PI-6 KISA(에이전트 불개입), 정식 실험 hs_err 6건(계획 §9-1 — 대체 절차로 닫혔는지), README 3행 이메일, 기존 원자료·git 히스토리의 내부 주소와 암호 값, 러너의 단발 증거 호출 상한·재시도(4차 지적 6), `decode id=` 줄 위조(피해자 수정), 체인 5 dispatcher 규칙, Issue #2·#3 닫기(PI), 다른 JDK 빌드·CDS 끔·원격 실행의 레거시 상태, 계획 v2.1·v2.2 와 사전등록 이전 기록의 독립 검토(HANDOFF "독립 검토 대기").
4. **점검 ③ 뽑혔으나 재적용 안 된 교훈:** 지난 회고의 8행과 교훈 후보 C-1~C-5 를 R10 산출물에 적용해 참/거짓 양성을 표시한다(Experience Replay).
5. **여섯 관점의 판정** 표(실험과학 / 런타임·도메인 / 수학·제어이론 / 취약점·도메인 / 통계·인과 / 발견 에이전트) — 직접 확인한 근거·숨은 전제·판별 실험·판정(P0/P1/P2/PASS).
6. **가장 중요한 교차 모순**(가설·대립 설명·판별 실험·다음 조치) — 지난 회고의 "범위 선언 vs 발견"이 PI-4·PI-5 기록으로 닫혔는지도 포함.
7. **유효성 게이트(주장별):** 체인 5·6 성공 수치(V-6: 17.0.21+9·CDS 기본 10/10 ×3, [0.72, 1.00])가 이제 어느 게이트까지 통과하는가 — G1~G7 을 산출물로 직접 확인해 적는다. **재실행:** `python3 -B research/analysis/v6_summary.py` 를 돌려 결과 문서 §3.1 표와 맞는지, 원장(`exploit/results/v6-campaign-20261203-140035.tsv`) 90행의 sha256 을 기록한다(`review-record.json`). 회귀 테스트 53건도 돌린다. 재판정(판정기 `judge()` 를 원자료에 다시 적용)은 선택 — 한다면 `python3 -B` 로 import 하고 결과를 `verdict.json` 과 비교.
8. **발견한 주장-산출물 불일치(G7):** 문서의 수치·서열·시각이 산출물·git 역사와 다른 곳을 전부 찾는다(커밋 메시지·HANDOFF·README·결과 문서·가이드·체크리스트·감사 기록·이슈 댓글 대상). **이미 알려져 정정된 것과 아직 안 정정된 것을 나눠 적는다.**
9. **권장 실행 순서**(P0/P1/P2 — 누가·무엇을·어느 파일에서), **교훈 후보(독립 검증 전까지 후보)**, **범위·출처**.

## 산출
- `/tmp/meta-reflection-2026-12-05/META-REFLECTION-2026-12-05.md` — 지난 회고 보고서와 같은 절 구조·표 형식(한국어). 기준 HEAD(짧은 해시와 전체 해시)·접근 범위·기록 시점을 머리에 적는다.
- `/tmp/meta-reflection-2026-12-05/review-record.json` — 지난 회고의 `research/meta-reflection-2026-12-02/review-record.json` 과 같은 열(experiment_id·hypothesis_id·source_commit·competing_hypotheses·predictions_before_run·predictions_frozen_before_run·query·gates·outcome·model_update·next_query_reason·conclusion_scope·target_premises·claimed_algorithm_effect·treatment_activated)로 이번 재집계의 증적 등록.
- `/tmp/meta-reflection-2026-12-05/v6_summary_rerun.md` — 재실행 출력 원문(테스트 결과 포함).
- 같은 내용을 최종 답변으로 돌려준다. 확실하지 않은 것은 "확인 못 함"으로 적는다. **끝에** (가) 저장소에 새 파일(바이트코드 캐시 포함)을 만들지 않았는지 — `git -C <저장소> status --short` 가 빈 출력인지, (나) 작업 트리 해시 비교 결과 — 시작 목록 `hashes-start.txt` 와 같은 명령(`git ls-files -z --cached --others --exclude-standard | xargs -0 shasum -a 256 | sort -k 2`)으로 다시 계산해 `diff` 가 0줄인지, (다) 검토 중 당신이 낸 오류와 범위 밖이었던 것을 적는다.
