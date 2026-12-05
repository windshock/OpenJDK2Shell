> **등록본 (2026-12-05)** — 트랙 X-6 검토 지시서(구현자가 검토자에게 준 것). 마스킹만 하여 옮겼다.

# 독립 검토 지시서 — 트랙 X-6: 독립 Reviewer (Issue #3 6관점 교차 게이트) (2026-12-05)

당신은 **독립 Reviewer**다(구현자와 컨텍스트가 분리된 새 검토자). Issue #3 §4 의 여섯 번째 작업 — "**독립 Reviewer**: 각 repo별 소스/실험/주장 등급의 불일치를 교차 검토하고, #2 오라클이 미완성이면 새 RCE 성공률 주장을 **HOLD**" — 과 §5 "6관점 교차 게이트"를 수행한다. 산출은 Issue #3 수용 기준에 따른 **GO / HOLD / PIVOT** 판정과 그 근거다.

저장소 `<저장소>` (심볼릭 링크 `<저장소-링크-경로>`도 같은 곳). `main` HEAD `b478573` 위의 커밋되지 않은 작업 트리(트랙 X-5 변경: `DEFENDER-GUIDE.md` v7, `MONITORING-CHECKLIST-2026-11-25.md`, `HANDOFF.md`)가 대상이다.

할당량 한도로 중단될 수 있다 — 보고서는 절마다 `/tmp/track-x-review6/report.md` 에 덮어써 저장하고, 도구 호출은 크게 나누지 말고 확인한 것부터 차례로 적어 두라.

## 경계
- 저장소는 읽기 전용. git 은 읽기 전용 하위 명령만. **파일을 고치지 않는다.** `kubectl`·클러스터·네트워크 접근 금지(Issue 본문은 `/tmp/track-x-review6/issue2.md`·`issue3.md` 에 저장해 두었다 — 댓글은 0건이다). 공격자·러너·구동 스크립트·외부 PoC 실행 금지(공개 PoC 는 `NOT_TESTED` 로 남는다).
- 실행해도 되는 것: `python3 -B exploit/tests/test_verdict.py`, 집계 스크립트(읽기만), `/tmp/track-x-review6/` 안의 스크립트에서 `exploit/verdict.py` 함수 호출. 저장소 파이썬을 import 할 때는 반드시 `-B`. 그 밖의 파이썬은 `python3 -I -B`. 스크래치는 오직 `/tmp/track-x-review6/`.
- 시작·끝에 작업 트리 전체의 sha256 목록을 비교한다. 보고서는 중간중간 부분 저장한다.

## 읽을 것
- 계획 `RESEARCH-PLAN-2026-12-01.md` §4(트랙 X)·§6(게이트)·§7(체크리스트 매핑)
- `research/PUBLIC-POC-CROSSCHECK-2026-12-02.md` (X-1~X-4: 증거 행렬·용어·대조군 감사·JDK별 일반화 표·체인 5·6 조건별 표) + 그 검토 기록 `research/reviews/2026-12-02-crosscheck-review.md`
- `research/PREREG-V6-2026-12-02.md` · `research/RESULTS-V6-2026-12-03.md` (V-6) · 검토 기록 `research/reviews/2026-12-02-track-v-review.md` (1~5차)
- `README.md` 결과 분류표 · `exploit/E2E-EXPLOIT-SUITE.md` · `DEFENDER-GUIDE.md` (v7) · `MONITORING-CHECKLIST-2026-11-25.md` · `CORRECTION-3.md` · `ESCALATION-STATUS-2026-11-18.md`
- 판정기·테스트: `exploit/verdict.py`, `exploit/tests/test_verdict.py`

## 해야 할 일
**A. Issue #2 오라클의 완성성.** 실행 계약 6건(체인별 독립 판정 정의 / 독립 Oracle / 신선도·증거 보존 / 명시적 결과 집합 / 분리 실행과 대조군 / 오탐 회귀 테스트)과 수용 기준(PASS·HOLD·GO)이 코드·기록·산출물로 성립하는가. 미완성이면 새 RCE 성공률 주장은 HOLD 다 — 어디까지 완성됐고 무엇이 남았는지(예: `decode id=` 줄 위조 가능성, 단발 증거 호출의 상한·재시도)를 구분해서 적으라.
**B. 레포별 등급 일치.** 증거 행렬의 8개 외부 레포 + 자사 체인 5·6 에 대해, 한 문서가 매긴 등급(`TRIGGER_ONLY`·`MEMORY_CORRUPTION`·`LAB_INFOLEAK`·`LAB_RCE_APP_SINK`·`LAB_RCE_JVM_PRIMITIVE`·`REAL_APP_DOS`·`REAL_APP_RCE` 등)이 다른 문서(README·E2E·가이드·체크리스트·결과·정정문)에서 어긋나지 않는지. 같은 대상이 문서마다 다르게 불리는 곳, 등급 근거(코드 줄)가 실제 코드와 다른 곳, 증거 없는 홍보 문구가 사실로 승격된 곳을 찾으라.
**C. 6관점 교차 게이트** (Issue #3 §5 표 그대로): 관점별로 반례를 찾고 결정을 내린다 — 실험과학 / JVM 런타임 / 수학·제어 / 취약점 연구 / 통계·인과 / Discovery agent.
**D. 자사 주장의 증거 연결.** V-6 의 새 수치(17.0.21+9·CDS 기본: 체인 5 10/10, 체인 6 oracle 10/10, 빌드 상수 10/10, 95% Wilson [0.72, 1.00]; 완화·패치 6칸 대조 유지)가 Issue #2 오라클과 독립 재현·독립 검토에 연결돼 있고, 레거시(오라클 보강 전) 수치와 합산되거나 나란히 비교되지 않았는가. 캠페인 1(HOLD)이 어느 주장에도 쓰이지 않았는가. "성립한 환경 / 성립하지 않았거나 시험하지 않은 환경"이 문서에서 명료하게 갈라지는가.
**E. 제약.** `exploit/E2E-EXPLOIT-SUITE.md` 의 실제 서비스 미검증·JDK 한계 문구가 삭제되거나 약화되지 않았는가(`git diff 63a646d -- exploit/E2E-EXPLOIT-SUITE.md` 로 볼 것).
**F. 방어자 문서(X-5).** `DEFENDER-GUIDE.md` v7·`MONITORING-CHECKLIST` 의 새 수치가 `RESULTS-V6` 과 일치하고 결과보다 크지 않은가(특히 10/10 의 뜻, N=10, "손상 뒤 GC 없는 구간", 랩 모델).
**G. 공개 위생.** 바뀐·새 파일에 토큰·암호·이메일·홈 경로·내부 주소.

## 산출
`/tmp/track-x-review6/report.md` (같은 내용을 최종 답변으로). 한국어.
1. **판정**: Issue #3 수용 기준에 따른 `GO` / `HOLD` / `PIVOT` + 한 줄 이유. Issue #2 오라클 완성성 판단(완성/부분)과 새 RCE 성공률 주장의 상태(승인/HOLD).
2. **6관점 게이트 표**: 관점 · 확인할 반례 · 찾은 것(파일:줄) · 결정.
3. **레포별 등급 일치표**: 레포 · 증거 행렬의 등급 · 다른 문서의 표기 · 일치/불일치.
4. **종료 질문에 대한 답**(Issue #3): "어떤 추가 전제를 제거했으며, 그 사실을 어느 JVM/앱에서 독립 증거로 보여줬는가?" — 문서상 증거로만.
5. **지적 목록**: 표(# · 심각도 MUST-FIX/권장/참고 · 위치 · 요지 · 제안 · 실현 가능성).
6. **확인한 것 / 확인하지 못한 것 / 검토 중 내가 낸 오류 / 작업 트리 해시 확인.**
