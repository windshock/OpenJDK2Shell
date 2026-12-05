# HANDOFF — 신규 세션 인계 문서

> **⚠ 2026-11-23 정정 반영** — `CORRECTION-3.md` 참조 (정정 전 문장은 그 문서에 원문 보존).


작성: 2026-11-18 오전 · 갱신: 2026-11-18 저녁 (§6 전 과제 완수 + E2E JVM 크래시(DoS) 재현 + 관제 공유 pcap)

## 0. 현재 상태 (2026-12-05 갱신 — 이 절이 최신)

> **한눈에 (2026-12-05):** 계획 v2.2 의 실행 단계는 끝났다 — 트랙 V-1~V-6 · X-1~X-6 · 메타-회고 R10(`META-REFLECTION-2026-12-05.md`) · 계획·사전등록 이전 기록·12/02
> 메타-회고 수치의 독립 재검. 원격 `main` 의 끝은 `f830401`. **에이전트가 계획 안에서 더 할 일은 없다.** 남은 것은 전부 PI 결정이다 — (a)~(e) 는 이 절의
> "PI 결정 항목", KISA 발송은 PI-6. 다음 캠페인을 돌리려면 먼저 계기 보강 ①·② 를 하고(뒤에 캠페인 2 90건을 재판정해 변화가 0인지 확인) 재검토·재잠금해야
> 한다. 실서비스 일반화와 그 밖 환경의 성공률은 HOLD 다.

### 12/02 — PI 결정: 계획 v2.2 승인 (KISA 발송 제외), 실행 착수

- **지시 (PI, 12/02):** "보고서 자체 저장소에 넣어야지. 그리고 KISA 발송말고 모두 승인한다. 계획에 따라 쭉 진행해라."
- **PI 결정** (계획 §2, 해석이 들어간 곳은 그렇게 적었다):

| ID | 결정 |
|---|---|
| PI-1 | (a) SCOPE 마감 — H1은 "판정 불가"로 기록 |
| PI-2 | 선행연구 비교표 작성 — 트랙 X-1의 관측 연구 행으로 |
| PI-3 | E-1·E-2 기본 OFF 유지 |
| PI-4 | 현행 공개 상태 유지로 **해석**해 기록 — 무기화 코드의 공개 유지를 별도로 확인받은 것은 아니다 |
| PI-5 | 체인 5·6 범위 소급 승인 — 트랙 V-6은 기존 체인의 판정 검증으로 한정 |
| PI-6 | KISA 회신 발송은 PI가 직접 처리 (에이전트 불개입). 초안 반영 여부 미정 |

- **승인된 로컬 정리 (이 PC):** 사전등록 이전 자료 백업 폴더 삭제 · 휴지통 업무 문서 35개 삭제 · Homebrew 옛 설치 버전 정리.
- **실행 기록 (계획 §5·§9 순서):**
  - 로컬 정리 완료 — 백업 폴더 204MB(저장소 선별본 119개 확인 뒤) · 휴지통 35개 16MB · Homebrew 옛 버전 17건 약 1.0GB.
  - **트랙 X-1~X-4 완료 (정적)** → `research/PUBLIC-POC-CROSSCHECK-2026-12-02.md`. 외부 PoC 8건을 Issue #3이 고정한 커밋에서 읽어 등급을 매겼다(실앱 원격 RCE 0건).
    선행연구 비교표(PI-2)와 체인 5·6 조건별 표를 넣었다. 공개 전 독립 검토(APPROVE WITH FIXES) 지적 15건을 반영했다 — `research/reviews/2026-12-02-crosscheck-review.md`.
    루트 README 결과 분류표에 등급 열을 더하고 합산 수치를 조건별 수치로 바꿨다. 오라클 빈틈 두 가지(루프백 run의 토큰 경로, `/ops/jobs` 미집계)를 트랙 V-2·V-3로 넘겼다.
  - **트랙 V-1~V-5 구현 (12/02 오후):** 판정 오라클 — 새 성공률은 공격자 출력이 아니라 피해자 쪽 증거로만 말한다 (Issue #2).
    - 판정기 `exploit/verdict.py` (**verdict.v2 — 피해자 쪽 증거 우선**): 체인별 `PASS/FAIL/INVALID/NOT_TESTED`와 생존을 별개 축으로, 러너가
      공격자 밖에서 수집한 피해자 증거(run 고유 마커 파일·피해자 로그 원시 줄·러너 직접 읽기·운영 토큰 지문)만으로 정한다. 공격자의 종료코드 42·
      `VERDICT-SUMMARY`는 주장으로서만 대조한다 — 증거가 성립하면 공격자가 `FAILED`라고 써도 PASS, 주장만 있으면 INVALID.
    - 피해자 `src/J4sRceVictim.java`: 증거용 로그 줄(dispatcher 성공 호출·권한 경로의 명령과 토큰 지문·작업 실행·64KiB 너머 PATCH).
      **`patchBlob`은 HEAD 원문 그대로** (이유는 아래 교란 사례). 러너: 운영 클라이언트를 별도 `ops` 컨테이너로, 준비 전에는 공격 시작 안 함,
      공격 종료 10초 뒤 생존 확인, 피해자 시계로 마커 신선함. 회귀 테스트 `exploit/tests/test_verdict.py`(53건). 집계는 구형·verdict 두 표.
    - **1차 독립 검토 REQUEST CHANGES 22건** — 권한 경로가 만든 체인 6 마커를 구별 못 함, 증거가 성립해도 공격자 주장 때문에 FAIL, 집계 빌드 조회
      뒤집힘, 빈 토큰 지문 상수 등. 전부 반영했다. 기록 `research/reviews/2026-12-02-track-v-review.md`.
    - **측정기가 실험을 교란한 사례 (시동 실행 v4):** 피해자 `patchBlob` 안에 넣은 조건부 로그 가지가 웜업 중 한 번도 실행되지 않아 uncommon trap 으로
      컴파일돼 있었고(C2 `patchBlob` nmethod — hs_err 의 Deoptimization events), 익스플로잇 첫 PATCH 가 그 가지를 타며 디옵티마이즈 → 두 번째 PATCH 가
      인터프리터에서 돌며 SIGSEGV (2/2 재현). 11/25 기록 "손상 뒤 한참 지나거나 큰 반사 작업 뒤의 첫 PATCH는 해석 실행으로 죽는다"와 같은 메커니즘.
      `patchBlob`을 원문으로 되돌리고 로그를 호출자의 말단 메서드로 옮긴 뒤 v5~v7 취약 10 run 에서 크래시 0. **교훈: 핫 패스에는 가지를 추가하지 않는다 —
      시동 실행 없이 V-6 에 들어갔다면 체인 6 이 0/10 으로 측정됐을 것이다.** 시동 실행 산출물 `exploit/results/rce-shake-*` (측정 아님, 집계 제외) —
      경과 `exploit/results/README.md`.
    - **2차 독립 검토 (12/02 심야) APPROVE WITH FIXES** — 1차 22건 중 20건 닫힘·2건 부분. 새 지적 14건(반드시 수정 3: 구동 스크립트의 이미지 digest 형식
      불일치로 첫 run 에서 중단, 집계 분모가 사전등록과 다름, 대조 조건의 피해자 사망이 중단 규칙에 없음)을 전부 반영. 같은 날 계측 진단 1회
      (`rce-shake-diag-deopt-*`, PrintCompilation)로 JIT 구조를 확인하고(첫 64KiB 너머 PATCH 는 tier-3 `patchBlob` nmethod 에서 실행, `patchBlob` 자체
      nmethod 는 run 내내 디옵티마이즈되지 않음), 그 run 에서 `kubectl exec` 스트림 리셋(공격자 출력 절단)이라는 하네스 결함을
      만나 사전등록 §6 에 재실행 규칙을 추가했다(데이터 수집 전). 시동 실행 v7 — 체인 6 빌드 상수 방식 2/2 PASS. 기록은 같은 파일의 "2차 검토" 절.
    - **3차 확인 검토 (12/03 오전, 새 검토자) APPROVE WITH FIXES** — 2차 14건 중 13건 닫힘·1건 부분. 새 지적 13건(반드시 수정 1): 내가 2차 뒤에 넣은
      "probe 뒤 절단은 피해자 증거로 판정" 규칙이 쓰기 증명 오보고·거짓 FAIL 을 낼 수 있어 **피해자가 살아 있으면 probe 앞뒤 할 것 없이 하네스 실패(재실행)** 로
      바꿨고, 커밋 뒤에는 못 고치는 사전등록의 수치·서술 오류(취약 run 수·디옵트 수·C2 `handleBlob` 타임라인·소요 시간)를 로그대로 정정했다. 집계 스크립트의
      보고 결함 8건, 구동의 셸 환경 변수 상속, `decode id=` 줄 위조 가능성 서술도 고쳤다(피해자 변경은 V-6 뒤). 세 차례 지적 49건 전부 반영.
  - **트랙 V-6:** 사전등록 `research/PREREG-V6-2026-12-02.md` — 9칸(3조건 × 체인5·체인6-oracle·체인6-빌드상수) × N=10 = 90 run, 10블록 무작위(seed 20261202),
    구동 `exploit/v6_campaign.sh`, 집계 `research/analysis/v6_summary.py`. 사전등록·스케줄·측정기는 데이터 수집 전에 커밋한다(`63a646d`).
    - **캠페인 1 (12/03 00:11~03:54Z) → HOLD.** 89항목까지 이상 없이 진행되다가 마지막 항목에서 하네스 실패 3회 연속(출력 스트림 절단)으로 중단(exit 5).
      원인은 측정기: 러너가 공격자의 표준출력을 `kubectl exec` 스트림으로만 받았는데 그 스트림이 공격 중간에 멈추고 16~17분 뒤에야
      끊어졌다(피해자·공격자는 정상 — 운영 클라이언트 폴링 200 지속, GC 패턴 동일. 스트림이 멈춘 까닭 자체는 미확정 — 가장 가능성
      높은 설명은 작업 PC↔API 서비스 장수 연결 문제). 사전등록 §5 HOLD 행대로 **성공률을 갱신하지 않는다.**
      89 run 은 `exploit/results/hold-v6-campaign1-20261203/` 에 측정기 조정 기록으로 보존(어느 집계에도 넣지 않음). 러너만 고쳤다
      (공격자를 파드 안에서 분리 실행·로그는 파일로 남기고, 상한에 TERM→KILL 하는 래퍼로 감싼 짧은 exec 로 종료 확인·복사 — 처음의
      alarm 방식은 kubectl 에는 상한이 아니었다는 4차 검토 지적 1 을 루프백으로 확인하고 교체), 시동 실행 v8 5회·v9 2회·v10 2회 확인,
      사전등록 Deviation D-1(재실행)·D-2(§1 digest 오탈 정정 기록) 기록. **4차 초점 검토(12/03, 새 검토자) APPROVE WITH FIXES**
      — 11건(반드시 수정 없음): 지적 1~5·7·8 반영, 6(단발 증거 호출의 시간 제한·재시도 — 캠페인 2 뒤)·9·10 은 기록·판단 보류.
      기록 `research/reviews/2026-12-02-track-v-review.md` 4차 절. 경과 `research/RESULTS-V6-2026-12-03.md`.
    - **캠페인 2 (12/03 05:00:35~07:49:24Z, 잠금 `e61dbf7`) 완료 — 90/90 유효.** 재실행·하네스 실패·INVALID·피해자 사망 0(중단 규칙 발동 없음).
      사전등록 §5 결정 규칙: 취약 3칸(Temurin 17.0.21+9·CDS 기본) **체인 검증됨(이 조건에서)** — 체인 5 10/10, 체인 6 oracle 10/10, 체인 6 빌드
      상수 10/10, 95% Wilson [0.72, 1.00](PASS run 등급 `INDEPENDENTLY_REPRODUCED`, 판정 근거는 공격자 밖의 피해자 증거). 완화 3칸·패치 3칸
      **대조 유지**(손상 0·세 축 NOT_TESTED·생존 10/10). 쓰기 증명 10/10. 한계: 랩 모델·칸당 N=10(통과율의 95% 하한 0.72)·손상 뒤 GC 없는 구간
      (트리거가 공격자의 groom 이 일으킨 young GC 직후라 30run 모두 GC 가 없었던 구간 — GC 뒤는 시험 안 함)·다른 빌드·CDS 끔·원격은 범위 밖.
      캠페인 1 과는 합산·비교하지 않는다. 공개 전 산출물 대조 — 디스크 판정 90건 재판정 일치, 원장↔run 디렉터리↔스케줄 90/90.
      **5차 독립 검토(12/04, 새 검토자 — 원자료에서 직접 재계산) APPROVE WITH FIXES** — 지적 9건(반드시 수정 2: 결과 문서의 run 수 표기
      오기. k/n·Wilson·판정·run별 증거·잠금 무결성은 모두 맞다는 확인). 전부 반영하고 공개했다. 검토자 첫 실행이 할당량 한도로 중단돼
      같은 검토자가 이어서 완료(저장소 변경 없음). 기록 `research/reviews/2026-12-02-track-v-review.md` 5차 절.
      결과 `research/RESULTS-V6-2026-12-03.md` §3(독립 검토 §3.6).
    - **다음 캠페인 전 계기 보강 목록** (판정기·러너·피해자 — 고치면 재검토·재잠금·시동 실행을 다시 한다. V-6 계기의 동작 코드는 그대로
      두었다. 단 `exploit/verdict.py` 는 모듈 docstring 의 "알려진 한계" 서술만 고쳤다(12/05 — 함수 코드는 잠금 때와 같다). 그래서 지금은
      `git diff e61dbf7 -- exploit/verdict.py` 가 빈 출력이 아니다. 캠페인 2 와 두 차례 검토 때는 비어 있었다 — RESULTS-V6 §3·§3.6):
      ① 체인 5 판정에 dispatcher 규칙 — 캐너리 경로·문구를 언급하는 dispatcher 호출이 있으면 INVALID(+회귀 테스트). ② `decode id=` 줄 이스케이프
      (피해자 `putBlob` 의 로그 줄을 `handleBlob` PUT 가지로 — 핫 패스 9개 메서드는 그대로). ③ 러너의 단발 증거 호출(`get pod`·`VIN`·`vhttp`·
      `logs`·ops.log 복사)에 시간 상한·재시도(4차 검토 지적 6 — 스트림 정지를 만나면 INVALID·digest 불일치로 HOLD 가 날 수 있다).
      ④ 체인 6 PASS 에 피해자 PATCH 기록(블롭 할당 밖 쓰기) 요구. ⑤ 마커 신선함의 상한(미래 시각 mtime 도 지금은 PASS)과 판정기의 조건(`mode`)
      검사 — 대조 돌파 중단은 구동 스크립트에만 있다. ⑥ hs_err-full 복사본의 암호 마스킹(러너는 `ops.log`·`victim.log` 만 마스킹).
      ⑦ 공격자 끝줄의 "CVE-2026-114938 alone" 문구를 체인별로 구분(체인 5 run 에도 찍힌다).
    - **PI 결정 항목:** (a) **공개 위생** — 이미 공개된 원자료의 내부 주소(텍스트 로그 7개·pcap 10개 — REMOTE 실험의 작업 PC·노드·파드
      주소)와 git 히스토리에 남은 문서 주소(12/03 커밋에서 문서는 역할 이름으로 바꿈), v4 시동 실행 hs_err 2파일에 있던 랩 운영 암호 값
      (12/05 정방향 마스킹 — run마다 새로 만든 일회용 값이었고 파드는 삭제됨), `README.md` 3행의 "담당" 이메일(첫 커밋부터 있는 소유자
      연락처 — 그대로 둠), 캠페인 2 원자료의 노드 이름(사전등록에 이미 공개)·일회성 pod UID(조치 없음 — 5차 검토 지적 9), 노드·클러스터 이름의 공개 유지
      여부(사전등록·이 문서 §2·메타-회고 증적 스크립트에 평문 — 12/05 검토자 보고서 등록본에서만 가렸다, 독립 검토 B-5). 정방향 마스킹은
      했고 히스토리 재작성·강제 푸시는 PI 만 한다. (b) PI-4 공개 범위의 **명시적** 결정·기록(현행 유지로 "해석" 기록뿐 — 12/05 메타-회고 P0-1.
      PI-5 체인 5·6 범위의 "소급 승인"도 같은 성격이라 함께 확인 — 계획 §2 주석). (c) Issue #2·#3 닫기.
      (d) 수용 기준 문구의 해석 — 오탐 (c) 종료코드만 42 와 (e) 의 쓰기 키 누락 아형은 FAIL/INVALID 대신 NOT_TESTED 로 나온다("PASS 가
      아니라는 뜻"으로 충족 — 계획 V-5 완료 조건·Issue #2 PASS 문구와 표기가 다르다, X-6 지적 13). (e) 계획 §9-3 KISA 회신(PI-6).
    - **범위 밖(새 오라클로 재지 않은 조건 — HOLD):** 다른 JDK 빌드·CDS 끔·원격 실행·JDK 18 이상·실제 애플리케이션.
  - **트랙 X-5 (12/05) — 방어자용 결과.** `DEFENDER-GUIDE.md` v7: §3-F(시간 관계 — 트리거 뒤 2~3초 `touch <마커>` dispatcher 호출·16~18초 `/ops/exec`, 트래픽 형태,
    트리거 직전 young GC 후보 지표, 손상 뒤 GC 0회), §4-E·§5(완화·패치의 랩 대조 — 30run 모두 손상 없음·체인 미도달·생존), §4-E3 표(17.0.21+9·
    CDS 기본 oracle 10/10·빌드 상수 10/10, 95% 하한 0.72), §8(사전등록 검증의 범위, 체인 6 run 20/20 의 응답 본문 `Process[pid=`).
    `MONITORING-CHECKLIST-2026-11-25.md`: §2 끝(12/03 검증 3줄)·§5 표(응답·볼륨·적용 범위·"손상 뒤 GC" 행). 루트 README 결과표는 V-6 결과
    커밋(`b478573`)에서 반영했다. E2E 문서의 실제 서비스 미검증·JDK 한계 문구는 지우지 않았다(Issue #3 §4 마지막 항목).
  - **트랙 X-6 (12/05) — 독립 Reviewer(Issue #3 6관점 교차 게이트).** 구현자와 컨텍스트가 분리된 새 검토자(읽기 전용). 판정 **GO(측정 조건으로
    한정) + HOLD(실서비스 일반화·그 밖 환경의 성공률) + PIVOT 유지.** Issue #2 오라클은 완성(실행 계약 6건·회귀 테스트 53건·원자료 90건
    재판정 일치)이고, 새 성공률 주장은 V-6 측정 조건으로만 승인된다 — 그 밖 환경(다른 빌드·CDS 끔·원격·JDK 18 이상·실앱)은 HOLD.
    지적 22건(반드시 수정 3·권장 12·참고 7)을 문서에 반영했다. **새 발견: 체인 5 PASS 도 위조할 수 있다** — 손상으로 dispatcher 가
    `Runtime.exec` 이 된 상태에서 체인 5 캐너리 파일을 만들고 `ops exec` 기록 줄을 심으면 된다(판정기가 체인 5 에서 dispatcher 호출을
    보지 않음). V-6 산출물은 해당 없음(체인 5 run 10건의 dispatcher 호출 0건·로그 주입 0건). 그 밖: 커밋된 hs_err 전문 2파일의 랩 암호
    평문(마스킹), CDS 끔 "6/6 정상"·"17/17"·"23개 실행분" 등 레거시 표기 정정, 교차검증 문서 갱신(어휘표·외부 보고 6건·게이트 추록).
    기록 `research/reviews/2026-12-05-x6-cross-gate-review.md`. 같은 커밋에서 계획 §9-1(정식 실험 hs_err 6건)을 대체 절차로 닫았다 —
    원본이 이 기기에 없어 `RESULTS-2026-11-23.md` 서명 표의 스레드·si_code 를 "저장소에서 미확인"으로 표시하고 `.gitignore` 에 연구 데이터
    예외를 더했다. X-5·X-6·§9-1 변경분은 커밋 `13fd94b` 로 공개했다(반영 뒤 점검 — 회귀 테스트 53건, 공개 위생 스캔, 계기 변경 없음 확인.
    `exploit/verdict.py` 는 docstring 만 고쳐서 `git diff e61dbf7 -- exploit/verdict.py` 는 이제 빈 출력이 아니다).
  - **Issue #2 (12/04, 12/05):** 체크란 6건을 모두 켜고 근거 댓글을 달았다(구현 커밋·결과 커밋·HOLD 발동 사실·한계). **12/05 정정 댓글** —
    완료 댓글의 "체인 5·6 은 불가"가 체인 5 에 대해 틀렸다(위 X-6 의 새 발견. V-6 수치는 해당 없음) + 수용 기준 문구 주석(오탐 (c)·(e) 의
    아형은 FAIL/INVALID 대신 NOT_TESTED — PASS 가 아니라는 뜻에서 충족). **이슈는 열어 두었다 — PI 가 확인한 뒤 닫는다.**
  - **Issue #3 (12/05):** 체크란 7건(작업 6 + "E2E 문서의 실제 서비스 미검증·JDK 한계 문구를 지우지 않기")을 모두 켜고 X-6 판정 댓글을
    달았다(GO 측정 조건 한정·HOLD·PIVOT 유지, 종료 질문의 답, 정정 4건, 남은 HOLD 조건). 본문은 체크란 7줄만 바뀌었다. 제약 문항은
    첫 잠금 `63a646d` 이후 E2E 의 "입증하지 않은 것"·"피해자 모델과 전제 조건"·"정직한 한계" 절이 글자 단위로 같음으로 확인했다.
    **이슈는 열어 두었다 — PI 가 결정한다.**
  - **메타-회고 R10 (12/05, 독립 회고 수행자 — 기준 `fb346ea`, 트리거는 계획 §6 "트랙 V-6 종료"):** `META-REFLECTION-2026-12-05.md`, 증적
    `research/meta-reflection-2026-12-05/`(재실행 출력·증적 등록부·작업 트리 해시 목록·지시서·읽기 전용 스크립트 5개 — 새 위치에서 재실행해 원본 출력과
    같음을 확인). 저장소는 회고 중 읽기 전용이었고 작업 트리 해시 목록이 시작·끝에서 같았다. 핵심 — ① V-6 수치는 재실행·재판정 90/90·원자료 대조를
    통과(G1·G2·G4·G6 PASS, G3 은 이 데이터에서만 PASS, G5 는 유효 캠페인이 1회라 P2). ② 지난 회고 권장 순서: P0 3건 중 2건 닫힘. **P0-1 공개 범위
    (PI-4)는 "현행 유지로 해석해 기록"일 뿐 명시적 결정이 아니다 — 미결.** ③ 같은 미스 유형이 여섯 가지 모두 재발했다(오라클 혼동 2 — 그중 체인 5 위조
    서술이 세 차례의 검토를 통과 · 단일 조건→일반화 1 · 선공개·후감사의 변형 1 — Issue #2 완료 댓글 · 증거 미보존 3 — hs_err 원본·검토자 보고서
    원본·해시 목록 · 확인 편향 1 · 기기 간 비가시성 2) + 새 패턴 후보 7(N-1~N-7) + 교훈 후보 D-1~D-7. ④ G7 주장-산출물 불일치: "정정된 것 11건·
    미정정 5건"으로 적었는데, 등록 때 산출물로 대조하니 4건이 실재했다(README 3곳·계획 §3 진행 노트 — 등록 커밋에서 수정). 나머지 1건(이 문서의
    11/24 누계 "17/17")은 다른 수치라 오류가 아니었다(구성 주석을 더했다). 보고서의 잘못된 수치 1건(`e61dbf7` 변경 파일 수 831 → 929)은
    〔등록 정정〕으로 표시했다.
    **등록 때 함께 한 것(메타-회고 권장 중 실행자 몫):** 독립 검토자 보고서·지시서 원문의 마스킹 등록본 `research/reviews/reviewer-reports/`
    (원본은 작업 PC 의 임시 디렉터리에만 있었다), 작업 트리 해시 목록 저장, `OPS-SHARING` §3 에 실트래픽 오탐 미측정 명시(지난 회고 P2-9),
    `GOAL` §5 성공 정의에 "캐너리를 만든 경로 확인" 주석과 이 문서 §2-1 기기 의존 상태 절(지난 회고 P2-10).
  - **메타-회고 R10 권장의 처우:** PI 몫은 위 "PI 결정 항목" (a)~(e) 와 같은 항목이다(메타-회고는 공개 범위의 명시적 결정·히스토리에 남은 암호 값의
    처리를 P0 로, KISA 발송 여부 기록·Issue #2·#3 닫기를 P1 로 적었다). 실행자 몫은 계기 보강 ①·② 를 먼저(뒤에 캠페인 2 90건을 재판정해 변화가
    0인지 확인하고 재검토·재잠금), ③~⑦ 은 그 다음 — 새 캠페인을 돌릴지 자체는 PI 결정이다. 계획 v2.1·v2.2·사전등록 이전 기록·12/02 메타-회고
    수치의 독립 재검은 다음 항목에서 실행자가 아닌 검토자가 수행했다.
  - **독립 재검 + 메타-회고 등록분 공개 전 검토 (12/05, 실행자와 컨텍스트가 분리된 읽기 전용 검토자):** 12/02 메타-회고 권장 P1-7 과 계획 §6 의
    "독립 검토 대기" 항목(아래 12/01~02 절)을 닫았다. 대상 — 계획 v2.1·v2.2(`079f1a3`·`0a60aa0`·PI 결정 기록), 사전등록 이전 기록(`3e4d3c7`),
    12/02 메타-회고의 수치와 12/05 메타-회고의 인용, 그리고 메타-회고 R10 등록분(공개 전). 판정 — 등록분은 **푸시 가능(APPROVE WITH FIXES,
    반드시 수정 없음)**, 재검도 **APPROVE WITH FIXES(반드시 수정 없음)**. 재검으로 확인된 것 — `analyze.py` 재실행 A1 6/10·A2·A3·A4 0/10·Holm
    p=0.01625, 커밋 87개, 사전등록 이전 기록 45회 중 크래시 4·episode 36(크래시 2)·hs_err 7(6 + 1)과 귀속 오류 정정이 데이터 그대로, "분석 제외"
    지켜짐, PI-4 의 "해석" 표기가 맞다는 확인(PI-5 도 같은 성격), 계획이 금지한 일(새 체인 개발·사후 표본 선택)이 일어났다는 증거 없음.
    등록분의 공개 위생 — 새로 노출되는 자격 증명값·이메일·홈 경로·사설 주소 0건, 검토자 보고서 등록본 13쌍은 마스킹 외 변경 0건. 지적 19건
    (권장 6·참고 13)을 전부 반영했다 — 계획 §2·§3·§6·§7 의 정정과 주석(실행 계약 "같은 순서"는 5·6번이 맞바뀌어 있었다, 계획에 빠져 있던 12/02
    권장 P2-9~11 의 매핑, PI-5 주석, V-5 완료 조건의 현재 표기), 12/02 보고서·사전등록 이전 기록 README 의 정정 각주, 등록본의 부분 주소 1곳과
    심볼릭 링크 경로 토큰, `GOAL` §5 주석 문구(체인 5 는 dispatcher 경로를 보지 않는다), 메타-회고 보고서의 〔등록 정정 4~6〕. 기록
    `research/reviews/2026-12-05-plan-record-review.md`.
- **메타-회고 보고서:** `META-REFLECTION-2026-12-02.md`(R1~R9, `3a5056c`) · `META-REFLECTION-2026-12-05.md`(R10).

### 12/01~02 — 계획 v2.2: Issue #2·#3 반영, PI 미결 정리, 메타-회고 반영

- **계획 v2.2** → `RESEARCH-PLAN-2026-12-01.md`(12/01 v2.1, 12/02 v2.2). v2.0을 확장해 열린 이슈 셋을 한 실행 순서로 묶었다. 트랙 V(Issue #2, P0 — Chain 5/6 판정 오라클·독립 증거) → 트랙 X(Issue #3, P1 — 공개 PoC 8건 교차검증). PI 결정 대기 사항은 PI-1~PI-6로 정리했다.
- **상태:** 계획 문서만 작성. 우선순위·실행 순서는 제안 — PI 승인 대기. 이 계획으로 실행한 실험·코드 변경은 없다. Issue #2·#3 체크리스트는 전 항목 미착수.
- **v2.2 (12/02) — 메타-회고 반영:** 보고서 `META-REFLECTION-2026-12-02.md`(`six-lens-research-review` 모드 5)로 라운드 전체를 회고했다. 증적 등록부와 분석 재실행 출력은 `research/meta-reflection-2026-12-02/`에 있다. ① 실험 A는 커밋된 분석 코드·원시 데이터로 재현 확인(A1 6/10, A2·A3·A4 0/10, Holm p=0.0163) ② 정식 실험 hs_err 6건은 `.gitignore`에 걸려 미커밋 — 서명의 `SEGV_MAPERR`·`G1 Conc#0`은 저장소에서 미확인 ③ PI-4(공개 범위)를 트랙 V-6 착수 전 결정으로 옮기고 PI-5(체인 5·6 범위 승인 기록)·PI-6(KISA 회신 상태)를 추가 ④ 감사는 공개 전에, 목록은 파일로, 실행자와 검토자를 분리.
- **독립 검토 대기 (→ 12/05 해소):** 계획 v2.1·v2.2와 사전등록 이전 기록(`3e4d3c7`)은 실행자와 같은 에이전트가 작성했다 — 공개 전 독립 검토가 필요하다(계획 §6). **12/05:** 실행자와 분리된 검토자가 계획 v2.1·v2.2·사전등록 이전 기록·12/02 메타-회고 수치를 재검했다(APPROVE WITH FIXES, 반드시 수정 없음 — §0 의 "독립 재검" 항목, `research/reviews/2026-12-05-plan-record-review.md`). 문서는 이미 공개된 뒤라 사후 재검이다.
- **열린 이슈:** #1 (PI 결정 대기 — 권고 SCOPE 마감) · #2 (P0) · #3 (P1).
- **사전등록 이전 자료 (12/02 갱신):** 11/18~20 로컬 spring-lab 실행의 기록을 `research/data/legacy-spring-lab-2026-11-20/README.md`로 정리했다. Temurin 17.0.8+7 크래시 hs_err 7건(이 중 6건을 `git add -f`로 새로 추가), 오버나이트 캠페인 45회 중 크래시 4회, 탐색 실행 episode 36 중 크래시 2(무효 1). `episode_meta.json`의 크래시 귀속 오류(첫 트리거에서 사망했는데 attempt 1로 기록)는 README §3에서 정정했다. 크래시 없는 episode의 요청·GC 로그와 자체 빌드 JDK tarball은 보관하지 않았다.

### 11/25 — 체인 6 후속: `Runtime` 미러를 빌드 상수 없이 찾기, 랩 모델

- **결론:** `exploit/E2E-EXPLOIT-SUITE.md` 체인 6 후속. `--runtime-pick oracle`은 미러 상수(미러 거리·klass) 대신 victim에게 묻는다 — 후보 미러를 수신자로
  `Class.getDeclaredField("currentRuntime")`를 호출하고 응답의 `Field` 문자열로 선언 클래스를 확인한다. **JDK 17 라인 + CDS 기본 아카이브에서 11/11**,
  이중 한 번도 재지 않은 빌드(17.0.19+10 3회, 17.0.18+8 1회)는 무보정. 후보 9~11번째에서 찾고 체인 5·객체 간 쓰기도 같이 성공.
- 그 미측정 빌드는 기존 상수와 우연히 같아서 기존 방식도 됐다. 두 방식의 차이는 CDS를 끄거나(새 방식 최종 코드 0/3, 기존 0/1) JDK 21에서 나타난다.
- **남은 빌드 의존 — 슬롯 두 개:** `exec(String)`=16, `Class.getDeclaredField(String)`=139. CDS 아카이브가 고정하는 값이라 CDS를 끄면 실행 설정마다
  바뀐다(프로덕션 플래그 JVM에서 16은 `freeMemory()`). JDK 18 이상은 기본 리플렉션이 메서드 핸들 기반(JEP 416)이라 호출 시점에 슬롯을 읽지 않는다.
  JDK 21.0.13+9는 취약점은 그대로 있고(`f071` length 손상), 레거시 접근자 플래그 + 슬롯 147이면 1/1(dev 랩).
- CDS를 끈 실행에서도 체인 5(토큰 → `/ops/exec`)와 객체 간 쓰기는 정상.
- 같은 작업에서 확정한 것: 접근자는 `root`에 공유돼 15번 넘으면 이름 기준 생성 접근자로 바뀐다(둘 다 되돌린다) · 인자 0개 메서드는 수신자에 인자가
  들어간다(`reflection.cpp`) · 손상 뒤 한참 지나거나 큰 반사 작업 뒤의 첫 PATCH는 해석 실행으로 죽는다 · 엉터리 슬롯 호출 한 번에 victim이 죽는다.
- 변경: `exploit/j4s_rce.py`(`--runtime-pick oracle`·`--exec-slot`·`--gdf-slot`), `j4s_rce.sh`(`img` 모드, `ATK_ARGS`, `EXTRA_JVM`, 크래시 요약 저장),
  `lab_rce.sh`(start가 `DEVFLAGS`를 넘김 — 전에는 정의만 되고 안 쓰였다), `src/J4sRceVictim.java`(dev `/dev/label`, 핸들러가 던진 예외의 원인 로그),
  신규 `runtime_study.sh`. 산출물: `results/rce-*-20261125-*`, `results/runtime-struct/`(17.0.21+9·17.0.8+7·CDS 끔 라벨 대조 데이터).
- **대응 자료 갱신 (11/25):** `DEFENDER-GUIDE.md` v6 — §3-F 코드 실행 단계 지표(응답 본문 `Process[pid=`, 실패한 호출의 예외, 캡처 한계),
  §3-A 자식 프로세스(셸 없는 직접 실행), §4-E3 완화가 아닌 것(`-Xshare:off`·JDK 18 이상 리플렉션 설정), 버전·날짜 표기.
  `MONITORING-CHECKLIST-2026-11-25.md` 신설(인프라·관제용). 같은 날 main을 `rce-chain5-6`까지 fast-forward.

### 11/24 — 체인 6: Java4Shell → 메모리 손상만으로 JVM 코드 실행, 랩 모델

- **결론:** `exploit/E2E-EXPLOIT-SUITE.md` 체인 6. 토큰도 권한 인터페이스도 없이, OOB 읽기로 힙의 `Method`·`Runtime.class` 미러·`Runtime` 인스턴스를
  찾은 뒤 OOB 쓰기 3건(각 4바이트)으로 그 `Method`를 `Runtime.exec(String)`으로 바꾸고 무해한 핸들러(`/actions/upper`)을 호출 → JVM이 명령 실행.
  취약 JDK **8/8**(17.0.21+9 6/6 — 원격 1회 포함, 17.0.8+7 2/2), 완화·패치는 트리거 3발씩 손상 0. victim 생존 8/8.
  **피해자는 랩 모델이며 실앱 대상이 아니다. 빌드별 측정 상수(미러 거리·klass·`exec` idnum)가 필요하다.** (11/25: 미러 상수는 `--runtime-pick oracle`로 뺐고, 슬롯은 남는다.)
- 같은 8회에서 체인 5(토큰 회수 → `/ops/exec`)도 8/8 다시 확인. 누적으로 체인 5는 17/17 (구성 — 12/05 주석: 11/24 의 프로덕션 플래그 run,
  17.0.21+9 13 + 17.0.8+7 4. 아래 체인 5 절의 "17/17"은 다른 수치다 — 그쪽은 dev 랩 8회를 섞은 것이다).
- 핵심: ① 호출이 읽는 것은 앱이 가진 `Method` 사본이 아니라 그 `root`(`ReflectionFactory.newMethodAccessor`) ② 네이티브 호출 경로 검사는
  수신자·인자 수·인자 타입 셋 — `(String)` 시그니처라 통과 ③ `Runtime` 미러는 이름이 아니라 **빌드 상수**로 찾는다(`Class.name`은 지연 초기화).
- **관측 효과 교훈:** dev 열람(`-Dj4s.dev.layout`)이 `getName()`을 불러 `Runtime` 미러 이름을 풀어줬다 → dev에서만 되고 프로덕션 첫 배치는 5/5 실패.
  관측 도구가 대상 상태를 바꿀 수 있으니 dev 결과는 반드시 프로덕션 플래그로 재확인할 것.
- 원격 실행(이 PC → NodePort 31883): 2026-11-24 21:55:01.844~21:56:01.673 KST, TCP 세션 2개(업로드 958·1,327 MiB, 다운로드 628 MiB).
  트리거(21:55:40.9) 약 8초 뒤 `GET /actions/upper?arg=touch…` 1건으로 실행. 공유 묶음 `exploit/results/pcap/j4s-chain6-remote-share.tar.gz`.

### 11/24 — 체인 5: Java4Shell → OOB 읽기·쓰기 → 코드 실행(캐나리), 랩 모델

- **결론:** `exploit/E2E-EXPLOIT-SUITE.md` 체인 5. 취약 JDK(17.0.21+9 **7/7**, 17.0.8+7 **2/2** — 체인 6 배치에서 추가로 8/8)에서 무인증 공격자가
  OOB 읽기로 ops 세션 토큰을 회수해 `/ops/exec`를 호출(캐나리 파일, uid 0). 완화·패치는 트리거 3발씩 손상 0.
  **앱 로직 승격이다. 피해자는 랩 모델(`J4sRceVictim`)이며 실앱 대상이 아니다.** (JVM 내부 직접 실행은 같은 날 체인 6으로 입증.)
- 11/23의 "유출 UNESTABLISHED"가 바뀐 이유: 음수 length(`0xa6699aa6`)도 부호 없는 경계 검사를 통과해 **인덱스 단위** OOB 읽기·쓰기가 된다.
  양수 length가 필요한 것은 배열을 통째로 반환하는 경로뿐이다.
- 트리거 배치는 힙 상태가 정한다: IHOP 위(기존 1 GB 70% 채움)에서는 humongous 할당이 할당 전에 동시 마킹을 깨워 DoS.
  IHOP 아래(2 GB에 700 MiB)에서는 young GC의 eager reclaim 뒤 구멍이 가장 낮은 5-리전이 되어 1발째에 결정적으로 놓인다(17/17 — 12/05 정정:
  JVM 플래그가 다른 두 묶음(프로덕션 플래그 run 9 + dev 랩 8)을 더한 수다. `exploit/E2E-EXPLOIT-SUITE.md` 의 정정 표기 참조).
- 트래픽(1회 실측): keep-alive 연결 **1개**에 요청 31,597건·송신 3,277 MiB·수신 449 MiB·약 26초. "세션당 100 MB 업로드" 류의 볼륨 룰에 걸리지만(32배)
  그건 연결을 하나만 쓴 구현 선택이라 — 단일 최대 요청은 6.67 MiB. 더 특이적인 신호는 체인 5 §트래픽 프로파일에 정리.
- **원격 실행(이 PC → 클러스터)**: `REMOTE=1 ./j4s_rce.sh vuln 1` — 공격자를 작업 PC에서 NodePort 31883으로. 체인 성공 1/1.
  와이어(victim eth0 pcap): TCP 세션 2개(963 MiB·2,337 MiB 업로드), 다운로드 495 MiB, 67초, 2026-11-24 19:35:33~19:36:40 KST.
  파드 캡처에는 소스가 노드 SNAT 주소로 보임 — 관제 대조는 노드 외부 인터페이스 기준.
- 손상 뒤 GC — **생존은 보장되지 않는다(정정).** 처음엔 "young GC 5회 통과"라고 적었으나 그건 배치가 운 좋았던 run이었다. young GC 준비 단계가 모든 humongous 객체의 klass를
  읽으므로(`humongous_region_is_candidate` → `is_typeArray`), 깨진 klass가 읽기 가능한 주소에 놓이면 통과하고 아니면 첫 GC의 `G1PrepareRegionsClosure::do_heap_region`에서 SIGSEGV.
  → pump는 GC 직후에 멈추고(`/health` heapUsed 하락으로 감지), 손상 뒤 요청은 수백 건 이내. 동시 마킹이 시작되면 `G1 Conc#0` SIGSEGV.
  깨진 배열 참조는 `checkcast`·`aastore`·인터프리터 `bastore`에 닿으면 앱 프레임에서 SIGSEGV.
- 자산: `exploit/src/J4sRceVictim.java` · `exploit/j4s_rce.py`(공격자) · `exploit/ops_client.py`(정상 ops persona) ·
  `exploit/j4s_rce.sh`(증거 러너) · `exploit/lab_rce.sh`(dev 랩) · `exploit/results/rce-{vuln,1708,mitig,patched}-2026-11-24-*/`
- 환경: 로컬 Mac에는 Java 런타임이 없다 — 컴파일·실행은 전부 클러스터 파드에서(`lab_rce.sh start|atk`). JDK HTTP 서버는 헤더·본문을 따로 보내
  Nagle 지연(40ms/요청)이 있으니 공격자 클라이언트는 `TCP_QUICKACK`를 켠다(`j4s_rce.py` `V.req`).
- 클러스터: `j4s-rce-dev`·`j4s-rce-e2e` 삭제 확인. ns는 삭제 완료까지 기다린 뒤 재생성할 것(Terminating 경합으로 pod 생성 실패 전례).
- 위치: 연구 계획 v2.0 §1의 "하지 않는다"(힙 배치·승격 절차 개발)는 그 관측 연구의 범위 선언이다. 체인 5는 그 밖의 별도 작업이며 사전등록 데이터와 무관하다.
- **커밋:** 체인 5·6 코드·결과물·문서 변경은 2026-11-24에 커밋했다(종전 "미커밋 — PI 검토 후 커밋" 항목 갱신).
- 남은 선택지 (PI): 공개 범위 결정(랩 모델 결과를 어디까지 리포에 올릴지) · 실앱 표적 재평가(범위 읽기·부분 수정·리플렉션 호출 지점이 있는 서비스) · 다른 JDK 빌드 측정

### 11/23 — 실험 A·B·기전 (종전 기록)

- **실험 A·B 완료** → `research/RESULTS-2026-11-23.md`
  - A: **causal supported** — 17.0.21+9 크래시 6/10 vs 패치(17.0.21.1+2)·완화 플래그·정상 입력 각 0/10 (Holm p=0.016)
  - B: **INCONCLUSIVE** — 양성 6 < 8. 탐색적으로는 episode 초반 집중 → episode 수준 배치 가설
  - 크래시 6/6 서명 동일: G1 Conc#0, SEGV_MAPERR, G1CM 마킹 프레임
- 계획 `RESEARCH-PLAN-2026-11-23.md` v2.0 · 사전등록 `research/PREREG-2026-11-23.md` (잠금 5fbe402, D-1 보충 1·2)
- 원자료 `research/data/main-2026-11-23/` (lane별 ep/ + attempts_merged.jsonl), 재분석:
  `python3 research/analysis/analyze.py research/data/main-2026-11-23/attempts_merged.jsonl` · `research/.venv/bin/python research/analysis/crosscheck.py …`
- 클러스터: 워커 dev01~06 (dev03~06은 11/23 16:10 가입, 전부 EPYC-Genoa VBMI). 실험 네임스페이스 `j4s-research*` 전부 삭제됨.
  재실험 시 `research/lab/lab.sh deploy|run|status|pull|stop` (NS·NODE 환경변수) + `research/lab/coordinator.py` (PENDING·LANES_EXTRA)
- **중간 기전 확인 완료** → `research/mechanism/MECH-RESULTS.md`: OOB 64B store 꼬리 48B가 인접 헤더
  (mark+klass+length+body)를 덮음(Method A 실측), GC가 손상 klass 따라가다 치명(Method B fastdebug 어서션).
  유출: fill 문자 축으로는 length 제어 안 됨(vary 실험 기각), 정렬 축은 미시도(승격 범위 밖) → UNESTABLISHED
- **재사용 인덱스:** `research/README.md` — lab/coordinator/analysis/mechanism 재실행 명령 전부
- **남은 결정 (PI):** RESULTS §6 — SCOPE 마감 권고 / 선택지: episode 수준 배치 가설 새 사전등록
- 아래 §1~§9는 11/18 기준 기록 — 바이트 수·Keycloak·TLAB 서술은 CORRECTION-3로 정정됨

## 1. 프로젝트 한 줄 요약

OpenJDK CVE-2026-114938 (Java4Shell — Base64 AVX-512 assembly OOB 쓰기) 대응 프로젝트.
분석 → 실증 → 무기화(역직렬화 체인 — 별개 취약점) → 방어 가이드 → **OOB 직접 관측 → 원격 E2E JVM 크래시(DoS) 5회 재현 →
관제 공유용 pcap → KISA 회신 초안**까지 전부 완료. §6 남은 과제 없음 (§6-2 Keycloak은
플러드 방식이 비현실적으로 느려 중단·부분 로그만 보존 — E2E victim 모델로 대체 실증).

## 2. 저장소 위치·환경

- 로컬: `~/Downloads/OpenJDK2Shell` (구 경로 `~/Downloads/OpenJDK`는 심볼릭 링크)
- GitHub: https://github.com/windshock/OpenJDK2Shell (**PUBLIC** — 11/18 전환, §9. 전에는 private·협업자 HeeRPOU 초대)
- jdk17u 클론: `~/Downloads/OpenJDK2Shell/jdk17u` (blobless — **전트리 git grep 금지,
  blob 폭탄 ENOSPC 전례**, 경로 한정 git show만)
- kubeconfig: `kube/dfirtx-dev.conf` (admin, git 제외, 600)
- 클러스터: DFIRtx dev (전 노드 AMD EPYC-Genoa, avx512vbmi/bw/vl — Java4Shell 실증 환경)
- colima: 삭제 완료 (디스크 6G 회수)

### 2-1. 기기 의존 상태 — 원본 증거가 어디에 있는가 (2026-12-05, 메타-회고 P2-10)

| 증거 | 원본 위치 | 저장소 |
|---|---|---|
| 정식 실험(11/23) hs_err 6건(pid 1238·1396·2220·5035·1234·970) | **없음** — 작업 PC 를 12/02·12/05 에 찾지 못했다(Spotlight·`find`). 다른 기기에 있는지는 모른다 | 미커밋. `research/RESULTS-2026-11-23.md` 서명 표는 "저장소에서 미확인" |
| 실험 A·B 원자료(11/23) | 작업 PC `research/data/main-2026-11-23/` | 커밋됨 |
| 11/18~20 spring-lab 기록·hs_err 7건 | 작업 PC `research/data/legacy-spring-lab-2026-11-20/` | 커밋됨(분석 제외) |
| 체인 5·6 레거시 run(11/24~25)·원격 pcap | 작업 PC `exploit/results/rce-*`·`exploit/results/pcap/` | 커밋됨(문서의 내부 주소는 정방향 마스킹, 원자료·히스토리는 그대로 — PI 결정 항목 (a)) |
| 시동 실행 35회·캠페인 1(HOLD)·캠페인 2 | 작업 PC `exploit/results/` | 커밋됨 |
| 독립 검토자 보고서·지시서 원본 | 작업 PC `/tmp`(휘발성) | 12/05 마스킹 등록본 `research/reviews/reviewer-reports/` |
| 외부 공개 레포 8건의 로컬 사본 | 작업 PC `/tmp/public-poc-review-2026-12-02/`(휘발성) | 미등록 — 교차검증 문서에 고정 커밋 해시만 적었다 |
| kubeconfig | 작업 PC — §2 에 적은 파일 | git 제외 |
| jdk17u 클론(blobless) | 작업 PC 저장소 디렉터리 안 `jdk17u/` | git 제외(용량) |

## 3. 최종 결론 (2026-11-18 기준)

| 항목 | 결론 |
|---|---|
| **CVE-2026-114938** | **Base64 AVX-512 assembly OOB 쓰기 (Java4Shell)** |
| 트리거 | JDK 17: `A`×128 + `=` (129바이트) — 4바이트 미만 패딩 조각을 assembly가 처리 |
| 패치 | 17.0.21.1 커밋 `8ea73158af` (8393212) — `cmpl(length,4); jcc(L_bruteForce)` 4줄 |
| 취약 버전 | 17.0.6~17.0.21.0.x (intrinsic 도입 = 17.0.6, NCSC 하한과 정합) |
| 완화 | `-XX:-UseBASE64Intrinsics` (product 플래그, §9.1 소스 검증) 또는 17.0.21.1 업그레이드 |
| H2 가설 | **재확정 — 처음부터 옳았음** (트리거 몰라서 231케이스 미발동했을 뿐) |
| 8389989 C2 JIT | **별개 버그** — 계산 정확성 버그(루프 조기 종료), OOB/RCE 아님 (CORRECTION-2.md) |
| TemplatesImpl | 별개 실증 (add-opens 환경 원격 RCE 성공) — JDK 17 모듈 시스템이 기본 설정 차단 |
| LDAP trustSerialData | 별개 — 17.0.13에서 이미 패치 (기본값 true→false) |

## 4. 핵심 문서 지도

| 문서 | 내용 |
|---|---|
| `vuln-analysis-2026-11-17.md` | 전체 분석 (§1~§11) — 사실/전제/가설/실증 기록 |
| `candidate-triage-2026-11-17.md` | 후보 triage (+§7 검증 결과) — JIT 미순위 교훈 포함 |
| `PHASE-B-VERDICT.md` | ⚠ **부분 폐기** — CVE↔8389989 매핑은 오인 (CORRECTION-2 참조) |
| `CORRECTION.md` / `CORRECTION-2.md` | 정오표 2건 — 과장 주장 정정 이력 |
| `DEFENDER-GUIDE.md` | **v7** (12/05 — 사전등록 검증 수치 §3-F·§4-E·§4-E3·§8. v6 11/25 코드 실행 단계 지표 §3-F·적용 범위 §4-E3, v4 11/18 Base64 확정·OOB 실측, v3의 C2 중심 서술 폐기) |
| `MONITORING-CHECKLIST-2026-11-25.md` | 인프라·관제용 체크리스트 — 우선순위·한 실행의 요청 순서·수집 시 주의·검증 범위 |
| `KISA-REPLY-2026-11-20.md` | **KISA 회신 초안** — 컴포넌트·하한·완화 전부 소스 검증 완료 |
| `OOB-OBSERVATION-2026-11-18.md` | **OOB 직접 관측 보고서** — 메커니즘·레시피·매트릭스·포렌식 |
| `deep-analysis-*.md` (C1~C7, A1~A4) | 후보별 심층 분석 |
| `GOAL-find-and-exploit.md` | 실행 골 (국면 A 완료, B 완료) |
| `exploit/E2E-EXPLOIT-SUITE.md` | 익스플로잇 아키텍처 |

## 5. 익스플로잇 자산

| 파일 | 상태 |
|---|---|
| `exploit/src/Java4Shell*.java` | CVE-2026-114938 트리거 (Java 레벨 차등 — 커럽션 미관측 한계) |
| `exploit/src/OobCanary.java` | **★ OOB 직접 관측 도구** (5리전 갭 그루밍 + 힙 커널리) — `oob_run.sh`로 매트릭스 실행 |
| `exploit/results/oob_*.log` | 관측 매트릭스 로그 (셀 1·2 OOB 관측, 셀 3 완화 CLEAN) |
| `exploit/src/Chain2LdapExploit.java` | TemplatesImpl RCE (완전 실증, add-opens) |
| `exploit/src/WeaponizedExploit.java` | RMI → TemplatesImpl (원격, --add-exports 조건) |
| `exploit/src/C2OobExploit.java` | C2 JIT 계산 버그 (별개 버그, OOB 아님) |
| `exploit/victims/` | DeserVictim·EvilDgcServer·StringDecodeSvc 등 |
| `exploit/results/` | 원격 실증 로그 전부 |

## 6. 남은 과제 (2026-11-18 저녁 기준 — §6 전 과제 완수)

1. ~~OOB 실측 승격~~ — 완료 (`OOB-OBSERVATION-2026-11-18.md`, 인접 헤더 손상 관측; 바이트 수는 CORRECTION-3 C-2)
2. ~~애플리케이션 표적~~ — Keycloak 플러드는 웜 병목으로 중단(부분 로그 보존),
   **E2E victim 모델로 대체 실증 완료** (업로드 디코드 표면)
3. ~~완화 3중 대조~~ — **완결**: 취약 ON=OOB / 완화 OFF=CLEAN /
   **자체빌드 17.0.21.1 ON=CLEAN** (패치 8393212 효과 입증,
   `exploit/results/jdk17u-build-and-canary.log`)
4. ~~DEFENDER-GUIDE v4~~ — 완료
5. ~~KISA 회신 초안~~ — 완료 (`KISA-REPLY-2026-11-20.md`, 11/20 회신 전 검토만 남음)

**후속 후보 (신규 작업)**: JWT 라이브러리별 패딩 처리·디코더 도달성 확인(11/23 정정: base64url도
`=` 패딩을 허용하고 스텁은 URL 모드에서도 같은 store 실행 — CORRECTION-3 C-5, 계획 E-2), 타 라인(8·11·21)
하한 아키폴로지 스폿 체크, hs_err 기반 탐지룰 튜닝.

## 7. 신규 세션 시작 명령

```
~/Downloads/OpenJDK2Shell/HANDOFF.md 를 읽고 이어서 진행하라.
```

한 줄이면 충분 — 이 문서가 자기완결.

## 9. E2E·관제 공유 자산 (11/18 저녁 추가)

| 자산 | 위치 |
|---|---|
| **E2E 체인 3 문서** | `exploit/E2E-EXPLOIT-SUITE.md` (체인 3 절) |
| **★ 체인 4: 실앱 E2E (HBase REST 기본 설치 JVM 크래시·DoS ×2)** | `exploit/E2E-EXPLOIT-SUITE.md` 체인 4 절 — `ops/hbase_e2e_setup.sh`·`ops/hbase_e2e_attack.py`·`exploit/hbase_e2e.sh` |
| **관제 공유 문서** | `OPS-SHARING-2026-11-18.md` — 와이어 시그니처·탐지룰·pcap 목차 |
| **WAS 로그·크래시 덤프 패턴** | `WAS-LOG-CRASH-ANALYSIS-2026-11-18.md` — 앱로그 A1~A4 룰, hs_err 서명, GC 로그 룰 |
| **pcap (공유용)** | `exploit/results/pcap/j4s-e2e-vuln-attacker-full.pcap.gz` (13초 전체, 트리거+사망 RST), `victim-flood.pcap.gz`, `soc-r1.pcap` |
| E2E 코드 | `exploit/src/Java4ShellE2EVictim.java` + `ops/e2e_java4shell_attacker.sh` + `exploit/e2e_java4shell.sh` |
| **체인 5 (11/24): OOB 읽기·쓰기 → 코드 실행(캐나리)** | `exploit/E2E-EXPLOIT-SUITE.md` 체인 5 — `exploit/src/J4sRceVictim.java` + `exploit/j4s_rce.py` + `exploit/j4s_rce.sh` |
| 체인 5 결과 | `exploit/results/rce-{vuln,1708,mitig,patched}-2026-11-24-*/` (취약 9/9 캐나리, 완화·패치 손상 0) |
| **체인 6 (11/24)·후속 (11/25)** | `exploit/E2E-EXPLOIT-SUITE.md` 체인 6과 후속 절 — `exploit/results/rce-*-20261125-*/` |
| 체인 5·6 원격 pcap 묶음 | `exploit/results/pcap/j4s-chain5-remote-share.tar.gz`, `j4s-chain6-remote-share.tar.gz` (snaplen 96 — 요청 라인은 보이고 응답 본문은 범위 밖) |
| 인프라 모니터링 체크리스트 (11/25) | `MONITORING-CHECKLIST-2026-11-25.md` |
| E2E 결과 | `exploit/results/e2e_j4s_{attacker,victim}_{vuln,mitig}.log` (7회, JVM 크래시(DoS) 5회) / `results/hbase_*_vuln.log` (실앱 JVM 크래시 2회) |
| 빌드 대조 로그 | `exploit/results/jdk17u-build-and-canary.log` (셀 5·6) |

**레포 상태: PUBLIC** (11/18 전환 — 협업자 개인 이메일은 공개 전에 제거했다).
~~Keycloak은 본 CVE 표적 부적합 판정~~ (11/23 철회 — CORRECTION-3 C-5·C-6). 실앱 표적 = **HBase REST (ScannerModel JDK Base64)**.

## 8. 운영 메모

- 감시 cron: 임무 완수 (jdk-17.0.21.1-ga 관측) — 남아 있으면 삭제 가능
  (`CronList`에서 `OpenJDK 17.0.21.1 패치 감시` 확인)
- 클러스터: 항상 ns 생성→테스트→`kubectl delete ns` 원상복구 사이클
- blobless clone 규율: `git grep` 전트리 금지 / auto-gc 비활성 (`gc.auto 0` 설정됨)
- 협업자 초대: HeeRPOU 완료, 별도 후보 1명은 GitHub 사용자명 미확인 (보류)
