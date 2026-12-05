> **등록본 (2026-12-05)** — 독립 재검·공개 전 검토 지시서(구현자가 검토자에게 준 것). 마스킹만 하여 옮겼다.

# 독립 검토 지시서 — 계획·사전등록 이전 기록·메타-회고 재검 + 메타-회고 R10 등록분 공개 전 검토 (2026-12-05)

당신은 **실행자와 컨텍스트가 분리된 독립 검토자**다(읽기 전용). 이 검토는 두 부분이다.

**A. 독립 재검 (계획 §6 · `HANDOFF.md` 의 "독립 검토 대기"에 12/02 부로 남아 있던 항목 — 12/02·12/05 두 메타-회고가 P1 로 지적).** 실행자와 같은 에이전트가 작성해 공개된 문서 네 가지가 산출물과 맞는지, 스스로 모순되지 않는지를 산출물로 확인한다: 연구 계획 v2.1·v2.2, 사전등록 이전 기록, 12/02 메타-회고의 수치, 그리고 그 둘을 이어 받은 12/05 메타-회고의 "지난 권장 순서 추적" 인용.

**B. 공개 전 검토 — 커밋 `5d9a6e1`(아직 푸시 안 됨).** 12/05 메타-회고 보고서의 등록 노트·〔등록 정정〕 3건, 독립 검토자 보고서 등록본의 **공개 위생**, 문서 수정의 정확성.

**기준 HEAD:** `5d9a6e1` (부모 `fb346ea` = 원격 `main` 의 현재 끝). 부모 대비 변경은 `git diff --stat fb346ea 5d9a6e1` (31파일). 저장소는 **PUBLIC** 이다 — 부모 커밋까지는 이미 공개돼 있고, `5d9a6e1` 은 이 검토 뒤에 공개된다.

## 경계
- 저장소 `<저장소>` (심볼릭 링크 `<저장소-링크-경로>`도 같은 곳)는 **읽기 전용**. 파일을 고치거나 만들지 않는다(바이트코드 캐시 포함 — 저장소 파이썬을 import·실행할 때는 반드시 `python3 -B`, 분석 스크립트는 `python3 -I -B`). git 은 읽기 전용 하위 명령만(`GIT_OPTIONAL_LOCKS=0` 권장). `jdk17u/` 안은 전트리 grep 금지(블롭리스 클론). 저장소 안 `git grep` 은 경로를 제한한다.
- `kubectl`·클러스터·네트워크·`gh` 금지. 공격자·러너·구동·외부 PoC 실행 금지. 허용되는 실행: `python3 -B exploit/tests/test_verdict.py`, `python3 -B research/analysis/analyze.py research/data/main-2026-11-23/attempts_merged.jsonl --out <스크래치 경로>`(출력은 반드시 스크래치로), `python3 -B research/analysis/v6_summary.py`, `research/meta-reflection-2026-12-05/scripts/` 의 다섯 스크립트(`README.md` 의 명령 그대로 — 아무것도 쓰지 않는다), 스크래치 안의 읽기 전용 분석 스크립트.
- **스크래치는 오직 `/tmp/plan-record-review-2026-12-05/`.** 보고서는 절마다 덮어써 저장한다(할당량 한도로 중단될 수 있다). 도구 호출은 한 번에 한두 개씩만.
- 긴 줄(대형 base64가 있는 `evidence.tsv`·`ops.log`·`.tar.gz`)에는 역추적이 많은 정규식을 쓰지 말라. 바이너리(`.tar.gz`·`.gz`·`.pcap`)는 문자열 검색만 하고 열지 말라.
- **비밀 값·내부 주소·이메일·홈 경로는 보고서에 복사하지 말는다** — 파일:줄과 패턴 종류·길이만 적는다(그 자체가 공개될 수 있다).

## 읽을 것
- 계획: `RESEARCH-PLAN-2026-12-01.md`(v2.2 전체). 역사: `git log --format='%h %ad %s' --date=short -- RESEARCH-PLAN-2026-12-01.md`, 판 비교 `git diff 079f1a3 0a60aa0 -- RESEARCH-PLAN-2026-12-01.md`(v2.1→v2.2), `git diff 0a60aa0 80b53f4 -- …`(PI 결정 기록), `git diff 80b53f4 5d9a6e1 -- …`(진행 노트).
- 사전등록 이전 기록: `research/data/legacy-spring-lab-2026-11-20/README.md`(커밋 `3e4d3c7`)와 그 폴더의 데이터 파일(`episode_meta.json` 등 — 목록은 `git ls-files research/data/legacy-spring-lab-2026-11-20 | head -50`; 대형 로그는 세기만).
- 메타-회고: `META-REFLECTION-2026-12-02.md`(전체), 증적 `research/meta-reflection-2026-12-02/`(`review-record.json`·`analyze_rerun.md`), `META-REFLECTION-2026-12-05.md`(§4 "점검 ②"가 12/02 권장 순서를 추적하는 표 — 인용이 정확한지).
- 이번 등록분(`git diff fb346ea 5d9a6e1`): `META-REFLECTION-2026-12-05.md` 머리의 등록 노트와 〔등록 정정 1~3〕, `research/meta-reflection-2026-12-05/`(README·review-record.json·v6_summary_rerun.md·tree-manifest-fb346ea.sha256·brief.md·scripts/), `research/reviews/reviewer-reports/`(보고서 6·지시서 7·README), 문서 수정 — `README.md`(3곳), `RESEARCH-PLAN-2026-12-01.md` §3 진행 노트, `OPS-SHARING-2026-11-18.md` §3, `GOAL-find-and-exploit.md` §5, `HANDOFF.md`(§0 메타-회고 항목·§2-1·11/24 누계 주석), `research/README.md`.
- 등록본의 **원본**(마스킹 전)은 `/tmp/meta-reflection-2026-12-05/reviewer-reports/` 에 있다(파일 대응은 `research/reviews/reviewer-reports/README.md` 의 표). 등록본이 원본에서 마스킹 외에 달라진 것이 없는지 비교할 때 쓴다. 원본에는 내부 주소·홈 경로가 들어 있을 수 있으니 **값은 보고서에 옮기지 않는다.**
- 이슈 #1~#3 본문·댓글 스냅샷: `/tmp/meta-reflection-2026-12-05/issues/issue-{1,2,3}.md` (12/05 07:30 KST). 계획이 반영했다고 적은 Issue #2·#3 의 수용 기준·체크리스트와 대조할 때.

## 해야 할 일

### A-1 연구 계획 v2.2
1. 계획이 "작성 시점의 확정·미확정"으로 적은 것(§0·§1)이 기준 커밋 `3e4d3c7` 의 산출물과 맞는가 — 표의 행마다 산출물을 열어 확인(수치·파일 위치).
2. §6 게이트가 Issue #2·#3 의 GO/HOLD/PIVOT/범위 밖 문구와 어긋나지 않는가. §7 체크리스트 매핑이 세 이슈의 체크 항목을 빠짐없이 덮는가(누락·중복).
3. §2 PI 결정 기록(PI-1~PI-6)이 `HANDOFF.md` §0 의 PI 표·Issue #1 댓글과 어긋나지 않는가. 특히 PI-4 가 "현행 유지로 **해석**해 기록"이라고 적힌 것이 맞는가.
4. §3~§5 의 작업 정의가 실제로 수행된 것(트랙 V·X, `HANDOFF.md` §0·감사 기록)과 어긋나는가 — 계획이 "하지 않는다"고 한 일이 실제로 일어났는가(예: §3 "새 체인·힙 배치법·승격 절차의 개발은 트랙 V의 범위가 아니다", 사후 표본 선택 금지).
5. §8 일정·§9 즈시 착수 순서의 각 항목 지금 상태(수행·대체 절차·미수행·PI 대기)를 표로 — `HANDOFF.md` 와 불일치하면 적는다. 진행 노트(12/03·12/05)의 서술이 사실과 맞는가.
6. v2.1→v2.2 변경이 12/02 메타-회고의 권장을 반영했는가(그 보고서 §10·교훈과 대조).

### A-2 사전등록 이전 기록 (legacy spring-lab README)
README 의 수치·서술을 폴더의 데이터로 확인: 오버나이트 캠페인 횟수와 크래시 수, 탐색 실행 episode 수와 크래시 수(무효 포함), hs_err 파일 수, `episode_meta.json` 의 크래시 귀속 오류 정정(§3)이 데이터와 맞는가. "분석 제외" 표시가 실제로 지켜졌는가 — 이 폴더의 데이터가 어떤 분석·집계에도 쓰이지 않았는지(`research/analysis/*.py`·집계 스크립트의 입력 경로).

### A-3 12/02 메타-회고의 수치
핵심 주장을 산출물로 재계산 또는 대조: A1 6/10 vs A2·A3·A4 0/10, Holm p=0.0163(커밋된 분석 코드 재실행 또는 `analyze_rerun.md`·`research/data/main-2026-11-23/` 대조), "커밋 87개·2026-11-17~12-02", 권장 실행 순서 P0/P1/P2 항목 표기. 그 결과가 `RESULTS-2026-11-23.md`·`PREREG-2026-11-23.md` 와 어긋나는가. 12/05 메타-회고 §4 가 12/02 권장 항목을 정확히 인용했는지.

### B-1 12/05 메타-회고 보고서의 등록 노트와 정정
- 등록 노트의 서술(저장소 무결·대조한 것·바꾼 것)이 사실인가 — `research/meta-reflection-2026-12-05/tree-manifest-fb346ea.sha256` 이 `fb346ea` 의 트리와 맞는가(표본 10파일 이상을 `git show fb346ea:<경로> | shasum -a 256` 으로 대조; 줄 수 3568).
- 〔등록 정정 1~3〕 이 맞는가: (1) `e61dbf7` 의 변경 파일 수가 929 이고 그중 831이 HOLD 폴더인지. (2) "검토 중 발견한 오류를 해시 대조를 위해 뒤로 미룸" 사례의 기록이 5차 절에 있는지(`research/reviews/2026-12-02-track-v-review.md`). (3) `HANDOFF.md` 의 11/24 누계 "17/17" 이 프로덕션 플래그 run 누계(17.0.21+9 13 + 17.0.8+7 4)이지 dev 를 섞은 수치가 아닌지 — `exploit/results/rce-*-20261124-*/run*/summary.txt` 로 구성을 직접 세어라. 같은 파일의 다른 "17/17"(체인 5 절, dev 랩 8회를 섞은 것)과 구별되는가.
- 보고서 본문에서 **등록자가 대조하지 않았다고 적은** 수치·서술 가운데 표본 5~8개를 골라 산출물로 확인(예: HOLD 원장 92행 중 하네스 실패 3행, GC 4/6회 분포, kubectl-stderr 1건, 48,810줄·id 144종, 트리거 뒤 2~3초·16~18초, P1-6 KISA 문서 최종 커밋, `OPS-SHARING` 의 "오탐" 0건, Issue #1 댓글 시각).

### B-2 독립 검토자 보고서 등록본의 공개 위생 (가장 중요)
`research/reviews/reviewer-reports/` 의 파일 14개와 `research/meta-reflection-2026-12-05/` 전체, `META-REFLECTION-2026-12-05.md` 를 **당신의 방식으로 직접 스캔**하라(등록자의 스캔을 믿지 말 것): 자격 증명값(토큰·암호·지문·세션), 이메일, 홈 경로, 사설 주소(점 표기·16진·URL·`host:port` 모두), 노드·클러스터·파드 이름, kubeconfig 내용, 개인 이름, 바깥에 공개되지 않은 URL. 발견하면 파일:줄·종류·길이만 적는다. 마스킹이 뜻을 깨뜨린 곳(예: 코드·경로가 아니라 문장의 일부를 바꾼 곳)과, 원본 대비 **마스킹 외에 달라진 곳**이 있는지(표본 3파일 이상을 `diff` 로 — 줄 단위 대응, 머리의 등록 표시 한 줄 제외)도 적는다.

### B-3 문서 수정의 정확성
`README.md`·계획 §3 노트·`OPS-SHARING` §3·`GOAL` §5·`HANDOFF.md`(§0·§2-1·누계 주석)·`research/README.md` 의 변경 줄이 산출물과 맞고, Issue #3 의 제약 문항("실제 서비스 미검증·JDK 한계 문구를 지우거나 약화하지 않기")을 비롯한 기존 한계 문구를 약화하지 않았는가(`git diff fb346ea 5d9a6e1 -- <파일>` 의 삭제 줄을 전부 본다). `research/meta-reflection-2026-12-05/README.md` 의 재실행 명령이 그대로 동작하는지(다섯 스크립트를 실행해 보고 저장소에 새 파일이 생기지 않는지).

## 산출
- `/tmp/plan-record-review-2026-12-05/report.md` — 한국어. 구성: ① 종합 판정(APPROVE / APPROVE WITH FIXES / REQUEST CHANGES — A 와 B 를 나눠 적고, B 는 "푸시해도 되는가"를 먼저 답한다) ② 지적 목록 표(번호·심각도[반드시 수정/권장/참고]·위치 파일:줄·요지·제안·A/B 구분) ③ A-1~A-3 결과(확인한 것·확인 못 한 것) ④ B-2 위생 스캔 결과(스캔 방법·대상 수·발견—값 없이) ⑤ 검토 중 당신이 낸 오류와 경계 위반 ⑥ 작업 트리 해시 비교 — 시작 목록 `hashes-start.txt` 와 같은 명령(`git ls-files -z --cached --others --exclude-standard | xargs -0 shasum -a 256 | sort -k 2`)으로 끝에 다시 계산해 `diff` 가 0줄인지, `git status --short` 가 빈 출력인지.
- 같은 내용을 최종 답변으로 돌려준다. 확실하지 않은 것은 "확인 못 함"으로 적는다. 실행자(구현자)의 서술은 산출물로 확인한 것과 아닌 것을 구분한다. 60분 안에 끝내는 것을 목표로 — 전수보다 적힌 수치·서술의 대조를 우선한다.
