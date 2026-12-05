# research/ — Java4Shell 인과·예측·기전 검증 (재사용 인덱스)

이 세션(2026-11-23)에서 만든 실험·분석·진단 자산과 **재실행 방법**. 전제: `kube/dfirtx-dev.conf`(gitignore,
600)로 DFIRtx dev 클러스터 접근. 노드 dev01~06 = AMD EPYC-Genoa(AVX-512 VBMI+BW). 실험 네임스페이스는
`j4s-research*`/`j4s-mech`이며 종료 시 전부 삭제한다(`teardown`).

## 문서 지도
| 파일 | 내용 |
|---|---|
| `RESEARCH-PLAN-2026-11-23.md` (리포 루트) | 통합 계획 v2.0 (트랙 C 정정·D 방어·Phase 0~3) |
| `RESEARCH-PLAN-2026-12-01.md` (리포 루트) | 통합 계획 v2.2 (12/01 작성, 12/02 메타-회고 반영) — Issue #2(판정 오라클)·#3(공개 PoC 교차검증) 반영, PI 결정 대기 사항 정리 |
| `data/legacy-spring-lab-2026-11-20/README.md` | 사전등록 이전 spring-lab 기록 (11/18~20, Temurin 17.0.8+7 크래시 hs_err 7건) — 격리·보존, 분석 제외 |
| `META-REFLECTION-2026-12-02.md` (리포 루트) | 메타-회고 (six-lens 모드 5) — 라운드 전체의 반복 미스·미닫힌 트랙·재적용 안 된 교훈·게이트 판정 |
| `meta-reflection-2026-12-02/` | 회고의 증적 등록부(`review-record.json`)와 정식 실험 분석 재실행 출력(`analyze_rerun.md`) |
| `META-REFLECTION-2026-12-05.md` (리포 루트) | 메타-회고 R10 (독립 회고 수행자) — 트랙 V·X 실행 구간(11커밋)의 반복 미스·권장 순서 이행 추적·V-6 수치의 게이트 판정 G1~G7 |
| `meta-reflection-2026-12-05/` | R10 회고의 증적 — `review-record.json`, 재실행 출력(`v6_summary_rerun.md`), 작업 트리 해시 목록, 지시서, 읽기 전용 분석 스크립트 5개(재실행 방법은 폴더의 `README.md`) |
| `PUBLIC-POC-CROSSCHECK-2026-12-02.md` | 공개 PoC 8건 교차검증 (Issue #3 트랙 X-1~X-4) — evidence matrix·용어·대조군 감사·선행연구 비교·체인 5·6 조건별 표 (12/05 추록 — 트랙 X-6 반영) |
| `PREREG-V6-2026-12-02.md` | 사전등록 — 트랙 V-6 체인 5·6 판정 검증 (9칸 × N=10, 10블록 무작위 seed 20261202, 증거 우선 판정 조건, 결정 규칙·중단 규칙) + Deviation D-1 (캠페인 1 HOLD·러너 수정·90 run 처음부터 다시)·D-2 (§1 digest 오탈 정정 기록) |
| `RESULTS-V6-2026-12-03.md` | 트랙 V-6 결과 — 캠페인 1 HOLD(측정기 조정 기록, 성공률 갱신 없음) → 러너 수정 → 캠페인 2 (90/90 유효: 취약 3칸 체인 검증됨 10/10 [0.72, 1.00], 대조 6칸 유지; 공개 전 독립 검토 5차) |
| `analysis/agg_chain_results.py` | 체인 5·6 실행 기록을 조건별로 집계 — 표 1 구형 `summary.txt`(11/24~25)·표 2 `verdict.json` 을 나눈다 (`python3 research/analysis/agg_chain_results.py exploit/results`) |
| `analysis/v6_summary.py` | V-6 칸별 집계 — 1차 지표 k/n(유효 run 전체)·95% Wilson·사유 분해·대조 확인 (`python3 research/analysis/v6_summary.py`) |
| `schedules/make_v6.py` · `v6-2026-12-02.json` | V-6 스케줄 생성기와 고정된 스케줄 (10블록 × 9칸) |
| `reviews/` | 공개 전 독립 감사의 항목 목록과 닫힘 상태 (계획 v2.2 §6) — `2026-12-02-crosscheck-review.md` · `2026-12-02-track-v-review.md` (트랙 V 1~5차 — 4차는 캠페인 1 HOLD 처리·러너 수정의 초점 검토, 5차는 캠페인 2 결과의 공개 전 검토) · `2026-12-05-x6-cross-gate-review.md` (트랙 X-6 — Issue #3 6관점 교차 게이트. GO(측정 조건 한정)+HOLD+PIVOT 유지, 지적 22건) · `2026-12-05-plan-record-review.md` (계획 v2.1·v2.2·사전등록 이전 기록·12/02 메타-회고 수치의 독립 재검 + 메타-회고 R10 등록분 공개 전 검토. APPROVE WITH FIXES, 반드시 수정 없음, 지적 19건). 검토자가 직접 쓴 보고서·지시서의 마스킹 등록본은 `reviews/reviewer-reports/`(12/05 — `README.md` 참조) |
| `PREREG-2026-11-23.md` | 사전등록 (arm·프로토콜·지표·결정규칙) + deviation D-1·D-2 (잠금 5fbe402) |
| `RESULTS-2026-11-23.md` | 실험 A·B 결과 (A causal supported / B INCONCLUSIVE), 독립 감사 반영 — 정식 실험 hs_err 6건은 원본이 커밋되지 않았고, 서명 표의 스레드명·si_code 는 12/05 부로 "저장소에서 미확인"으로 표시 (계획 v2.2 §9-1 대체 절차) |
| `mechanism/MECH-PLAN.md`·`MECH-RESULTS.md` | 중간 기전 확인 (A Unsafe 헤더 diff · B fastdebug 검증기) + 유출 "불가능 아님" 검토 |
| 리포트 근거 | `CORRECTION-3.md`(정정 C-1~C-11), `DEFENDER-GUIDE.md` v7, `KISA-REPLY-2026-11-20.md` |

## 실험 랩 (실험 A·B) — `lab/`
새 JVM = 1 episode. supervisor가 JVM 사망 시에도 컨테이너 유지, episode마다 새 JVM.
```bash
export KUBECONFIG=kube/dfirtx-dev.conf
# 단일 노드
NS=j4s-research NODE=dfirtx-worker-dev02 research/lab/lab.sh deploy
research/lab/lab.sh run  research/schedules/main-2026-11-23.json
research/lab/lab.sh status            # N=20 로 더 보기
research/lab/lab.sh pull  main-2026-11-23/dev02   # /share → research/data/<dir>/
research/lab/lab.sh stop              # 드라이버·JVM 정지
research/lab/lab.sh teardown
# 다중 노드 병렬 (노드당 블록)
python3 research/schedules/make_main.py dev01 dev02 dev03 dev04 dev05 dev06   # lane별 스케줄 생성
PENDING=3,4,5,8,9,10 python3 -u research/lab/coordinator.py   # 노드 Ready 감지→배포→블록 배정 (로그: lab/coordinator.log)
```
- 스키마: `lab/episode_driver.py` 각 attempt JSONL (process_crash / live_object_corruption / intrinsic_reached(대리) / GC feature). 결함은 D-2 참조.
- 이미지 digest 고정: `image-digests-2026-11-23.txt` (17.0.8 / 17.0.21 / 17.0.21.1_2).

## 분석 — `analysis/`
```bash
python3 research/analysis/analyze.py research/data/main-2026-11-23/attempts_merged.jsonl --out report.md
research/.venv/bin/python research/analysis/crosscheck.py research/data/main-2026-11-23/attempts_merged.jsonl   # scipy/sklearn 대조
```
venv 복원: `python3 -m venv research/.venv && research/.venv/bin/pip install -r research/analysis/requirements.txt` (gitignore).

## 기전 진단 — `mechanism/`
```bash
export KUBECONFIG=kube/dfirtx-dev.conf
research/mechanism/run_mech.sh methodA   # 실제 취약 빌드, Unsafe 헤더 diff (수 분)
research/mechanism/run_mech.sh buildB     # fastdebug 빌드 후 VerifyBeforeGC/AfterGC (~2h)
research/mechanism/run_mech.sh vary       # 입력 문자 A/B/Q로 length 필드 입력 의존성 (수 분)
research/mechanism/run_mech.sh varystatus
research/mechanism/run_mech.sh pull; research/mechanism/run_mech.sh teardown
```
도구 `mechanism/MechProbe.java` = OobCanary grooming + 인접 헤더 원시 읽기(Unsafe). 컴파일에
`--add-exports java.base/jdk.internal.misc=ALL-UNNAMED`, 실행에 `--add-opens …` 필요.
**범위:** 손상·GC 접촉의 관측. 값/부호 제어·OOB 읽기·코드 실행은 하지 않음.

## 데이터 — `data/`
`main-2026-11-23/`(40 episode, lane별 ep/ + attempts_merged.jsonl + analysis.md), `mechanism/out/`,
`main-2026-11-23-prepar/`·`legacy-spring-lab-2026-11-20/`(격리·보존, 분석 제외 — 뒤의 것은 같은 폴더의 `README.md` 참조).

## 정리 체크
```bash
kubectl get ns | grep -E 'j4s-research|j4s-mech'   # 비어 있어야 함
# 'j4s'(11/18 세션 잔존)는 이 세션 자산 아님 — 손대지 않음
```
