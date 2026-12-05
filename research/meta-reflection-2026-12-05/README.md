# 메타-회고 2026-12-05 증적 — `META-REFLECTION-2026-12-05.md` (리포 루트)

독립 에이전트(실행자와 컨텍스트가 분리된 회고 수행자)가 기준 HEAD `fb346ea` 에서 만든 것을 2026-12-05 에 옮겼다. 저장소는 회고 중 읽기 전용이었고, 작업 트리 해시 목록이 시작과 끝에서 같았다.

| 파일 | 내용 |
|---|---|
| `review-record.json` | 증적 등록부 — `research/meta-reflection-2026-12-02/review-record.json` 과 같은 열. 스킬의 `validate_record.py` 는 돌리지 않았다(형식 검증을 받지 않은 기록이다). `gates` 는 스키마대로 PASS/FAIL/NOT_TESTED 로 적었는데 보고서 §8 은 등급으로 적어 표기가 다르다 — G3 은 보고서에서 "P1(조건부 PASS)", G5 는 "P2" 다. 뜻은 같고 근거는 기록의 `note` 에 있다 |
| `v6_summary_rerun.md` | 허용된 재실행 세 가지의 출력 원문(회귀 테스트 53건 · `research/analysis/v6_summary.py` · `research/analysis/agg_chain_results.py`)와 읽기 전용 분석 스크립트의 출력(원자료 대조 · 재판정 · 체인 5 위조 오프라인 재현 · 관측 수치 재계산 · 공개 위생 스캔) |
| `tree-manifest-fb346ea.sha256` | 회고 시작 직전 작업 트리 3568파일의 sha256 목록 — `git ls-files -z --cached --others --exclude-standard \| xargs -0 shasum -a 256 \| sort -k 2` |
| `brief.md` | 회고 수행자에게 준 지시서(구현자가 작성) |
| `scripts/` | 읽기 전용 분석 스크립트 다섯 개 — 아무것도 쓰지 않고 표준출력만 낸다 |

## 다시 돌리는 법 (저장소 루트에서)

```bash
python3 -I -B research/meta-reflection-2026-12-05/scripts/checks.py       # 원장·스케줄·run 디렉터리·피해자 로그·GC 로그·HOLD 원장 대조
python3 -I -B research/meta-reflection-2026-12-05/scripts/obs_check.py    # 취약 30run 의 관측 수치 재계산
python3 -I -B research/meta-reflection-2026-12-05/scripts/hygiene.py      # 마스킹·이메일 개수 (값은 찍지 않음)
python3 -B    research/meta-reflection-2026-12-05/scripts/rejudge.py      # 판정기를 import — 캠페인 2·HOLD·시동 실행 재판정
python3 -B    research/meta-reflection-2026-12-05/scripts/forge_check.py  # 판정기를 import — 체인 5 위조 오프라인 재현 (공격자·러너 미실행)
```

`rejudge.py`·`forge_check.py` 는 `exploit/verdict.py` 를 import 하므로 반드시 `-B` 로 돌린다(저장소에 바이트코드 캐시를 만들지 않는다). 등록 때 다섯 개를 새 위치에서 다시 돌려 회고 수행자의 원본 출력과 글자 단위로 같음을 확인했다(등록분을 추적하기 전의 트리에서). 등록분이 추적된 뒤에는 `hygiene.py` 의 결과가 다르다 — 스캔 대상이 등록분 자체까지 넓어졌기 때문이다(추적 파일 3568 → 3593, "마스킹 아님" 10 → 41). `v6_summary_rerun.md` §8 은 기준 HEAD `fb346ea` 의 값이고, 나머지 네 스크립트는 지금도 글자 단위로 같다(12/05 독립 검토가 확인). `checks.py` 의 노드 대조 기대값에는 노드 이름이 그대로 들어 있다 — 사전등록(`research/PREREG-V6-2026-12-02.md`)에 이미 적힌 이름이다(노드 이름의 공개 유지 여부는 `HANDOFF.md` §0 의 PI 결정 항목).

## 등록 때 바꾼 것

- 스크립트의 기본 저장소 경로: 홈 경로의 절대 경로 → 이 파일 위치 기준의 상대 계산.
- `v6_summary_rerun.md` §9 의 "KST 오후" → "KST 오전 07:30〔등록 정정 — 등록 때〕". 재실행 시각은 같은 파일 머리에 07:30:33 KST 로 적혀 있다.
- `review-record.json` 의 증거 경로(`/tmp/…`) → 저장소 경로. `rejudge_out.txt`·`checks_out.txt`·`forge_check_out.txt` 는 따로 등록하지 않고 `v6_summary_rerun.md` 의 §5·§4·§6 을 가리킨다.
- 보고서 본문(`META-REFLECTION-2026-12-05.md`)의 홈 경로 1곳과 〔등록 정정 1~3〕 — 보고서 머리의 등록 노트에 적혀 있다.
