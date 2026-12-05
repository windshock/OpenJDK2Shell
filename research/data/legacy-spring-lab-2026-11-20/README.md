# legacy-spring-lab-2026-11-20 — 사전등록 이전 spring-lab 기록 (격리·보존, 분석 제외)

이 디렉터리는 사전등록(`research/PREREG-2026-11-23.md`, 잠금 `5fbe402`) **이전**에 `exploit/spring_lab.sh` 랩에서 돌린 실행의
기록이다. 대상 앱은 `AvatarApp`(Spring Boot 2.7 / Tomcat 9, G1, 1.25 GB)이고 JDK는 **Temurin 17.0.8+7** 단일이다.
`research/RESULTS-2026-11-23.md`의 어느 분석에도 포함되지 않으며, 대조군 없는 단일 arm 실행이라 인과 근거로 쓰지 않는다.

남긴 이유는 하나다. 정식 실험의 A1은 17.0.21+9라서 **17.0.8+7에서의 JVM 크래시 원시 기록(hs_err 7건)은 이 저장소에서 여기(6건)와 `exploit/results/`(1건)에만 있다.** (12/05 정정: 이전 표기 "여기에만")

| 구분 | 규모 | 크래시 (이 문서 기준) |
|---|---|---|
| 11/18 오버나이트 캠페인 | 시도 45회 | 4 |
| 11/19~20 탐색 실행 (A1 단독) | episode 36, 시도 532 | 2 |

이 문서의 수치는 보관된 원시 파일에서 2026-12-02에 집계한 것이다. `episode_meta.json`의 크래시 귀속에는 오류가 있어
원본은 고치지 않고 §3에서 정정한다.

## 1. 11/18 오버나이트 캠페인 — `host/overnight-2026-11-18/`

`host/scripts/spring_lab_overnight.sh`가 `spring_lab_campaign.py`(drop → 사이클 대기 중 pump → trigger(pad2·pad1 교대) → probe GET)를
시도 1회씩 호출했다. JVM은 새로 시작하지 않고 상태를 이어 갔다(`campaign_state.json`). 공격자 입력 있음, arm 단일.

- 기간: 2026-11-18 20:45:41 ~ 11-19 01:15:50 KST (`overnight_campaign.log`)
- 결과: 45회 중 NO-HIT 31 · **CRASH 4** · DISCLOSED 0 · 앱 미기동으로 건너뜀 10 (시도 36~45)

| 시도 | drop | 시도 시작 (KST) | pid | hs_err 시각 (KST) | JVM 동작 | 스레드 | 프레임 |
|---|---|---|---|---|---|---|---|
| 16 | f77 | 20:58:49 | 11394 | 20:59:30 | 1814.7 s | `G1 Conc#0` | `OopOopIterateDispatch<G1CMOopClosure>::…oop_oop_iterate<InstanceKlass…>` |
| 19 | f80 | 21:02:55 | 17340 | 21:03:36 | 204.5 s | `G1 Conc#0` | 동일 |
| 22 | f71 | 21:07:03 | 22889 | 21:07:44 | 159.8 s | `G1 Conc#0` | 동일 |
| 35 | f72 | 21:20:06 | 28440 | 21:20:38 | 707.2 s | `http-nio-8080-exec-5` | `j lab.AvatarApp.status()` |

4건 모두 `SIGSEGV` `SEGV_MAPERR`이다. 같은 랩의 앞선 크래시 1건(pid 5829, `G1 Conc#0`, `G1CMTask::process_grey_task_entry`)은
`exploit/results/spring_campaign_hs_err_5829.log`에 이미 있다.

- 크래시 16·19·22 뒤에는 로그에 `app recovered`가 있고, 35 뒤에는 `app not ready`가 10회 이어졌다. 회복 경로의 원인은 기록돼 있지 않다.
- 4건 중 3건이 정식 실험(A1 17.0.21+9)의 크래시 6/6과 같은 유형이다 — `G1 Conc#0`, `SEGV_MAPERR`, 동시 마킹 중 객체 순회.
  다만 `CORRECTION-3.md` C-9 원칙대로 프레임만으로 원인을 판정하지 않는다. 대조군이 없다.
- 정정 메모: `RESEARCH-PLAN-2026-11-19.md` P0-1은 이 캠페인의 `app not ready`를 12회로 적었지만 로그상 10회다.

## 2. 11/19~20 탐색 실행 (A1 단독) — `host/exploratory-A1-2026-11-19-20/`

episode = 새 JVM. 드라이버 `host/scripts/spring_lab_experiment.py`, 오케스트레이터 `host/scripts/spring_lab_phase1.sh`.
노드 `dfirtx-worker-dev01` 단일. A2·A3·A4는 실행하지 않았다. 프로토콜은 결과가 나오지 않을 때마다 여러 요소를 한꺼번에 바꿨다.

| 실행 디렉터리 | 앞 단계에서 바뀐 것 | episode | 시도 | 크래시 |
|---|---|---|---|---|
| `phase1-dryrun` | 첫 드라이런 (계측 결함, §3-5) | 1 | 12 | 0 |
| `A1-precalibration-K12` | 계획 v1.0 §2 프로토콜: fill 100(f69·f70 비움), K=12, pad2·pad1 교대, 대기 중 pump, probe GET | 10 | 120 | 0 |
| `A1-recal-v1-2rotation` | 같은 배치 + 1회전 12 → 전체 refill → 2회전 12 | 10 | 240 | 0 |
| `A1-recal-v2a-83fill` | 연속 배치 83 fill(약 41%), pad2 단독 — A1까지 진행 후 중단 | 0 | – | – |
| `A1-recal-v2b-142fill-pump` | 142 fill(약 70%) | 1 | 12 | 0 |
| `A1-recal-v2c-nopump-partial` | + 대기 중 pump 제거 — A4까지 진행 후 중단 | 0 | – | – |
| `A1-v2d-test-1ep` | + probe GET 제거, `/api/diag` 먼저 | 1 | 2 | **1** |
| `A1-v2d-fullrun-3ep` | 같음 — 3 episode 후 중단 | 3 | 36 | 0 |
| `A1` (v2e) | 같음 + 사이클 대기 상한 90 s → 15 s | 10 | 110 | **1** |
| `A1-v2d-fullrun-ghost/A1-ep04` | 같음 | – | – | 무효 (§3-2) |

**크래시 2건** — 모두 그 episode의 **첫 트리거** 직후이고 서명이 같다.

| 실행 / episode | 첫 트리거 응답 (UTC) | JVM 종료 | drop | pid | 스레드 | 프레임 | `si_addr` |
|---|---|---|---|---|---|---|---|
| `A1-v2d-test-1ep/A1-ep01` | 23:03:00.8 | 23:03:01 (116.4 s) | f71 | 5845 | `Catalina-utility-2` | `j …AbstractQueuedSynchronizer$ConditionObject.unlinkCancelledWaiters` | `0x000000009a9a9a9a` |
| `A1/A1-ep04` (v2e) | 00:21:59.5 | 00:22:00 (38.5 s) | f71 | 6740 | `Catalina-utility-2` | 동일 | 동일 |

두 건 모두 트리거에 HTTP 500(IAE)를 보낸 뒤 1초 안에 종료코드 134로 죽었다. 정식 실험의 `G1 Conc#0` 서명과는 다른
앱 컨테이너 스레드 쪽 사망이다. GC 스레드나 앱 요청 스레드가 아닌 점만 적어 두고, 원인은 판정하지 않는다.

관찰 (가설, 미검정):

- 크래시 없는 episode의 전 시도에서 `/api/diag`로 본 fill 배열 `length` 이상은 0건이다. 본 범위가 그 필드뿐이고 양성 대조가 없어
  "생존 = 무손상"의 근거가 아니다.
- 83 fill(약 41%)에서는 사이클 카운터가 대기 중에 진행되지 않았다(`c 1->1`).
- 크래시는 142 fill·무pump·`/api/diag` 먼저 구성에서만 나왔다. 다만 요소를 한 번에 여러 개 바꿨고 구성별 episode 수가 1~10이라
  어느 요소가 결정적이었는지는 이 데이터로 판정할 수 없다.

## 3. 계측·판정 결함 (이 기록의 신뢰 범위)

1. **사망 시점 귀속 오류.** 드라이버는 트리거 응답 직후(약 0.1~0.2초 뒤)에만 JVM 생존을 확인했다. 치명적 오류 처리 중인 JVM이 그 사이
   `/api/status`에 200을 답했고, `episode_meta.json`은 크래시를 **attempt 1**로 적었다. hs_err 시각과 `episode_log.txt`의
   `java_exit=134` 기준으로 두 건 모두 **attempt 0**이다. attempt 1의 레코드는 supervisor가 재기동한 새 JVM에서 실행된 것이다.
   원본은 고치지 않았다.
2. **무효.** `A1-v2d-fullrun-ghost/A1-ep04`의 `crash=1`은 크래시가 아니다. 종료코드 137(수동 `SIGKILL`, hs_err 없음)이다.
   크래시 집계에서 뺀다.
3. `last_exit`는 마지막 종료의 값이다. JVM이 여러 번 종료된 episode(위 ep04)는 134가 아니라 137로 덮여 있다.
4. `A1-recal-v2b`의 `episode_meta.json` `protocol` 필드는 v2a의 문자열("83 fill")이 그대로다. 실제 배치는 `attack.jsonl`의
   `fill_done`(142)이 맞다.
5. 드라이런(`phase1-dryrun`)은 JVM pid 탐지가 supervisor 셸을 잡았고 jcmd attach에 실패해 VM 버전·힙 정보가 비어 있다.
6. 팟 쪽 보관분(`run/`)에는 hs_err이 없다. `.gitignore`의 `hs_err_pid*.log` 패턴에 걸린 것이다.
   `host/`의 hs_err 6개(v2e ep04의 1건, 11/18 캠페인의 4건, 11/19 테스트의 1건)는 `git add -f`로 추가했다.
7. 이 실행들의 스크립트는 당시 것이다. 현행 랩은 `research/lab/`이다. `host/scripts/spring_lab.sh+campaign.py.edits-2026-11-19.patch`는
   당시 수정분이며, 저장소의 `exploit/spring_lab.sh`·`ops/spring_lab_campaign.py`는 적용 전 상태 그대로다.
8. `<실행>/phase1.log`는 작업 PC의 오케스트레이터 출력이다. 로컬 홈 경로(`/Users/…`)만 `~`로 치환했다. 그 밖의 파일은 원본 그대로다.

## 4. 구성

```
legacy-spring-lab-2026-11-20/
├── README.md                                   이 문서
├── episode_log.txt · last_exit · pod.yaml · app-container.log   팟 /share (11/23 보관분)
├── run/A1-ep01 … A1-ep10/                      v2e 팟 쪽 episode 원자료 (11/23 보관분)
└── host/                                       작업 PC에만 남아 있던 것 (12/02 선별 보관)
    ├── overnight-2026-11-18/                   캠페인 로그 · hs_err 4 · GC 로그 5 · campaign_state.json
    ├── exploratory-A1-2026-11-19-20/
    │   ├── <실행>/phase1.log · *_summary.csv · *_driver.log     실행 단위 로그·요약
    │   ├── <실행>/A1-epNN/episode_meta.json                     episode별 기록 (attempts 배열 = attempt_NN.json)
    │   ├── A1-v2d-test-1ep/A1-ep01/                            크래시 episode 전체
    │   ├── A1-v2d-fullrun-ghost/A1-ep04/                       무효 episode 전체
    │   └── A1/                                                 v2e 중 run/에 없는 것: hs_err 1 · 드라이버 로그 · 요약
    ├── scripts/                                당시 드라이버·오케스트레이터·분석·빌드·캠페인 스크립트와 수정 패치
    └── jdk1721-build/                          자체 빌드 JDK 로그
```

## 5. 남기지 않은 것

- **크래시 없는 episode의 `attack.jsonl`·`attempt_NN.json`·GC 로그** (v2e `run/` 제외). `episode_meta.json`의 `attempts` 배열이
  `attempt_NN.json`과 같은 내용이다.
- **자체 빌드 JDK `jdk1721.tar.gz`** — 198,532,801 bytes, sha256 `1b81d1d3a39e9a1665c31c2434071789c394be1179690ec1d644d711c6c533b7`,
  `openjdk version "17.0.21.1-internal"` (jdk-17.0.21.1-ga에서 빌드, `host/jdk1721-build/`). 11/19 재빌드분의 canary는
  `VERDICT: CLEAN`. 재빌드 스크립트는 `host/scripts/jdk17u_build_pod.sh`. 패치 대조는 공식 이미지 `17.0.21.1_2`가 대신한다.
- 배치 확인용 임시 스크립트 실행 기록, 수정 전 파일 사본 2개(패치로 대체), `A1-v2d-fullrun-ghost`의 ep01~03(`A1-v2d-fullrun-3ep`과 같은 내용).
