# 공개 PoC 교차검증 — 트랙 X-1~X-4 (2026-12-02)

> **상태:** 정적 검토다. 외부 PoC는 실행하지 않았다(`NOT_TESTED`). 외부 저장소의 실행 결과는 저자 보고(`REPORTED_RESULT`)다.
> 자사 수치는 커밋된 결과 요약 44건에서 다시 세었다(`research/analysis/agg_chain_results.py`).
> 공개 전 독립 검토를 받아 지적 15건을 반영했다(`research/reviews/2026-12-02-crosscheck-review.md`).
> **12/05 추록:** 트랙 X-6 독립 Reviewer(Issue #3 6관점 교차 게이트)가 **GO(측정 조건으로 한정) + HOLD(실서비스 일반화·그 밖 환경의 성공률) + PIVOT 유지**로 판정했다.
> 반영분 — 자사 코드 줄 번호 각주, §1-1 의 GC 시점 신호 전제, §1-4(공개 코드 없는 외부 보고), §3 어휘표, §5·§6 의 V-6 반영, §7 추록. 기록 `research/reviews/2026-12-05-x6-cross-gate-review.md`.

**기준:** 자사 HEAD `80b53f4` · Issue #3 · 계획 v2.2 §4 (PI 승인 12/02). 자사 코드의 줄 번호는 이 기준의 것이다 — 뒤의 계측 추가(`5b9e2c2`)로 일부가 밀렸다
(`J4sRceVictim.java:133`→134, `:395`→423, `:363-371`→388-394, `j4s_rce.py:861`→881; `ops_client.py:35`는 그대로. 12/05 각주).
**방법:** 외부 8개 저장소는 Issue #3이 고정한 커밋의 파일 23개를 읽었다. 받은 파일의 git blob 해시 23개가 그 커밋의 blob과 모두
일치한다(독립 검토가 다시 확인). 정적 읽기는 세 갈래로 나눠 수행하고, 등급 판정에 쓴 줄은 다시 직접 확인했다.
선행연구 5편은 공개 논문 페이지(초록)로 확인했다. 원문 정독은 아니다.

## 요약

1. **외부 8건 중 실제 애플리케이션에서의 원격 코드 실행을 코드로 보여주는 곳은 없다.** 원격 입력을 받는 세 곳(2·3·5번)은 모두 랩이고,
   2번과 3번의 실행 경로는 랩 앱이 스스로 제공한 `ProcessBuilder` 싱크다. 5번의 파일 쓰기는 Base64 결함과 무관한 경로 조작이다.
2. **"RCE"라는 문구와 실제 원인이 다른 곳이 둘이다.** 4번은 쓰기가 PoC 자신의 112바이트 버퍼 안에서 끝나는데 "Memory Corruption" 문구를
   조건 없이 출력한다. 6번의 `Runtime.exec`은 PoC 코드가 직접 부른다.
3. **자사 체인 6이 다른 랩 기반 체인과 구별되는 점은 두 가지다.** 앱의 exec 싱크를 쓰지 않고(2·3번과 차이), PoC가 `Unsafe`나 `exec`을
   직접 부르지 않는다(6번과 차이). 1번도 JVM 내부 경로(JIT 코드 캐시 덮어쓰기)지만 원격 입력 없이 `main()` 안에서 자기 객체만으로
   끝나는 로컬 실험이다.
4. **대조군은 외부 8건 중 한 곳(7번, 문서상)에만 있다.** 자사는 실험 A와 체인 5·6에 완화·패치·정상 입력 대조가 있다.
   HBase REST 2회에는 대조 실행 기록이 없다.
5. **자사 수치도 조건이 섞여 있었다.** 루트 README의 "체인 5 17/17(11/24)"는 17.0.21+9 13회와 17.0.8+7 4회를 더한 값이고,
   "11/25 추가 19회"는 빌드 네 종과 CDS 끔을 더한 값이다. 체인 6의 "21/21"도 Runtime 미러를 찾는 방식 두 가지를 합한 값이다.
   조건별 표는 §5다. 판정 오라클은 아직 보강 전이다(Issue #2).

## 1. X-1 — Evidence matrix

### 1-1 자사

| 항목 | 실험 A (DoS 인과) | 체인 4 (HBase REST DoS) | 체인 5 (토큰 경유) | 체인 6 (JVM 내부) |
|---|---|---|---|---|
| 진입점·공격자 입력 | `AvatarApp`(Spring Boot 2.7 / Tomcat 9) `POST /api/avatar` 본문 Base64 → `Base64.getDecoder().decode` | Apache HBase REST 2.5.10 기본 설치. scanner 생성 요청의 JSON filter가 `java.util.Base64.getDecoder().decode()`로 디코딩(`ScannerModel.java:219-225`). 인증 없음. 공격은 `ops/hbase_e2e_attack.py` | `J4sRceVictim`(순수 JDK HTTP 서버) 무인증 `PUT /blobs/{id}` Base64 본문, `GET /blobs/{id}/range?off=&len=`, `PATCH /blobs/{id}?off=`. 자격 증명 없음 | 체인 5와 같은 표면 + `GET /actions/{name}?arg=` (캐시한 `Method.invoke(target, arg)`, `J4sRceVictim.java:133`) |
| 환경 전제 | Temurin 17.0.21+9 (A1·A3·A4) · 17.0.21.1+2 (A2) · G1 1.25 GB · digest 고정 · EPYC-Genoa 6노드 | Temurin 17.0.8+7 · REST JVM `-Xms1g -Xmx1g` (`ops/hbase_e2e_setup.sh:27`) | Temurin 17.0.21+9·17.0.8+7·17.0.19+10·17.0.18+8 · `-Xms2g -Xmx2g -XX:G1HeapRegionSize=1m` · dev 플래그 없는 빌드 | 같음. 여기에 **JDK 17 + CDS 기본 아카이브**와 **손상 뒤 GC 없음**이 필요하다. GC 시점 신호로 무인증 `GET /health` 의 힙 사용량을 공격자가 읽는다(12/05 추가 — 이 신호 없이 되는지는 미측정) |
| 랩이 제공한 것 | 없음 (랩 앱은 캐시에 보관만 한다). `/api/diag`는 관측용 | 없음 (실제 애플리케이션). scanner 캐시(기본 TTL 1시간·10,000건)와 `DELETE …/scanner/{id}`가 조형 조건 | **앱 exec 싱크** `POST /ops/exec` (`ProcessBuilder("/bin/sh","-c",cmd)`, `J4sRceVictim.java:395`), 토큰 보호, 정상 ops 클라이언트 하니스, 랩 편의 `POST /blobs/validate` | 리플렉션 호출 지점 `/actions/{name}`. 권한 인터페이스는 쓰지 않는다. 단 피해자에는 토큰 보호 exec 경로가 둘 있다(`/ops/exec`, `/ops/jobs`의 작업 실행) |
| 취약점에 의한 메모리 변화 (검증 방법) | 실험에서는 직접 관측하지 않았다. 크래시 6건은 관측 전 사망으로 `UNKNOWN`, 생존 56건은 length 필드 범위에서 `NOT_OBSERVED`. 기전 48B는 별도 진단으로 실측(`MECH-RESULTS`) | 관측하지 않았다 (JVM 사망만) | blob f071의 length가 `0xa6699aa6`. 검증: 범위 읽기로 인접하지 않은 객체를 읽었고, 러너가 회수 토큰의 지문을 정상 세션 토큰과 대조 | 같은 손상 + OOB 쓰기 3건(각 4바이트: `root.clazz`·`root.slot`·`Action.target`), 실행 뒤 복원 |
| 성공 오라클 | JVM 생존 (`process_crash`) + stdout의 치명적 오류 블록. 커밋된 stdout으로 SIGSEGV 6/6과 프레임(`oop_oop_iterate` 5, `process_grey_task_entry` 1)은 확인했다. `SEGV_MAPERR`과 스레드명은 hs_err이 커밋되지 않아 저장소에서 미확인 | `/version` 무응답 + RESTServer 프로세스 소실 (`RESTSERVER-DEAD`) | victim 컨테이너의 캐나리 파일 + 토큰 sha256 앞 16자 MATCH + victim 로그의 ops exec 1건. 공격자 쪽에서는 `/ops/exec` 응답의 캐너리 문자열 | `/actions/upper` 응답의 `Process[pid=` (공격자가 봄) + 러너가 확인한 victim 컨테이너의 마커 파일과 "ops exec은 체인 5 몫으로만 1건". 러너는 `ops exec` 로그만 세고 `/ops/jobs` 작업 추가는 세지 않는다 |
| 대조군 | A3 (같은 바이너리, intrinsic 끔) 0/10 · A4 (정상 입력) 0/10 · A2 (패치) 0/10 | **없음.** 러너에는 `mitig` 모드가 있지만 커밋된 결과는 취약 2회뿐 | 완화·패치 각 2회: 트리거 3발, 손상 0 | 같음 |
| 독립 원인 | 없음 | 없음 | 토큰이 다른 경로로 유출됐다면 체인 없이 `/ops/exec`를 부를 수 있다. 지문 대조는 토큰이 같은지만 본다. **루프백 run에서는 공격자와 정상 ops 클라이언트가 같은 컨테이너라 세션 토큰이 `/tmp/ops.log`에도 적힌다**(`ops_client.py:35`). 그 경로를 토폴로지상 배제하는 것은 원격 2회뿐이다 | 없음. 마커 파일은 체인 6만 쓰고(`j4s_rce.py:861`), 체인 5의 명령은 다른 파일을 쓴다. 다만 `/ops/jobs`로 명령을 넣는 경로는 러너가 세지 않는다 |
| 실행 | 40 episode, 사전등록 | 2회 (트리거 1회째·3회째 사망) | 커밋된 요약 36건 성공 (§5) | 커밋된 요약 22건 성공 (§5) |
| 주장 한계 | 이 앱·힙·조형 절차에서의 크래시 인과. 유출·코드 실행은 말하지 않는다 | DoS까지. HBase에 범위 읽기·부분 수정·ops 기능이 없어 체인 5·6은 그대로 적용되지 않는다 | 랩 모델. 그런 권한 기능이 없는 서비스에는 성립하지 않는다 | 랩 모델. JDK 17 + CDS 기본, 슬롯 두 개, `(String)` 인자 하나, GC 없음에 의존한다. 셸 구문·파이프는 입증하지 않았다 |
| 판정 | `LAB_DOS` (제안). 기전 실측은 별도 진단의 `MEMORY_CORRUPTION` | `REAL_APP_DOS` | `LAB_RCE_APP_SINK` | `LAB_RCE_JVM_PRIMITIVE` |

자사 네 항목의 결론 범위는 모두 `lab-proven`이다. HBase는 실제 애플리케이션이지만 격리망 기본 설치에서 돌렸고 대조 실행이 없다.

### 1-2 외부 8건 — 무엇을 보여주는가

실행 여부는 8건 모두 `NOT_TESTED`다. "저자 보고"는 그 저장소가 적어 둔 결과로 `REPORTED_RESULT`다.

| # | 저장소 @커밋 · 파일 | 진입점·공격자 입력 | 환경 전제 (코드·문서에 명시된 것) | 랩이 제공한 것 | 취약점에 의한 메모리 변화 (검증) | 판정 · 저자 보고 |
|---|---|---|---|---|---|---|
| 1 | akshutgoyal/Java4Shell @`abf1b0af` · `poc/CodeCacheRce.java` | `main()`만. 외부 입력 없음(트리거 바이트를 코드에서 합성) | `feature() <= 17`로 트리거 크기 선택(66-67). x86-64 Linux(`/proc/self/maps`, 225). 벤더·플래그·AVX-512 명시 없음 | PoC 스스로 목적 크기로 할당(`dst` 66·`writer` 64·holder), 캐시한 `Method target`(84-85) | 이웃 `writer.length`를 읽어 64보다 큰지 본다(109-113) — **다른 객체의 필드를 읽는 독립 검사**. 그 뒤 단계의 쓰기는 전부 PoC 자신의 것이다 | `LAB_RCE_JVM_PRIMITIVE` (최종 단계는 파일 안에 실행 결과가 없어 미확인. 확정되는 것은 109행의 `MEMORY_CORRUPTION`) · 실행 결과 기재 없음 |
| 2 | chjwoo7/java4shell @`e055d709` · `LabApplication.java` | Spring Boot `POST /api/run`의 `Authorization` 헤더와 `cmd` 파라미터. `permitAll`(65) | JDK·플래그·CPU 명시 없음(AVX-512는 주석 20-21) | **앱 exec 싱크** `ProcessBuilder("/bin/sh","-c",cmd)`(122), 게이트 `principal.admin`(115). `creds = new byte[65]` 뒤 `new Principal()`(96-97) | 게이트 분기(115)가 이웃 `Principal.admin`(39)을 읽는다. 기본값이 false이고 파일 안에서 참으로 만드는 곳이 없다. 단 전후 비교·인접성 확인이 없고 웜업도 없다 | `LAB_RCE_APP_SINK` (게이트가 뒤집히는지는 실행 결과 없이 미확인) · 실행 결과 기재 없음 |
| 3 | TahuCryptsi/poc-cve-… @`014f5be9` · `RemoteRceLab3.java` | `com.sun.net.httpserver`의 `/warm`(60)·`/pwn`(68), `cmd` 파라미터 | JDK·플래그 명시 없음(AVX-512는 주석 15). POSIX(`/bin/sh` 118) | `scratch[98]`·`blob[100]` 연속 할당(42-43), `/warm`(JIT 준비), **앱 exec 싱크** `ProcessBuilder("/bin/sh","-c",commanded)`(118) | `blob.length` 전후 비교(92-97) — 독립 검사. 두 객체의 인접성은 가정 | `LAB_RCE_APP_SINK` (버그는 게이트와 OOB 읽기를 제공) · 실행 결과 기재 없음 |
| 4 | ikow/java4shell-poc @`310f62c7` · `Java4ShellExploit.java` | `main()`. args 미사용. 원격 표면 없음 | 주석 "x86-64 with AVX-512 VBMI, JDK 17.0.6+ / 21 / 25 / 27"(26). 실행 중 검사는 아키텍처만. 입력은 65바이트(64)라 JDK 17 최소 트리거(128자 초과)보다 짧고, 17에서는 자체 중단한다(85-88) | 크게 잡은 자기 버퍼 `warmBuf byte[4096]`(70), `decodeBufs[i] = new byte[DECODE_BUF_SIZE + OVERFLOW_LEN]`(135, 50+62=112, 주석 "safe container") | **쓰기가 자기 버퍼 안에서 끝난다.** PoC 자신의 모델대로 offset 48부터 64바이트면 48+64=112, 마지막 유효 인덱스가 111이라 객체 밖으로 0바이트. 검증은 자기 배열의 범위 내 스캔(80-83) | `TRIGGER_ONLY` (21/25/27 기준) · 실행 결과 기재 없음 |
| 5 | alt3kx/CVE-2026-114938 @`05fff0b1e` · `Base64Controller.java` | `POST /api/base64/decode`·`/batch` (JSON `data`, 항목별 `name`) | 명시 없음. 루트에 `/uploads`를 만들 수 있어야 한다(45) | 검증 없는 `name`(39), `dsts[i] = new byte[srcs[i].length]`(56) — 입력 길이로 할당 | 손상 검증 없음. 65바이트 트리거면 배열도 65바이트라 산술상 47바이트가 밖으로 나가지만 코드는 그것을 보지 않는다 | `TRIGGER_ONLY`. 파일 쓰기(80-82)는 별개 취약점 · 실행 결과 기재 없음 |
| 6 | zejunyang/java4shell-rce @`f0179dfa` · `Java4ShellRCE.java` | `main()`. `--exec`·`--probe-only`·`--exploit-only`. 네트워크 입력 없음 | JDK 17.0.6–17.0.21 등(52) · AVX-512 VBMI+BW(53) · `--add-opens java.base/java.util=ALL-UNNAMED`(47-48) | **PoC 스스로** `--add-opens`로 private `decodeBlock`을 부르고 `sun.misc.Unsafe`를 얻어 **직접 `unsafe.putByte`**(261), **직접 `Runtime.getRuntime().exec(argv)`**(269) | `gVictim.length` 읽기(216) — 독립 검사 | `MEMORY_CORRUPTION`. "RCE"는 PoC 자신의 `exec`이라 `LAB_RCE_*`가 아니다 · 실행 결과 기재 없음 |
| 7 | r3dvei1/java4shell @`24b25f7b` · 재현 키트 11파일 | CLI → HTTP 쿼리·본문·Basic (`RemoteAttack`). 랩 서블릿 `DecodeServlet` | `avx512vbmi`+`avx512bw`·`UseAVX=3`·`UseBASE64Intrinsics=true`(README 42) 등 | 랩 서블릿이 Unsafe로 `dst`와 이웃 `keep`을 배치하고 헤더를 읽음 | 원격: 5xx·예외를 "the remote footprint of the heap overwrite (DoS)"로 센다(`RemoteAttack.java:89,101`) — 원인 불문 5xx. 로컬: Unsafe 읽기 전용 프로브가 스스로 "does NOT prove the out-of-bounds write"라고 적음 | 코드만으로는 `TRIGGER_ONLY`, 문서상 `MEMORY_CORRUPTION` · 저자 보고: 로컬 프로브 크래시 3/4(intrinsic 끔 0), 헤더 변화. 원격 캠페인은 "service healthy"(`docs/results.md:110-111`) |
| 8 | MazeResearch/java4shell-check @`494e02e` · 점검 도구 6파일 | CLI (host·container·image·port·AWS) | x86-64 + `avx512f avx512bw avx512vbmi bmi2`(`lib/j4s-common.sh:151-167`), 영향 버전 범위 | — | 해당 없음 | `EXPOSURE_INVENTORY`. 공격·탐지 아님 · 저자 보고: AWS 63 JVM 등(`TESTING.md`) |

### 1-3 외부 8건 — 어떻게 판정하는가

| # | 성공 오라클 | 대조군 | 같은 성공을 낼 수 있는 독립 원인 | 저자 주장 중 코드가 뒷받침하지 않는 것 |
|---|---|---|---|---|
| 1 | 마커 문자열 + exit 42 | 없음 | 없음 (PoC의 `Unsafe`·`exec` 직접 호출 없음). 단 길이 변조 뒤는 전부 PoC 자신의 쓰기 | "complete chain to code execution"(12) — 최종 단계 미확인. 리모트 주장은 없음 |
| 2 | 응답 `admin: privilege=admin` + 명령 출력(125) | 없음 | 앱이 요청 데이터로 명령을 실행하는 가지(94 → 115 → 122). 그러나 `admin`을 참으로 만드는 다른 경로는 파일에 없어 이 신호는 이웃 필드가 변해야 난다 | "entirely remote"(20), "Base64 overflow is what turns \"no privileges\" into \"admin\""(28) — 뒤집힘 미관측 |
| 3 | HTTP 본문의 `blobLen=`·`exit=`·자식 stdout(124-125) | 없음 | `ProcessBuilder`는 정상 제어 흐름으로 호출(118) | "remote RCE lab over plain HTTP"(8) — 실행은 랩 싱크 |
| 4 | stdout 문구 | 없음 | 크게 잡은 자기 버퍼(70, 135)가 쓰기를 흡수 | **"OVERFLOW PROOF — Memory Corruption"(277)과 "The 62-byte overflow is confirmed."(280)은 인접 피해자를 찾지 못한 경로(270)에서 조건 없이 출력.** "62 bytes past this buffer"(20)은 가상의 50바이트 버퍼 기준 |
| 5 | HTTP 200 `written`=경로(83) + 디스크 파일 | 없음 | `name` → `Path.of("/uploads", name)`(80) → `Files.createDirectories`(81) → `Files.write`(82). 정규화·허용 목록 없음. **유효한 Base64만으로 성립** | "CVE-2026-114938 remote chain target"(37) — 파일 쓰기는 결함과 무관 |
| 6 | "RCE PROVEN: command executed via CVE-2026-114938 heap corruption"(286)·"RCE PROVEN (custom payload executed)"(289) | 없음 | PoC 자신의 `unsafe.putByte`(261)과 `Runtime.exec`(269) | 문구 그대로. 취약점이 한 일은 이웃 length 변화(216)까지 |
| 7 | 5xx·예외 카운트, status·지연 | **있음 (문서상)**: `-XX:-UseBASE64Intrinsics`(intrinsic 끔 대조, `docs/lab-report.md:34`), 제어 입력, non-VBMI CPU | 없음 (직접 exec·Unsafe 쓰기·경로 조작 없음). 단 5xx는 어떤 원인이든 센다 | 원격 캠페인의 효과는 "service healthy". 정오표 있음(`docs/correction-2026-11-18.md`) |
| 8 | exit 코드 0·1·3 (README 58-63) | 해당 없음 | 해당 없음 | "changes nothing and sends nothing to any service"(README 109)은 host·port 모드에만 맞다(113). container 모드는 `docker cp`·`docker exec`·컨테이너 내부 `rm -rf`(`check-container.sh:43,106,112`), image 모드는 이미지를 내려받을 수 있다(115) |

7번의 `-Xint`·SerialGC 실행(`docs/lab-report.md:35-36`)은 도달 조건을 바꾼 실행이고 손상 대조는 아니다.
1·3·4·6번에는 run 안의 음성 검사(111-113, 97, 85-88)가 있다. 대조 실행은 아니지만 결함이 없으면 거기서 멈춘다.

### 1-4 공개 코드가 없는 외부 보고 6건 (12/05 추가 — 트랙 X-6 #10)

아래 보고들은 공개된 코드가 없어 위 행렬(코드를 읽어 등급을 매기는 표)에 넣지 않았다. 등급은 매기지 못하고 `REPORTED_RESULT`(공개 코드 없음,
기술 동등성 판단 불가)로만 둔다. 출처는 `CORRECTION-3.md` C-7 의 표다.

| 주체 | 보고 성과 | 이 문서에서의 취급 |
|---|---|---|
| Calif | RCE PoC를 Oracle에 제공(트리거 PoC·데모 공개, 앱 체인 보류) | `REPORTED_RESULT`. 앱 체인의 공개 코드 없음 |
| Hadrian | Basic 경로 pre-auth 크래시, 별도 랩 pre-auth 코드 실행 + 이후 정상 처리 지속, Jenkins pre-auth RCE | `REPORTED_RESULT`. 자사 체인과 가장 가까운 공개 주장이지만 비교할 코드가 없다 |
| VulnCheck | 상용 RCE 익스플로잇 제공 공지 | `REPORTED_RESULT`. 비공개 |
| Akamai | 원인·패치 분석, 코드 실행 경로 추론 | 분석. 재현으로 승격하지 않는다 |
| JFrog | Calif 체인 해설·조건 분석 | 해설. 독립 재현으로 세지 않는다 |
| Deep Kondah | BZHI·64B/62B 해설, 4096B 배열 내부 표시값 관측 | 해설. 배열 물리 경계 밖 손상의 증거는 아니다 |

그러므로 "`REAL_APP_RCE` 해당 없음"은 **공개 코드 8건에 한정된 판정**이다.

## 2. 관찰 연구 비교 (PI-2)

공개 논문 페이지(초록)로 확인한 범위다. "방법" 열은 저자들이 밝힌 것이고 자사가 재검증한 것이 아니다.

| 연구 | 대상 | 입력 제어권 | 관측 | 방법 | 실험 대상·결과 |
|---|---|---|---|---|---|
| SHRIKE (Heelan·Melham·Kroening, USENIX Security 2018) | 여러 실제 할당기 | PHP 회귀 테스트에서 얻은 코드 조각을 프로그램으로 조립 | 블랙박스 | 의사무작위 탐색. 보장 없음 | PHP 인터프레터. 제어 흐름 탈취 익스플로잇 구성에 사용 |
| MAZE (Wang 등, USENIX Security 2021) | PHP·Python·Perl 인터프레터, CTF 프로그램 | 힙 배치 프리미티브(입력 조각·코드 스니펫) | S2E 분석 엔진 | 선형 디오판토스 방정식을 결정론적으로 풂(해당 단계). 종단 보장은 밝히지 않음 | 기대 배치 90% 이상 |
| BAGUA (Li 등, NDSS 2023) | 범용 프로그램 | 힙 연산 의존 그래프로 프리미티브 식별 | (초록에 없음) | 정수선형계획, 할당기 부작용 제거(해당 단계). 종단 보장은 밝히지 않음 | 실제 프로그램의 공개 버그 27건 중 23건 |
| Deconstructing G1 (Zhao·Blackburn, VEE 2020) | G1 (첫 원리 재구현 CRE) | — | 설계 요소별 성능 분해 | — | pause·remembered set·barrier 비용. **객체 배치 예측 주장 없음** |
| GCFuzz (Zheng 등, TOSEM 2026) | HotSpot·OpenJ9 (OpenJDK 11·17·21) | GC 테스트 프로그램 생성 규칙, GC 옵션 | Event-Coverage (수집기 유형·연산·힙 변화 튜플) | 커버리지 기준. 보장 없음 | GC 불일치 20건 (15건 확인·수정) |
| 자사 관측 연구 (`RESULTS-2026-11-23.md`) | G1 1.25 GB, Spring/Tomcat 랩 | 트리거·fill·drop, 4-arm 대조 | JVM 생존, length 헤더, GC 로그 | Fisher exact + 사전등록. 보장 없음 | episode 40. 인과는 지지, 예측력은 INCONCLUSIVE |

**자사 위치.** MAZE와 BAGUA는 네이티브 언어 할당기의 배치를 방정식으로 맞추고, SHRIKE는 탐색으로 찾는다. 셋 다 취약점의
크래시·손상 결과를 예측하는 모델은 아니다. G1 분석과 GCFuzz는 관측 도구·테스트 기준이다. "G1의 관측 상태가 미래의 크래시를
예측한다"는 질문은 어느 쪽에서도 다루지 않았고, 자사도 판정하지 못했다(양성 6 < 8, PI-1로 마감). 자사가 남긴 것은 배치 규칙의
관측이다 — IHOP 위에서는 큰 할당 하나마다 동시 마킹이 먼저 시작돼 크래시로 가고, IHOP 아래에서는 young GC의 eager reclaim 뒤
빈 리전에 결정적으로 놓인다(`E2E-EXPLOIT-SUITE.md` 체인 5 §왜 되는가 4). 이 관측에는 사전등록된 holdout 검증이 없어 가설로 둔다.

## 3. X-2 — 서술 용어

Issue #3의 어휘를 그대로 쓰고 등급 하나를 제안한다. 등급과 결론 범위는 다른 축이다 — 모든 자사 결과의 결론 범위는 `lab-proven`이다.

| 등급 | 뜻 | 해당하는 것 |
|---|---|---|
| `TRIGGER_ONLY` | 입력이 취약 디코더에 닿는다. 메모리 변화는 보이지 않는다 | 외부 4·5번 |
| `MEMORY_CORRUPTION` | 결함에 돌릴 수 있는 메모리 변화를 독립 검사로 본다 | 자사 OOB 관측·기전 진단(`MECH-RESULTS`). 외부 6번, 1번(109행까지), 7번(문서상) |
| `LAB_DOS` (**제안**) | 랩 앱의 JVM 크래시 | 실험 A. 외부 7번이 보고한 로컬 프로브 크래시(REPORTED). 근거: 어휘에 랩 DoS가 없어 `REAL_APP_DOS`와 섞일 수 있다 |
| `REAL_APP_DOS` | 실제 애플리케이션의 JVM 크래시 | HBase REST 기본 설치 2회 (격리망, 대조 실행 없음) |
| `LAB_INFOLEAK` | 랩 모델에서의 정보 유출 | 체인 5의 토큰 회수 (449 MiB 읽기) |
| `LAB_RCE_APP_SINK` | 랩 앱이 제공한 exec 싱크를 통한 코드 실행 | 자사 체인 5. 외부 2·3번 |
| `LAB_RCE_JVM_PRIMITIVE` | 앱 싱크 없이 JVM 내부 경로로 가는 코드 실행. 경로를 괄호로 적어 구별한다 — 같은 등급이라도 원시는 다르다 | 자사 체인 6 (리플렉션 슬롯). 외부 1번 (JIT 코드 캐시, 로컬 `main()`) |
| `EXPOSURE_INVENTORY` (**제안**, 12/05 정의 추가) | 실행 없이 영향 버전 범위와 CPU 기능을 점검해 노출 여부를 가리는 도구. 공격도 메모리 변화도 없다(8번 행의 기록 기준) | 외부 8번. 근거: 어휘에 방어적 점검 도구가 없어 `TRIGGER_ONLY`와 섞일 수 있다 |
| `REAL_APP_RCE` | 실제 애플리케이션에서의 코드 실행 | **해당 없음** (자사·외부 공개 코드 8건 모두 — 공개 코드 없는 외부 보고 6건은 §1-4) |

실험 A 자체는 손상을 직접 보지 못했다(생존 56건 `NOT_OBSERVED`, 크래시 6건 `UNKNOWN`). 그래서 `LAB_DOS`로만 등급을 매기고,
`MEMORY_CORRUPTION`은 별도 진단(`MECH-RESULTS`)에 둔다. 외부 4·5번에 적용한 기준을 자사에도 그대로 적용한 것이다.

집계 규칙: (1) 빌드·CDS·플래그·Runtime 미러 탐색 방식이 다른 run은 한 분모로 묶지 않는다. (2) `REPORTED_RESULT`와 `MEASURED`를
한 표의 같은 열에 섞지 않는다. (3) "PWNED"는 Java4Shell 체인에서는 JVM 사망이다(`CORRECTION-3.md` C-11).
루트 `README.md`의 결과 분류표에 등급 열을 더하고, 합산된 수치를 조건별 수치로 바꿨다.

## 4. X-3 — 대조군 논리 감사

**외부.** 완화·패치·정상 입력 대조가 코드에 있는 곳은 없고, 문서로라도 있는 곳은 7번 하나다. 그래서 외부 8건의 "성공"은
"결함이 있어서 성공했다"의 대조를 스스로 갖지 못한다. 1·2·3·6번은 이웃 객체의 필드를 읽는 검사를 하므로, 실행됐다면 결함 귀속의
근거가 된다 — 이 검토에서는 아무것도 실행하지 않았다. 반면 4번(자기 버퍼 스캔)과 5번(파일 쓰기 성공)은 신호 자체가 결함 없이도 날 수 있다.

| 독립 원인 | 해당 | 판정 |
|---|---|---|
| 랩 앱의 exec 싱크 | 외부 2·3번, 자사 체인 5 | 등급에 싱크 사용을 명시 (`LAB_RCE_APP_SINK`) |
| PoC 코드의 직접 `Unsafe`·`exec` 호출 | 외부 6번 | "RCE"를 결함의 성과로 세지 않는다 |
| 크게 잡은 자기 버퍼 | 외부 4번(112 vs 48+64) | 쓰기가 객체 밖으로 나갔는지 산술로 본다 |
| 경로 조작·파일 쓰기 | 외부 5번 | 별개 취약점 |
| 5xx를 통째로 집계 | 외부 7번 | 원인 불문 |
| 다른 경로의 토큰 유출 | 자사 체인 5 | 지문 대조는 토큰이 같은지만 본다. 루프백 run에서는 정상 ops 클라이언트가 같은 컨테이너의 `/tmp/ops.log`에 토큰을 찍는다(`ops_client.py:35`). 토폴로지상 배제되는 것은 원격 2회뿐이다 |
| 토큰 보호 exec 경로가 둘 | 자사 체인 6 | 피해자에 `/ops/exec`와 `/ops/jobs`(작업 등록 → 주기 실행, `J4sRceVictim.java:363-371`)가 있다. 러너는 `ops exec` 로그만 세므로 `/ops/jobs` 경로는 확인하지 않는다 |

**증거 없는 문구를 사실으로 올리지 않을 것.** "complete chain to code execution"(1번)·"entirely remote"(2번)·
"OVERFLOW PROOF"(4번)·"RCE PROVEN: … via CVE-2026-114938"(6번)은 이 문서의 등급으로만 인용한다. "유일"·"최초"류 표현은
자사 문서에서도 쓰지 않는다(`CORRECTION-3.md` C-7).

두 빈틈(루프백 run의 토큰 경로, `/ops/jobs` 미집계)은 트랙 V-2·V-3에서 오라클을 보강할 때 다룬다.

## 5. X-4 — JDK별 일반화 표 (자사 체인 5·6)

커밋된 `exploit/results/rce-*/`의 `summary.txt` 44건을 조건별로 세었다. 판정은 공격자 종료코드를 쓰지 않고 공격자 요약과
러너 쪽 피해자 증거를 둘 다 봤다. 종료코드 42는 두 체인을 합친 판정이라 체인별 분모로 쓸 수 없다.
**이 수치는 판정 오라클 보강 전 것이다(Issue #2).**

| 조건 | run | 체인 5 (토큰 경유) | 체인 6 · 빌드 상수 방식 | 체인 6 · oracle 방식 |
|---|---|---|---|---|
| 17.0.21+9 · CDS 기본 | 15 | ok 15 | ok 5 (미시도 6) | ok 4 |
| 17.0.21+9 · CDS 기본 · 원격 | 2 | ok 2 | ok 1 (미시도 1) | – |
| 17.0.8+7 · CDS 기본 | 7 | ok 7 | ok 2 (미시도 2) | ok 3 |
| 17.0.19+10 · CDS 기본 | 4 | ok 4 | ok 1 | ok 3 |
| 17.0.18+8 · CDS 기본 | 2 | ok 2 | ok 1 | ok 1 |
| 17.0.21+9 · CDS 끔 (-Xshare:off) | 10 | ok 6, victim_crash 4 | failed 1 | failed 4, victim_crash 4, ok 1 |
| 완화 · 17.0.21+9 + -XX:-UseBASE64Intrinsics | 2 | – | – | – |
| 패치 · 17.0.21.1+2 | 2 | – | – | – |

읽는 법:

- **미시도**는 11/24의 체인 5 단독 배치라 체인 6을 실행하지 않은 run이다(17.0.21+9 6건, 원격 1건, 17.0.8+7 2건).
- **–**는 완화·패치 run이다. 트리거 3발 모두 손상이 없어 두 체인 모두 시작점에 미치지 못했다(배치당 1회, 합계 각 2회).
- **victim_crash**는 공격자 exit 1 + hs_err 1건 이상이다. CDS 끔 4건은 체인 6 단계에서 victim이 죽어 체인 5까지 가지 못했다.
- **방식**은 Runtime 미러를 찾는 방법이다. 빌드 상수 방식은 11/24, oracle 방식(`--runtime-pick oracle`)은 11/25이다.
  CDS 끔에서 문서의 "중간 버전까지 9회 중 1회"는 oracle 방식 9건이고 "기존 방식 0/1"은 빌드 상수 방식 1건이다. 합이 10으로 맞는다.
- `rce-vuln-20261124-213424/run1`은 하네스 실패로 `summary.txt`가 없어 44건에서 빠진다(`E2E-EXPLOIT-SUITE.md` 체인 6 결과).
- 다른 프로젝트의 결과는 이 표에 합산하지 않았다.

환경별 상태:

| 환경 | 상태 | 근거 |
|---|---|---|
| Temurin 17.0.8+7 · 17.0.18+8 · 17.0.19+10 · 17.0.21+9, CDS 기본, `-Xms2g -Xmx2g -XX:G1HeapRegionSize=1m` | **실측 · 성립**(오라클 보강 전 기록) | 위 표. 체인 5 30/30, 체인 6 21회 성공 (빌드 상수 10/10, oracle 11/11). 17.0.21+9 는 12/03 사전등록 검증으로 갱신 — 체인 5 10/10, 체인 6 두 방식 각 10/10 [0.72, 1.00](`RESULTS-V6-2026-12-03.md`). 나머지 세 빌드는 새 오라클로 재지 않았다 |
| 17.0.21+9, CDS 끔 | **실측 · 체인 6 불성립** | 위 표. 체인 5는 10회 중 6회 성공(4회는 크래시로 미도달) |
| JDK 21.0.13+9, 기본 플래그 | 실측 · 불성립 (dev 랩, 커밋된 요약 없음) | 질의 전부 실패 (`E2E-EXPLOIT-SUITE.md` 체인 6 후속) |
| JDK 21.0.13+9, `-Djdk.reflect.useDirectMethodHandle=false` + `--gdf-slot 147` | 실측 · 1/1 (dev 랩, 커밋된 요약 없음) | 같은 곳 |
| JDK 18 이상 기본 경로 (MethodHandle) | **미시험** | 만들지 않았다 (같은 곳 §한계) |
| C2를 끈 설정 (`-Xint` 등) | **미시험** | intrinsic은 C2 컴파일된 `decode0`에만 있다 (체인 5 §왜 되는가 5). 다른 JIT 설정도 재지 않았다 |
| 다른 힙 크기 · GC · 컨테이너 메모리 제한 | **미시험** | 배치 재조정이 필요하다고만 적혀 있다 (체인 5 §한계) |
| 다른 벤더 | **미시험** | Temurin만 |
| 실제 애플리케이션 | **미시험** (DoS만: HBase REST 2회, 대조 없음) | 체인 5·6은 랩 모델 |

## 6. 연구 질문 (Issue #3 §3)

**Q1 기여.** 자사 체인 6이 랩 기반 공개 체인과 구별되는 점은 §1-2의 "랩이 제공한 것" 열에서 보인다. 외부 2·3번은 앱 exec 싱크,
6번은 PoC 자신의 `Unsafe`·`exec`에 의존한다. 자사 체인 6은 둘 다 쓰지 않고, 피해자 쪽 증거를 러너가 공격자 밖에서 확인한다.
남은 전제는 자체적으로 크다: 랩 피해자의 범위 읽기·인덱스 쓰기 경로, 캐시한 `Method.invoke` 호출 지점, `(String)` 인자 하나,
CDS 기본 아카이브, 손상 뒤 GC 없음. 실제 애플리케이션 적용은 `UNKNOWN`.

**Q2 JDK 이식성.** §5. 체인 6은 JDK 17 라인 + CDS 기본으로 한정된다. 슬롯 두 개(`Runtime.exec(String)`=16,
`Class.getDeclaredField(String)`=139)가 CDS 아카이브에 고정된다. 공개 Code Cache 실험(1번)은 별도 선행 접근법으로 적고
같은 체인·같은 검증 수준으로 표현하지 않는다.

**Q3 인과 귀속.** 자사 체인의 음성 대조(완화·패치)는 있다. 다만 배치당 1회라 통계적 주장이 아니라 트랙 V-6에서 같은 실험 계약으로
다시 실행했다(12/03 — 완화·패치 6칸 각 10run, 손상 0·세 축 NOT_TESTED·생존: `RESULTS-V6-2026-12-03.md` §3). HBase REST에는 대조 실행이 없다. `CVE_ONLY_RCE` 표기는 쓰지 않는다.

## 7. 게이트 판정 (Issue #3 §5)

| 게이트 | 판정 | 근거 |
|---|---|---|
| GO — 원인·전제·코드 근거·검증 등급 비교, 성립·불성립·미시험 환경 분리 | **정적 비교는 GO** | §1·§5. 새 성공률 주장은 없다 |
| HOLD — 인과 증거 불충분 시 실서비스 일반화·새 성공률 주장 보류 | **유지** | 실제 애플리케이션 코드 실행은 미시험. Issue #2 오라클 미완성. HBase DoS에 대조 없음 |
| PIVOT — 동등 기술이면 최초성을 주장하지 않고 재현성·독립 증거·방어자 가이드를 기여로 | **채택** | 공개 8건과 기술이 겹치는 부분(랩 싱크·JVM 내부 경로)이 있다. 기여는 검증 계약·조건별 증거·방어자 가이드로 정리한다 |

종료 질문 — **어떤 추가 전제를 제거했고, 어느 JVM·앱에서 독립 증거로 보였는가.** 제거한 것: 앱 exec 싱크(체인 6), PoC 쪽
`Unsafe`·`exec` 호출, Runtime 미러의 빌드 상수(`--runtime-pick oracle`). 보인 곳: Temurin 네 빌드 + CDS 기본, 랩 모델 `J4sRceVictim`.
보이지 않은 곳: 실제 애플리케이션, JDK 18 이상 기본, CDS 끔, 다른 벤더·GC. "독립 증거"의 독립성에 두 빈틈이 있다(§4).

**추록 (2026-12-05 — 트랙 X-6 독립 Reviewer).** 위 표의 "Issue #2 오라클 미완성"은 낡았다 — 오라클은 12/04 에 완성됐고(실행 계약
6건, 회귀 테스트 53건, 원자료 90건 재판정 일치), 트랙 V-6 이 위 Q3 의 대조를 같은 계약으로 다시 돌렸다. 판정은 **GO(측정 조건으로
한정) + HOLD(실서비스 일반화와 그 밖 환경의 성공률) + PIVOT 유지**다. 새 성공률 주장은 V-6 측정 조건(Temurin 17.0.21+9·CDS 기본·
랩 모델·노드 1대·파드 안 루프백·칸당 N=10)으로만 승인되고, 다른 빌드·CDS 끔·원격·JDK 18 이상·실앱은 HOLD 다.

## 8. 한계

- 외부 8건은 읽기만 했다. 어느 PoC도 실제로 성공 판정을 낸 적이 있는지 이 검토로는 알 수 없다.
- 저장소 전체를 읽지 않았다. Issue #3이 가리킨 파일과 7·8번의 핵심 파일 23개다. 빌드 설정·다른 소스에 전제가 적혀 있을 수 있다.
- 스텁 산술(64바이트 store, 시작 offset 48)은 OpenJDK 소스와 다시 대조하지 않았고 `CORRECTION-3.md` C-1·C-2를 따랐다.
- 선행연구 5편은 초록 수준 확인이다.
- 이 문서의 작성자가 정적 읽기를 지시하고 판정했다. 공개 전 독립 검토(APPROVE WITH FIXES)에서 나온 지적 15건은 반영했고,
  목록과 닫힘 상태는 `research/reviews/2026-12-02-crosscheck-review.md`에 있다.
