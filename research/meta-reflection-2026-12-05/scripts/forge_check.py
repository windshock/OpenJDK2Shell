#!/usr/bin/env python3
"""메타-회고 2026-12-05 — 판정기의 알려진 한계 두 가지를 오프라인에서 확인 (python3 -I -B, 표준출력만).

exploit/verdict.py 의 judge() 에 합성 증거를 넣어 보기만 한다. 공격자·러너·피해자·구동은 실행하지 않는다.
합성 증거는 exploit/tests/test_verdict.py 의 공용 기본형(체인 5 정상 PASS 형태)에서 다음만 바꾼 것이다.
  X1  체인 5 단독 실행형 증거에 "dispatcher 호출이 체인 5 캐너리를 만들었다"는 피해자 로그 줄을 더한다
      (공격자 로그의 토큰 회수·exec 호출 줄은 뺀다) → 판정기가 체인 5 PASS 를 내는가.
  X2  통제: 같은 증거에서 dispatcher 줄만 빼면(정상 체인 5 형태) PASS — 즉 dispatcher 줄이 판정에 쓰이지 않는다는 뜻.
  X3  통제: 체인 6 형태에서 권한 경로 exec 1건을 더하면 INVALID (체인 6 은 가린다).
"""
import base64, os, sys

REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # <repo>/research/meta-reflection-2026-12-05/scripts/
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "exploit"))
import verdict as V  # noqa: E402

RUN = "rce-20261202T000000Z-a1b2c3"
C5_FILE, C6_FILE = "/tmp/J4S_RCE_CANARY_%s" % RUN, "/tmp/J4S_JVM_RCE_CANARY_%s" % RUN
C5_TEXT = "J4S-E2E-RCE-CANARY-%s" % RUN
FP = "ea76bb3029853506"
VID, NEIGH, PATCH_OFF = "f071", "f072", 5242880 + 65536
T0 = 1000
b64 = lambda s: base64.b64encode(s.encode()).decode()
PROOF = V.PROOF.decode()
EXEC_CMD = "echo %s > %s && id -u && cat %s" % (C5_TEXT, C5_FILE, C5_FILE)
EXEC_LINE = "ops exec exit=0 token=%s cmd=%s" % (FP, EXEC_CMD)
TOUCH_C5 = "action upper arg=touch %s ok" % C5_FILE          # dispatcher 가 체인 5 캐너리 파일을 만든 형태의 기록 줄
TOUCH_C6 = "action upper arg=touch %s ok" % C6_FILE
PATCH_LINE = "patch id=%s off=%d → 200" % (VID, PATCH_OFF)


def lines(*ls):
    return b64("\n".join(ls) + ("\n" if ls else ""))


def att(claim_exec):
    """체인 5 단독 실행형 공격자 로그. claim_exec=False 면 토큰 회수·exec 호출 줄이 없다(공격자는 쓰기 증명만 주장)."""
    t = ["VERDICT-META: run_id=%s goal=token canary5_file=%s canary5_text=%s canary6_file=%s runtime_pick=oracle" % (RUN, C5_FILE, C5_TEXT, C6_FILE),
         "[*] t_victim=11.0s probe: blobs whose length was smashed = ['%s']" % VID,
         "write-proof: via=%s patch_off=%d neigh=%s off=65536 len=%d read_back=ok" % (VID, PATCH_OFF, NEIGH, len(PROOF))]
    if claim_exec:
        t.append("[*] t_victim=31.0s leak: ops token recovered from heap at +448 MiB, after reading 449 MiB in 17.0s (sha256 %s…)" % FP)
        t.append("[*] t_victim=33.0s exec: POST /ops/exec with the recovered token → 200 {\"exit\":0}")
    t.append("VERDICT-SUMMARY: jvm_exec=not attempted ops_token_exec=%s cross_object_write=ok victim=alive" % ("ok" if claim_exec else "FAILED"))
    return "\n".join(t) + "\n"


def ev(actions, execs):
    return {"run_id": RUN, "ready": "1", "mode": "vuln", "attacker_args": "--goal token",
            "t_attack_start_victim": str(T0), "health_code": "200", "health_tries": "1", "vexit": "", "hs_err_count": "0",
            "restart_count": "0", "jvm_alive": "1", "jvm_pid_before": "84", "jvm_pid_after": "84", "ops_login_count": "1",
            "ops_ready": "1", "ops_client_container": "ops", "ops_job_added_count": "1", "admin_fp": FP, "attacker_exit": "42",
            "canary5_exists": "1", "canary5_b64": b64(C5_TEXT + "\n"), "canary5_mtime": str(T0 + 6), "canary5_path": C5_FILE,
            "ops_exec_count": str(len(execs)), "v_exec_lines": lines(*execs), "write_via": VID, "write_patch_off": str(PATCH_OFF),
            "write_neigh": NEIGH, "write_off": "65536", "write_len": str(len(PROOF)), "write_status": "200", "write_read_b64": b64(PROOF),
            "canary6_exists": "0", "canary6_mtime": "", "canary6_path": C6_FILE, "v_action_lines": lines(*actions),
            "ops_job_run_count": "1", "v_jobrun_lines": lines("ops job run name=uptime exit=0 cmd=uptime"), "v_patch_lines": lines(PATCH_LINE)}


def show(label, e, text):
    r = V.judge(e, V.parse_attacker(text))
    print("%-58s CHAIN5=%-8s CHAIN6=%-10s WRITE=%-4s ALIVE=%s overall=%s dispatcher_ok=%s" % (
        label, r["chains"]["CHAIN5_TOKEN_EXEC"], r["chains"]["CHAIN6_JVM_EXEC"], r["chains"]["CROSS_OBJECT_WRITE"],
        r["chains"]["VICTIM_ALIVE"], r["overall"], r["victim_records"]["dispatcher_ok"]))
    return r


r1 = show("X1 dispatcher 가 캐너리를 만든 기록 + exec 기록줄 1건(공격자는 exec 실패 주장)", ev([TOUCH_C5], [EXEC_LINE]), att(False))
show("X1b 같은 형태, 공격자가 exec 성공을 주장", ev([TOUCH_C5], [EXEC_LINE]), att(True))
show("X2 통제: dispatcher 줄 없음(정상 체인 5 형태)", ev([], [EXEC_LINE]), att(True))
show("X2b 통제: dispatcher 줄 없고 exec 기록줄 0건", ev([], []), att(False))
# 체인 6 형태: 마커·dispatcher 줄이 있고 권한 경로 exec 1건이 더해진 경우 (체인 6 은 건수로 가린다)
e6 = dict(ev([], []), attacker_args="--goal jvm", canary6_exists="1", canary6_mtime=str(T0 + 4), canary5_exists="0", canary5_b64="",
          canary5_mtime="", v_action_lines=lines(TOUCH_C6), ops_exec_count="1", v_exec_lines=lines(EXEC_LINE))
for k in list(e6):
    if k.startswith("write_"):
        del e6[k]
e6["v_patch_lines"] = lines()
t6 = ("VERDICT-META: run_id=%s goal=jvm canary5_file=%s canary5_text=%s canary6_file=%s runtime_pick=oracle\n"
      "[*] t_victim=11.0s probe: blobs whose length was smashed = ['%s']\n"
      "[*] t_victim=14.0s jvm-exec: GET /actions/upper?arg='touch %s' → 200 {\"result\":\"Process[pid=123]\"}\n"
      "VERDICT-SUMMARY: jvm_exec=ok ops_token_exec=not attempted cross_object_write=not attempted victim=alive\n") % (RUN, C5_FILE, C5_TEXT, C6_FILE, VID, C6_FILE)
show("X3 체인 6 형태 + 권한 경로 exec 1건", e6, t6)
print("X1 reasons:", r1["reasons"][:3])
