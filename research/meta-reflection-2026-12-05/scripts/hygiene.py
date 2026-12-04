#!/usr/bin/env python3
"""메타-회고 2026-12-05 — 추적 파일 공개 위생 스캔 (python3 -I -B, 표준출력만, 값은 찍지 않는다).

git ls-files 로 얻은 추적 경로의 작업 트리 파일을 직접 읽는다(jdk17u/ 제외 — git grep 은 쓰지 않는다).
찾는 것: (a) hs_err 의 OPS_PASS 정적 필드 값이 <redacted> 가 아닌 곳 (b) OPS-PASS=·OPS-TOKEN 뒤의 값이 마스킹이 아닌 곳
(c) 이메일 형태 (d) 루프백이 아닌 IPv4. 값 자체는 출력하지 않고 파일 경로·줄 번호·개수만 찍는다."""
import os, re, subprocess, sys
from collections import Counter

REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # <repo>/research/meta-reflection-2026-12-05/scripts/
paths = subprocess.run(["git", "-C", REPO, "ls-files", "-z", "--", ".", ":(exclude)jdk17u"], capture_output=True).stdout.split(b"\0")
paths = [p.decode() for p in paths if p]
print("추적 파일 수(jdk17u 제외): %d" % len(paths))
RE_MAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
RE_IP = re.compile(rb"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
RE_KEY = re.compile(rb"OPS_PASS' 'Ljava/lang/String;' @([0-9]+) \"([^\"]*)\"")
stat = Counter()
mail = Counter()
ips = Counter()
ipvals = Counter()
unmasked = []
shapes = Counter()
for p in paths:
    fp = os.path.join(REPO, p)
    if not os.path.isfile(fp):
        stat["missing"] += 1
        continue
    try:
        data = open(fp, "rb").read()
    except OSError:
        stat["unreadable"] += 1
        continue
    if b"OPS_PASS' 'Ljava/lang/String;' @" in data:
        for lineno, line in enumerate(data.split(b"\n"), 1):
            if b"OPS_PASS' 'Ljava/lang/String;' @" not in line:
                continue
            for m in RE_KEY.finditer(line[:400]):
                val = m.group(2)
                stat["hs_err_ops_pass_redacted" if val == b"<redacted>" else "hs_err_ops_pass_PLAIN"] += 1
                if val != b"<redacted>":
                    unmasked.append((p, lineno, "hs_err OPS_PASS 평문(길이 %d)" % len(val)))
    if b"OPS-PASS" in data or b"OPS-TOKEN" in data or b"OPS_PASS" in data:
        for lineno, line in enumerate(data.split(b"\n"), 1):
            if len(line) > 600:
                continue
            for key in (b"OPS-PASS=", b"OPS-TOKEN=", b"OPS_PASS=", b"OPS-TOKEN ", b"OPS-PASS "):
                i = line.find(key)
                if i < 0:
                    continue
                rest = line[i + len(key): i + len(key) + 24]
                masked = rest.startswith(b"<redacted>") or rest.startswith(b"<token>") or rest.startswith(b"***") or rest.startswith(b"sha256")
                shapes[(key.decode(), "masked" if masked else "OTHER:" + re.sub(rb"[0-9a-f]{6,}", b"H", rest[:10]).decode("utf-8", "replace"))] += 1
                if not masked and rest[:1] not in (b"",):
                    unmasked.append((p, lineno, "%s 뒤의 값이 마스킹 형태 아님(앞 10자 패턴만: %s)" % (
                        key.decode(), re.sub(rb"[0-9a-f]{6,}", b"H", rest[:10]).decode("utf-8", "replace"))))
    for lineno, line in enumerate(data.split(b"\n"), 1):
        if len(line) > 2000:
            head = line[:2000]
        else:
            head = line
        for m in RE_MAIL.finditer(head):
            mail[(p, lineno, m.group(0)[-6:].decode())] += 1
        for m in RE_IP.finditer(head):
            ip = m.group(1)
            if ip.startswith(b"127.") or ip == b"0.0.0.0" or ip.startswith(b"255."):
                stat["ip_loopback_or_zero"] += 1
                continue
            ips[p.split("/")[0] + "/" + (p.split("/")[1] if "/" in p else "")] += 1
            ipvals[ip.decode()] += 1
print("hs_err 의 OPS_PASS 필드: %s" % {k: v for k, v in stat.items() if k.startswith("hs_err")})
print("OPS-PASS/OPS-TOKEN 키 뒤 값의 형태(줄 길이 600 이하만):")
for k, v in sorted(shapes.items()):
    print("   %-12s %s: %d" % (k[0], k[1], v))
print("마스킹 아님으로 분류된 곳: %d" % len(unmasked))
for u in unmasked[:15]:
    print("   %s:%d %s" % u)
print("이메일 형태 (파일, 줄, 도메인 끝 6자): %s" % dict(mail))
print("루프백 외 IPv4 — 상위 폴더별 줄 수: %s" % dict(ips))
print("루프백 외 IPv4 값의 종류 수: %d" % len(ipvals))
