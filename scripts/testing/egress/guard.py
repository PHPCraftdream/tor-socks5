#!/usr/bin/env python3
"""CI DNS leak guard (strace -f -s 0, private 0600 temp trace, no payloads).

Violation: ANY AF_UNIX (abstract/unparsable included) except a *failed*
(ENOENT/ECONNREFUSED) connect to /var/run/nscd/socket|/run/nscd/socket;
ANY port 53 (even loopback); ANY non-127.0.0.1 incl. IPv6 — every
address/port per call, sendmmsg included; unfinished calls at EOF audited.
Positive control: harness exit 0 + loopback connect seen + no violations.
Negative control: exit 0 + port 53 or /run/systemd/resolve/io.systemd.Resolve
connect (failed nscd probes never count). Failures print sanitized matched
syscall lines only. --self-test: offline parser checks.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

SYSCALLS = "connect,sendto,sendmsg,sendmmsg"
LOOPBACK = "127.0.0.1"
NSCD = {"/var/run/nscd/socket", "/run/nscd/socket"}
NSCD_FAIL = {"ENOENT", "ECONNREFUSED"}
SYSTEMD_RESOLVE = "/run/systemd/resolve/io.systemd.Resolve"
LINE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(.*)$")
UNFIN, RESUMED = re.compile(r"<unfinished \.\.\.>$"), re.compile(r"^<\.\.\. (\S+) resumed>(.*)$", re.DOTALL)
AF_UNIX = re.compile(r"sa_family=AF_UNIX,\s*sun_path=\"([^\"]*)\"")
AF_INET, AF_INET6 = re.compile(r"sa_family=AF_INET\b"), re.compile(r"sa_family=AF_INET6\b")
PORTS, ADDRS = re.compile(r"htons\((\d+)\)"), re.compile(r"inet_addr\(\"([^\"]*)\"\)")
SYSCALL, FAIL = re.compile(r"^\s*(\w+)\("), re.compile(r"=\s+-1\s+(\w+)")

def reassemble(text: str) -> list[str]:
    """Rejoin strace -f unfinished/resumed pairs per TID; keep EOF stragglers."""
    done, pending = [], {}
    for raw in text.splitlines():
        m = LINE.match(raw)
        tid, rest = (m.group(1) or m.group(2), m.group(3)) if m else ("?", raw.strip())
        if UNFIN.search(rest):
            pending[tid] = UNFIN.sub("", rest)
        elif (rm := RESUMED.match(rest)) and tid in pending:
            done.append(pending.pop(tid) + rm.group(2).lstrip())
        else:
            done.append(RESUMED.sub(lambda r: r.group(2).lstrip(), rest)
                        if RESUMED.match(rest) else rest)
    return done + list(pending.values())  # unfinished at EOF stay in scope

def classify(line: str) -> str | None:
    """Violation reason for one (complete or truncated) call, or None."""
    if 53 in {int(p) for p in PORTS.findall(line)}:  # any family, incl. AF_INET6
        return "port 53 destination (DNS), even on loopback"
    if AF_INET.search(line) and "AF_UNIX" in line:
        return "mixed AF_UNIX/AF_INET destination"
    if AF_INET6.search(line):
        return "non-loopback IPv6 destination"
    if AF_INET.search(line):
        if bad := [a for a in ADDRS.findall(line) if a != LOOPBACK]:  # every addr
            return f"non-loopback IPv4 destination {bad[0]}"
        return None if ADDRS.search(line) and PORTS.search(line) \
            else "unparsable AF_INET destination"
    um, call = AF_UNIX.search(line), SYSCALL.match(line)
    name = call.group(1) if call else "?"
    if um is None:
        return "AF_UNIX destination (abstract or unparsable)" if "AF_UNIX" in line else None
    if um.group(1) in NSCD and name == "connect" and (fm := FAIL.search(line)) \
            and fm.group(1) in NSCD_FAIL:
        return None  # the only AF_UNIX exemption
    return f"AF_UNIX {name} via {um.group(1) or 'unnamed/abstract'}"

def audit(text: str) -> list[tuple[str, str]]:
    return [(r, ln.strip()) for ln in reassemble(text) if (r := classify(ln.strip()))]

def has_loopback_connect(text: str) -> bool:
    return any("connect(" in ln and AF_INET.search(ln) and ADDRS.search(ln)
               and ADDRS.findall(ln)[0] == LOOPBACK for ln in reassemble(text))

def connect_syscalls(text: str) -> list[str]:
    """Every observed connect call line, exemptions included (for diagnostics)."""
    return [ln for ln in (l.strip() for l in reassemble(text))
            if (m := SYSCALL.match(ln)) and m.group(1) == "connect"]

def is_real_dns(reason: str, line: str) -> bool:
    """Negative control: port 53 or explicit systemd resolver IPC only."""
    return reason.startswith("port 53") or ("AF_UNIX connect" in reason
                                            and SYSTEMD_RESOLVE in line)

def run_guarded(binary: str, extra: list[str], timeout: int) -> tuple[int, str]:
    fd, path = tempfile.mkstemp(prefix="dns-guard-", suffix=".trace")
    os.close(fd)
    os.chmod(path, 0o600)
    cmd = ["timeout", "--signal=TERM", "--kill-after=10s", str(timeout),
           "strace", "-f", "-s", "0", "-o", path, "-e", f"trace={SYSCALLS}",
           "--", binary, *extra]
    try:  # harness stdio is payload: discard, judge by exit code
        rc = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL).returncode
    finally:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        os.unlink(path)
    return rc, text

def report(hits: list[tuple[str, str]]) -> None:  # sanitized, payload-free
    for reason, line in hits:
        print(f"  {reason}\n    {line}", file=sys.stderr)

def guard(binary: str, dns_control: bool, timeout: int) -> int:
    rc, text = run_guarded(binary, ["--dns-control"] if dns_control else [], timeout)
    hits = audit(text)
    label = "negative control (--dns-control)" if dns_control else "positive"
    if rc != 0:
        print(f"DNS guard: FAIL — harness failure ({label}, exit {rc}); matched calls:",
              file=sys.stderr)
        report(hits)
        return 1
    if dns_control:
        if not any(is_real_dns(r, l) for r, l in hits):
            print(f"DNS guard: FAIL — negative control saw no port 53 traffic and "
                  f"no {SYSTEMD_RESOLVE} connect; observed connect syscalls:", file=sys.stderr)
            report([("observed connect", ln) for ln in connect_syscalls(text)])
            return 1
        print("DNS guard: negative control ok (real DNS traffic observed)")
        return 0
    if not has_loopback_connect(text):
        print("DNS guard: FAIL — no loopback AF_INET connect observed", file=sys.stderr)
        report(hits)
        return 1
    if hits:
        print("DNS guard: FAIL — leak detected; matched calls:", file=sys.stderr)
        report(hits)
        return 1
    print("DNS guard: ok (loopback observed, no leaks)")
    return 0

def self_test() -> int:
    P, R = "sa_family=AF_UNIX, sun_path=", "sa_family=AF_INET, sin_port=htons"
    ok = [  # exempt / clean (PID-prefixed, exercised through classify)
        f'123 connect(3, {{{P}"/var/run/nscd/socket"}}, 110) = -1 ENOENT (No such file or directory)',
        f'123 connect(4, {{{P}"/run/nscd/socket"}}, 110) = -1 ECONNREFUSED (Connection refused)',
        f'123 connect(5, {{{R}(9050), sin_addr=inet_addr("127.0.0.1")}}, 16) = 0',
        "123 connect(6, {sa_family=AF_NETLINK, pid=0}, 12) = 0",
    ]
    bad = [  # (why, line): any AF_UNIX incl. abstract; port53; nonloopback
        ("successful nscd", f'123 connect(7, {{{P}"/var/run/nscd/socket"}}, 110) = 0'),
        ("non-nscd AF_UNIX", f'123 connect(8, {{{P}"/tmp/r.sock"}}, 110) = 0'),
        ("abstract AF_UNIX", f'123 connect(9, {{{P}"@resolver"}}, 110) = 0'),
        ("port53 loopback", f'123 connect(10, {{{R}(53), sin_addr=inet_addr("127.0.0.1")}}, 16) = 0'),
        ("external IPv4", f'123 connect(11, {{{R}(443), sin_addr=inet_addr("93.184.216.34")}}, 16) = 0'),
        ("IPv6 ::1", '123 connect(12, {sa_family=AF_INET6, sin6_port=htons(443), '
         'inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = 0'),
        ("sendmmsg 2nd vec port53/nonloopback", '123 sendmmsg(13, [{sa_family=AF_INET, '
         'sin_port=htons(9050), sin_addr=inet_addr("127.0.0.1")}, {sa_family=AF_INET, '
         'sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}], 2) = 2'),
    ]
    if any(audit(line) for line in ok) or any(not audit(line) for _, line in bad):
        print("self-test: fixture classified wrong", file=sys.stderr)
        return 1
    # split calls (port-53 verdict on resume; failed-nscd split exempt) plus an
    # EOF-truncated nscd connect that must stay in scope and be flagged.
    split = ('123 connect(14, {sa_family=AF_INET, sin_port=htons(53), '
             'sin_addr=inet_addr("127.0.0.1")}, 16 <unfinished ...>\n'
             '123 <... connect resumed>) = 0\n'
             f'123 connect(15, {{{P}"/run/nscd/socket"}} <unfinished ...>\n'
             '123 <... connect resumed>) = -1 ECONNREFUSED (Connection refused)\n'
             f'123 connect(16, {{{P}"/var/run/nscd/socket"}} <unfinished ...>\n')
    hits = audit(split)
    if [r for r, _ in hits] != ["port 53 destination (DNS), even on loopback",
                                "AF_UNIX connect via /var/run/nscd/socket"]:
        print(f"self-test: split/EOF audit wrong: {hits}", file=sys.stderr)
        return 1
    if not has_loopback_connect(f'123 connect(1, {{{R}(9050), '
                                'sin_addr=inet_addr("127.0.0.1")}}, 16) = 0'):
        print("self-test: loopback control undetected", file=sys.stderr)
        return 1
    if is_real_dns("AF_UNIX connect via /run/nscd/socket", f'{P}="/run/nscd/socket"'):
        print("self-test: nscd must not satisfy negative control", file=sys.stderr)
        return 1
    print("self-test: ok")
    return 0

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="CI DNS leak guard")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--binary")
    ap.add_argument("--dns-control", action="store_true")
    ap.add_argument("--timeout", type=int, default=90)
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.binary:
        ap.error("--binary is required (or use --self-test)")
    if shutil.which("strace") is None or shutil.which("timeout") is None:
        print("DNS guard: strace/timeout unavailable", file=sys.stderr)
        return 1
    return guard(a.binary, a.dns_control, a.timeout)

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
