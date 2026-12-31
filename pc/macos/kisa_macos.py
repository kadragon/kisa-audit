#!/usr/bin/python3 -I
"""Read-only macOS desktop checks. Project rules, not KISA criteria."""
from collections import Counter
from datetime import datetime, timezone
import os
import subprocess
import sys

VERSION = "1.0.0"
OK, BAD, ASK = "양호", "취약", "수동 확인"
FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SPCTL_STATUS = ("/usr/sbin/spctl", "--status")
CSRUTIL = "/usr/bin/csrutil"
SYSCTL = "/usr/sbin/sysctl"


def check(args, enabled, disabled, *, expect_on=True):
    """Accept only a complete, unambiguous response. Never echo command data."""
    try:
        result = subprocess.run(
            args, cwd="/", env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=5, check=True,
        )
    except subprocess.CalledProcessError as error:
        # spctl uses exit status 1 to report disabled assessments.
        if (args == SPCTL_STATUS and error.returncode == 1
                and error.stderr == b"" and error.stdout.strip() in disabled):
            return BAD, "꺼짐"
        return ASK, "상태 조회 실패"
    except (OSError, subprocess.SubprocessError):
        return ASK, "상태 조회 실패"
    if result.stderr:
        return ASK, "조회 중 경고 발생"
    value = result.stdout.strip()
    if value in enabled:
        on = True
    elif value in disabled:
        on = False
    else:
        return ASK, "상태를 확정할 수 없음"
    return OK if on == expect_on else BAD, "켜짐" if on else "꺼짐"


def collect():
    firewall = check(
        (FIREWALL, "--getglobalstate"),
        (b"Firewall is enabled. (State = 1)",
         b"Firewall is blocking all non-essential incoming connections. (State = 2)"),
        (b"Firewall is disabled. (State = 0)",),
    )
    # A saved stealth preference alone does not establish active protection.
    stealth = (ASK, "방화벽 활성화 여부부터 확인")
    if firewall[0] == OK:
        stealth = check(
            (FIREWALL, "--getstealthmode"),
            (b"Firewall stealth mode is on", b"Stealth mode enabled"),
            (b"Firewall stealth mode is off", b"Stealth mode disabled"),
        )
    return [
        ("MACOS-01", "응용 프로그램 방화벽", firewall),
        ("MACOS-02", "방화벽 은폐 모드", stealth),
        ("MACOS-03", "Gatekeeper 앱 평가", check(
            SPCTL_STATUS,
            (b"assessments enabled",), (b"assessments disabled",))),
        ("MACOS-04", "시스템 무결성 보호(SIP)", check(
            (CSRUTIL, "status"),
            (b"System Integrity Protection status: enabled.",),
            (b"System Integrity Protection status: disabled.",))),
        ("MACOS-05", "시스템 볼륨 인증(Authenticated Root)", check(
            (CSRUTIL, "authenticated-root", "status"),
            (b"Authenticated Root status: enabled",), (b"Authenticated Root status: disabled",))),
        ("MACOS-06", "FileVault", check(
            ("/usr/bin/fdesetup", "status"),
            (b"FileVault is On.",), (b"FileVault is Off.",))),
        ("MACOS-07", "IPv4 패킷 전달", check(
            (SYSCTL, "-n", "net.inet.ip.forwarding"), (b"1",), (b"0",), expect_on=False)),
        ("MACOS-08", "IPv6 패킷 전달", check(
            (SYSCTL, "-n", "net.inet6.ip6.forwarding"), (b"1",), (b"0",), expect_on=False)),
    ]


def main():
    if sys.platform != "darwin":
        sys.exit("macOS에서만 실행할 수 있습니다.")
    rows = collect()
    now = datetime.now(timezone.utc).isoformat()
    print(f"# macOS PC v{VERSION} · {now} · root={os.geteuid() == 0}")
    print("# 프로젝트 자체 기준 · KISA 공식 판정 아님 · 일반 데스크톱 한정")
    print("코드\t중요도\t쪽\t항목\t판정\t근거")
    for code, title, result in rows:
        print(code, "-", "-", title, *result, sep="\t")
    print("#", dict(Counter(result[0] for _, _, result in rows)))


if __name__ == "__main__":
    main()
