#!/usr/bin/python3 -I
"""Local Ubuntu 24.04 configuration review. KISA 2026 Unix pp. 8-171.
https://www.kisa.or.kr/2060204/form?postSeq=22
Run with /usr/bin/python3 -I. Only the caller redirects stdout to a report.
"""
import collections
import datetime
import errno
import grp
import json
import itertools
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import stat
import subprocess
import sys

VERSION = "1.4.1"
NGINX_LOG_DIR = "/var/log/nginx"
LEVELS = "상상상상상상하중하중하하중상상상상상상상상상상상상상상상하중중중하상상상상상상상상상상상상상상중상상중중하중중하중중상중상하중상중중중"
PAGES = list(map(int, "12 15 21 25 27 29 31 32 33 34 35 36 37 39 40 41 42 44 45 46 48 49 50 51 52 53 54 56 61 62 65 66 67 68 70 77 80 83 86 89 93 96 99 102 105 111 113 116 118 121 122 124 127 131 134 135 139 141 143 145 148 150 159 160 164 166 171".split()))
TITLES = """root 원격 로그인|암호 정책|실패 잠금|암호 분리 저장|UID 0|su 그룹 제한|계정 필요성|관리 그룹|그룹 필요성|UID 중복|로그인 셸|유휴 종료|암호 저장 방식
root PATH|소유자 누락|passwd|시작 파일|shadow|hosts|inetd|syslog 설정|services|특수 권한|셸 초기화 파일|전체 쓰기 허용|장치 디렉터리|r 계열 신뢰 파일|접속 제한|hosts.lpd|UMASK|홈 소유권|홈 존재|숨김 항목
Finger|익명 공유|r 서비스|cron 및 at|구형 응답 서비스|NFS 사용|NFS 접근|자동 마운트|RPC|NIS|TFTP 및 Talk|메일 패치|메일 실행|메일 릴레이|메일 조회 제한|DNS 패치|영역 전송|동적 DNS|Telnet|FTP 배너|평문 FTP|FTP 셸|FTP 접근|FTP root 제한|SNMP 사용|SNMP 버전|SNMP 인증|SNMP 접근|경고문|sudo 권한
보안 패치|시각 동기화|로그 정책|로그 권한""".replace("\n","|").split("|")
OK, BAD, ASK, NA = "양호", "취약", "수동 확인", "해당 없음"
results = {}
env = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", HOME="/")
root = os.geteuid() == 0


def cmd(*args):
    return subprocess.check_output(args, env=env, cwd="/", stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, text=True, timeout=20).strip()


def read(path):
    return Path(path).read_text(errors="replace")


def active(path):
    return [s.partition("#")[0].strip() for s in read(path).splitlines()
            if s.partition("#")[0].strip()]


def put(i, state, evidence, *, failed=False, reason=None):
    if i in results:
        raise ValueError(i)
    if failed:
        if state != BAD:
            state = ASK
        evidence = "조회 실패 · " + evidence
    elif state == ASK:
        if reason is None:
            reason = "승인 필요" if i in (7, 8, 9, 11, 28, 39, 42) else "범위 제한"
        evidence = f"{reason} · {evidence}"
    results[i] = state, " ".join(str(evidence).split())


def test(i, condition, evidence):
    put(i, OK if condition else BAD, evidence)


def manual(i, evidence, *, failed=False, reason=None):
    put(i, ASK, evidence, failed=failed, reason=reason)


def group_matches(st, name):
    return any(g.gr_name == name and g.gr_gid == st.st_gid for g in groups)


def access(i, files, limit, owners=(0,), absent=NA):
    found, error, failed, other = [], False, False, False
    primary = False
    if i == 21:
        directory = Path("/etc/rsyslog.d")
        try:
            if directory.is_symlink():
                other = True
                found.append("설정 디렉터리 링크 제외")
            else:
                files = [*files, *(p for p in directory.iterdir() if p.name.endswith(".conf"))]
        except FileNotFoundError:
            pass
        except OSError:
            failed = True
    for f in files:
        try:
            st = Path(f).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            failed = True
            continue
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISREG(st.st_mode):
            other = True
            found.append("링크 또는 비정규 파일 확인")
            continue
        primary |= f in ("/etc/rsyslog.conf", "/etc/syslog.conf")
        found.append(f"허용 소유자={st.st_uid in owners}, {mode:04o}")
        if st.st_uid == 0 and (
                (i == 18 and mode == 0o640 and group_matches(st, "shadow")) or
                (i == 21 and mode == 0o644 and st.st_gid == 0)):
            found.append("기준 초과 · 배포판 권한 및 그룹 접근 검토")
            other = True
        else:
            error |= st.st_uid not in owners or bool(mode & ~limit)
    if i == 21 and found and not primary:
        other = True
        found.append("본파일 미확인")
    if failed:
        found.append("일부 파일 속성 미확인")
    if found:
        put(i, BAD if error else ASK if other else OK, ", ".join(found), failed=failed)
    else:
        put(i, absent, "기준 파일 없음")


def attempt(key, fn, *args):
    try:
        fn(*args)
    except (OSError, subprocess.SubprocessError, KeyError, IndexError, ValueError, StopIteration):
        for n in ([key] if isinstance(key, int) else key):
            if n not in results:
                manual(n, "관리자 권한 또는 구성 확인", failed=True)


# Missing optional files contribute no directives. None indicates a read error.
MISSING = ()


def settings(path):
    try:
        return active(path)
    except FileNotFoundError:
        return MISSING
    except OSError:
        return None


def accounts():
    uid = collections.Counter(u.pw_uid for u in users)
    test(5, uid[0] == 1 and any(u.pw_name == "root" and u.pw_uid == 0 for u in users),
         f"UID 0 계정 {uid[0]}개")
    test(10, max(uid.values()) == 1, f"중복 UID {sum(v>1 for v in uid.values())}개")
    local = {u.pw_name for u in users}
    login = {u.pw_name for u in interactive}
    high = [u for u in users if u.pw_uid >= 1000 and u.pw_uid != 65534]
    manual(7, f"로컬 계정 {len(users)}개, UID 1000 이상(65534 제외) {len(high)}개 중 "
           f"로그인 셸 {sum(u.pw_name in login for u in high)}개, 설명 없음 {sum(not u.pw_gecos for u in high)}개 · 재직·사용 목적 대조")
    admin = []
    for name in ("sudo", "root", "adm"):
        matches = [g for g in groups if g.gr_name == name]
        explicit = {m for g in matches for m in g.gr_mem}
        primary = {u.pw_name for u in users if any(u.pw_gid == g.gr_gid for g in matches)}
        admin.append(f"{name} 그룹 {len(matches)}개, 명시 {len(explicit)}, 기본 {len(primary)}, "
                     f"로그인 셸 {len((explicit | primary) & login)}, 로컬 미등록 {len(explicit-local)}")
    manual(8, " / ".join(admin) + " · 관리 권한 승인 대조")
    unused = [g for g in groups if not g.gr_mem and g.gr_gid not in gids]
    manual(9, f"멤버·기본 사용자 없는 그룹 {len(unused)}개 중 GID 1000 이상 {sum(g.gr_gid>=1000 for g in unused)}개, "
           f"로컬 미등록 멤버 포함 그룹 {sum(bool(set(g.gr_mem)-local) for g in groups)}개 · 외부 계정·파일 소유 용도 확인")
    shells = settings("/etc/shells")
    unlisted = sum(u.pw_shell not in shells for u in interactive) if shells not in (None, MISSING) else "미확인"
    manual(11, f"로그인 후보 {len(interactive)}개, UID 1~999 중 {sum(0 < u.pw_uid < 1000 for u in interactive)}개, "
           f"빈 셸 {sum(not u.pw_shell for u in interactive)}개, 등록 목록 외 {unlisted}개 · 서비스 용도 확인", failed=shells is None,
           reason="범위 제한" if shells is MISSING else None)
    su = [s.split() for s in active("/etc/pam.d/su") if s.startswith(("auth", "-auth", "@include"))]
    if su and su[0] == ["auth", "sufficient", "pam_rootok.so"]:
        su.pop(0)
    restricted = bool(su and su[0][1:3] in (["required", "pam_wheel.so"], ["requisite", "pam_wheel.so"])
                      and set(su[0][3:]) == {"group=sudo", "use_uid"}
                      and any(g.gr_name == "sudo" for g in groups))
    delegate = [s.split() for s in active("/etc/pam.d/su-l") if s.startswith(("auth", "-auth", "@include"))]
    delegated = delegate in ([["auth", "include", "su"]], [["@include", "su"]])
    put(6, OK if restricted and delegated else ASK,
        f"su sudo 그룹 필수 경로={restricted}, su-l 위임={delegated}")


def policy_values(lines, keys):
    # Only display recognized numeric settings. Never copy arbitrary module arguments.
    values = {}
    for line in lines:
        key, sep, value = map(str.strip, line.partition("="))
        if key in keys:
            values[key] = value if re.fullmatch(r"-?[0-9]{1,6}", value) else "?"
        elif key == "enforce_for_root" and not sep:
            values[key] = "yes"
    return values


def password_policy():
    evidence = []
    defaults = settings("/etc/login.defs")
    failed = defaults is None
    for key in ("PASS_MIN_DAYS", "PASS_MAX_DAYS"):
        rows = [s.split() for s in defaults or [] if s.split()[0] == key]
        valid = len(rows) == 1 and len(rows[0]) == 2 and re.fullmatch("[0-9]{1,6}", rows[0][1])
        evidence.append(f"{key}={rows[0][1] if valid else '?'}")
    modules = {
        "pam_pwquality.so": ("minlen", "minclass", "dcredit", "ucredit", "lcredit", "ocredit", "enforcing"),
        "pam_pwhistory.so": ("remember",),
        "pam_unix.so": ("remember",),
    }
    config = {}
    for module, name in (("pam_pwquality.so", "pwquality"), ("pam_pwhistory.so", "pwhistory")):
        path = Path("/etc/security") / (name + ".conf")
        paths = []
        if name == "pwquality":
            paths = sorted(path.with_suffix(".conf.d").glob("*.conf"))
        lines = [settings(p) for p in [*paths, path]]
        config[module] = policy_values((s for group in lines for s in group or []), modules[module])
        if None in lines:
            failed = True
            evidence.append(f"{name} 설정 일부 미확인")
    for name in ("common-password", "passwd"):
        stack = settings("/etc/pam.d/" + name)
        failed |= stack in (None, MISSING)
        found = []
        for line in stack or []:
            row = re.fullmatch(r"-?password\s+(\[[^]]+\]|\S+)\s+(\S+)(.*)", line)
            if not row or row[2] not in modules:
                continue
            module, args = row[2], row[3].split()
            control = row[1] if row[1] in ("required", "requisite", "sufficient", "optional") else "?"
            if row[1].startswith("["):
                control = "복합 제어"
            custom = any(a.startswith("conf=") for a in args)
            values = {} if custom else config.get(module, {}).copy()
            values.update(policy_values(args, modules[module]))
            opts = ",".join(f"{k}={v}" for k,v in values.items())
            found.append(f"{module[4:-3]}({control},{'별도 설정,' if custom else ''}{opts or '명시값 없음'})")
        evidence.append(name + " " + (" ".join(found) or ("조회 제한" if stack is None else "표준 모듈 미검출")))
    return " · ".join(evidence), failed


def shadow_fields():
    # Never retain hashes or emit account names.
    fields = {}
    with open("/etc/shadow") as stream:
        for line in stream:
            name, secret, _, low, high, *_ = line.rstrip().split(":")
            kind = ("locked" if secret.startswith(("!", "*")) else
                    "empty" if not secret else "modern" if secret.startswith(("$5$", "$6$", "$y$")) else "review")
            fields[name] = kind, low, high
    return fields


def passwords():
    try:
        fields = shadow_fields()
    except (OSError, ValueError):
        manual(2, "shadow 사용일 조회 제한 · " + password_policy()[0], failed=True)
        raise
    test(4, all(u.pw_passwd == "x" and u.pw_name in fields for u in users) and
         all(v[0] != "empty" for v in fields.values()), "로컬 passwd 참조 및 shadow 빈 값 검사")
    count = collections.Counter(v[0] for v in fields.values())
    put(13, ASK if count["review"] or count["empty"] else OK,
        f"SHA-2 또는 yescrypt {count['modern']}개, 잠금 {count['locked']}개, 기타 {count['review']+count['empty']}개")
    live = [fields[u.pw_name] for u in interactive if u.pw_name in fields and fields[u.pw_name][0] != "locked"]
    def days(value):
        return int(value) if re.fullmatch("[0-9]{1,9}", value) else None
    ages = [(days(lo), days(hi)) for _,lo,hi in live]
    low = sum(lo is None or lo < 1 for lo,_ in ages)
    high = sum(hi is None or not 1 <= hi <= 90 for _,hi in ages)
    reversed_age = sum(lo > hi for lo,hi in ages if None not in (lo,hi))
    missing = sum(u.pw_name not in fields for u in interactive)
    def span(values):
        known = [v for v in values if v is not None]
        return f"{min(known)}~{max(known)}" if known else "?"
    policy, failed = password_policy()
    put(2, BAD if low or high or reversed_age else ASK,
        f"잠금 제외 로그인 후보 {len(live)}개, shadow 누락 {missing}개, "
        f"설정 최소일 {span(lo for lo,_ in ages)}, 최대일 {span(hi for _,hi in ages)}, 최소 1일 이탈 {low}개, "
        f"최대 90일 이탈 {high}개, 최소>최대 {reversed_age}개 · {policy} · 조합·재사용 적용 경로 확인", failed=failed)


def lockout():
    config = settings("/etc/security/faillock.conf")
    auth = active("/etc/pam.d/common-auth")
    account = active("/etc/pam.d/common-account")
    modules = [s for s in auth if re.match(r"^-?auth\s", s) and "pam_faillock.so" in s.split()]
    limits = re.findall(r"(?m)^deny\s*=\s*([0-9]{1,6})$", "\n".join(config or []))
    override = any(re.search(r"\b(deny|conf)\s*=", s) for s in modules + account
                   if "pam_faillock.so" in s.split())
    limit = int(limits[0]) if len(limits) == 1 and not override and modules else None
    phases = [phase for phase in ("preauth", "authfail", "authsucc")
              if any(phase in s.split() for s in modules)]
    check = any("pam_faillock.so" in s.split() for s in account)
    # pam-auth-update permits local edits and jumps. Presence cannot prove enforcement.
    put(3, BAD if limit is not None and not 1 <= limit <= 10 else ASK,
        f"common-auth faillock {len(modules)}건 ({','.join(phases) or '-'}), common-account={check}, "
        f"deny={limit if limit is not None else '?'} · 기준 1~10, 개별 설정·분기와 login/sshd 포함 경로 확인",
        failed=config is None)


def homes():
    missing = wrong = unsafe = excluded = 0
    home_failed = file_failed = False
    for u in interactive:
        home = Path(u.pw_dir)
        try:
            if not home.is_absolute() or home.is_symlink():
                excluded += 1
                continue
            st = home.stat()
        except FileNotFoundError:
            missing += 1
            continue
        except OSError:
            home_failed = True
            continue
        wrong += st.st_uid != u.pw_uid or bool(st.st_mode & 2)
        missing += not stat.S_ISDIR(st.st_mode)
        for f in (".bashrc",".bash_profile",".profile",".cshrc",".login",".kshrc",".exrc",".netrc"):
            try:
                a = (home/f).lstat()
                unsafe += a.st_uid not in (0,u.pw_uid) or bool(a.st_mode & 0o022)
            except FileNotFoundError:
                pass
            except OSError:
                file_failed = True
    scope = f", 링크·비절대 경로 제외 {excluded}개"
    put(24, ASK if unsafe or missing or excluded else OK, f"로그인 셸 기준 초기화 파일 검토 대상 {unsafe}개" + scope,
        failed=home_failed or file_failed)
    put(31, BAD if wrong else ASK if missing or excluded else OK, f"로그인 셸 기준 소유권·기타 쓰기 이상 {wrong}개" + scope,
        failed=home_failed)
    put(32, BAD if missing else ASK if excluded else OK, f"로그인 셸 기준 홈 누락 {missing}개" + scope,
        failed=home_failed)


def locks_tmout(line):
    if "TMOUT" not in line:
        return False
    # Keep quotes until separators, reserved words and assignment prefixes are identified.
    tokens = re.findall(r"""[;&|()]+|(?:[^ \t\r\n;&|()'"\\]|\\.?|'[^']*'?|"(?:[^"\\]|\\.?)*"?)+""", line)
    try:
        for separator, group in itertools.groupby(tokens, lambda w: w[0] in ";&|()"):
            if separator:
                continue
            group = itertools.dropwhile(lambda w: w in ("{", "if", "then", "else", "do", "!"), group)
            group = itertools.dropwhile(lambda w: re.match(r"[a-zA-Z_][a-zA-Z_0-9]*=", w), group)
            # Read lazily so an incomplete tail cannot hide an earlier declaration.
            words = shlex.shlex(" ".join(group), posix=True)
            words.whitespace_split = True
            command = next(words, None)
            while command in ("builtin", "command"):
                command = next(words, None)
            if command not in ("readonly", "declare", "typeset"):
                continue
            locked = command == "readonly"
            options = True
            for word in words:
                if options and word.startswith(("-", "+")):
                    if word == "--":
                        options = False
                    elif any(flag in word for flag in "pfF"):
                        break  # Listing attributes or referring to functions.
                    elif "r" in word:
                        locked = word.startswith("-")
                    continue
                options = False
                if locked and word.partition("=")[0] == "TMOUT":
                    return True
    except ValueError:
        # A partial quote or line continuation is inconclusive.
        pass
    return False


def path_assignments(line):
    if "PATH" not in line:
        return
    # Keep quotes on the name so a quoted command argument cannot become an assignment.
    words = re.findall(r"""(?:[^\s;&|'"\\]|\\.?|'[^']*'|"(?:[^"\\]|\\.)*"|['"])+""", line)
    for word in words:
        name, sep, value = word.partition("=")
        if not sep or name not in ("PATH", "PATH+"):
            continue
        try:
            value = "".join(shlex.split(value))
        except ValueError:
            # Preserve the visible fragment of a continued or truncated assignment.
            value = value.strip("'\"")
        parts = value.split(":")
        if name == "PATH+":
            # The first fragment extends the previous PATH's last entry.
            parts = parts[1:]
        yield any(x in ("", ".", "./") for x in parts), "$" in value


def defaults():
    profile = [Path("/etc/profile"),Path("/etc/bash.bashrc"),*Path("/etc/profile.d").glob("*.sh")]
    sources = [settings(p) for p in profile if not p.is_symlink() and p.is_file()]
    lines = [line for source in sources for line in source or []]
    scope = f"전역 셸 {len(sources)-sources.count(None)}개 읽음, 누락·제외 {len(profile)-len(sources)+sources.count(None)}개"
    times = [int(v) for line in lines for v in re.findall(r"""\bTMOUT=['"]?([0-9]{1,6})['"]?(?=[;\s]|$)""", line)]
    locked = sum(locks_tmout(line) for line in lines)
    manual(12, f"{scope}, TMOUT 1~600초 {sum(1<=v<=600 for v in times)}건, 범위 밖 "
           f"{sum(not 1<=v<=600 for v in times)}건, readonly {locked}건 · 로그인 적용 확인", failed=None in sources)
    environment = settings("/etc/environment")
    assignments = [s for s in environment or [] if s.startswith(("PATH=", "export PATH="))]
    paths = [entry for line in lines + assignments for entry in path_assignments(line)]
    manual(14, f"{scope}, environment 포함 PATH 대입 {len(paths)}건, 현재·빈 경로 포함 "
           f"{sum(current for current, _ in paths)}건, "
           f"변수 참조 {sum(variable for _, variable in paths)}건 · root 로그인 순서 확인",
           failed=None in sources or environment is None)
    login = settings("/etc/login.defs")
    masks = [v for line in login or [] for v in re.findall(r"^UMASK\s+([0-7]{1,4})$", line)]
    shell = [int(v,8) for line in lines for v in re.findall(r"\bumask\s+([0-7]{1,4})(?=[;\s]|$)", line)]
    session_umask = re.compile(r"^-?session\s+(?:required|requisite|sufficient|optional|\[[^]]+\])"
                               r"\s+(?:/\S*/)?pam_umask\.so(?:\s|$)")
    pam = []
    failed = None in sources or login is None
    for name in ("common-session", "common-session-noninteractive", "login", "sshd"):
        stack = settings("/etc/pam.d/" + name)
        if stack is None:
            failed = True
            pam.append(f"{name} 조회 실패")
        elif stack is MISSING:
            pam.append(f"{name} 파일 없음")
        else:
            count = sum(bool(session_umask.match(line)) for line in stack)
            pam.append(f"{name} {count}건")
    manual(30, f"{scope}, login.defs UMASK={masks[0] if len(masks)==1 else '?'}, 셸 명시 {len(shell)}건 중 "
           f"0022 비트 누락 {sum(v & 0o022 != 0o022 for v in shell)}건, pam_umask 세션 직접 선언 "
           f"({', '.join(pam)}) · 로그인 시 실제 적용 미확인", failed=failed)


def adm_log(st, mode, owner):
    return (not mode & ~0o640 and group_matches(st, "adm")
            and any(u.pw_name == owner and u.pw_uid == st.st_uid for u in users))


def log_verdict(directory, name, st, mode):
    base = re.sub(r"\.[0-9]+(?:\.gz)?\Z", "", name)
    # Check nginx first. Even root ownership differs from the packaged logrotate rule.
    if directory == NGINX_LOG_DIR and base.endswith(".log") and not base.startswith("."):
        return ASK if st.st_nlink == 1 and adm_log(st, mode, "www-data") else BAD
    if not st.st_uid and not mode & ~0o644:
        return OK
    if directory != "/var/log":
        return BAD
    if base in ("auth.log", "syslog", "kern.log", "mail.log", "user.log", "cron.log",
                "ufw.log", "daemon.log", "mail.err", "mail.info", "mail.warn", "lpr.log",
                "messages", "debug", "cloud-init.log"):
        return ASK if adm_log(st, mode, "syslog") else BAD
    accounting = {"wtmp": 0o664, "lastlog": 0o664, "btmp": 0o660}
    if not st.st_uid and group_matches(st, "utmp") and mode == accounting.get(base):
        return ASK
    return BAD


def files():
    # Limit work to local configuration trees. Do not follow mount points or links.
    counts = collections.Counter()
    logs = collections.Counter()
    def fail(e):
        counts["errors"] += 1
    for base in ("/dev","/var/log","/etc","/usr/lib/systemd/system","/usr/bin","/usr/sbin"):
        errors = counts["errors"]
        mounts = linked_dirs = 0
        for directory, dirs, files in os.walk(base, onerror=fail):
            before = len(dirs)
            dirs[:] = [x for x in dirs if not os.path.ismount(os.path.join(directory,x))]
            mounts += before - len(dirs)
            for name in dirs+files:
                p = Path(directory)/name
                try:
                    s = p.lstat()
                except OSError:
                    counts["errors"] += 1
                    continue
                if stat.S_ISLNK(s.st_mode):
                    if directory == NGINX_LOG_DIR or str(p) == NGINX_LOG_DIR:
                        counts[67] += 1
                        logs["심볼릭 링크"] += 1
                        continue
                    linked_dirs += name in dirs
                    continue
                if base == "/dev":
                    counts[26] += stat.S_ISREG(s.st_mode)
                    continue
                mode = stat.S_IMODE(s.st_mode)
                regular = stat.S_ISREG(s.st_mode)
                counts["entries"] += 1
                counts["uid"] += s.st_uid not in uids
                counts["gid"] += s.st_gid not in local_groups
                counts[15] += s.st_uid not in uids or s.st_gid not in local_groups
                if name.startswith("."):
                    counts[33] += 1
                    counts["hidden_dirs"] += stat.S_ISDIR(s.st_mode)
                    counts["hidden_exec"] += regular and bool(mode & 0o111)
                    counts["hidden_write"] += bool(mode & 2)
                if not regular:
                    continue
                if "/systemd/system" in directory or directory.startswith(("/etc/rc", "/etc/init.d")):
                    counts["startup"] += 1
                    counts["startup_owner"] += s.st_uid != 0
                    counts["startup_write"] += bool(mode & 0o022)
                    counts[17] += bool(s.st_uid or mode & 0o022)
                if mode & 0o6000:
                    counts[23] += 1
                    counts["suid"] += bool(mode & 0o4000)
                    counts["sgid"] += bool(mode & 0o2000)
                    counts["special_write"] += bool(mode & 0o022)
                if mode & 2:
                    counts[25] += 1
                    counts["exec"] += bool(mode & 0o111)
                    counts["root"] += s.st_uid == 0
                if base == "/var/log":
                    counts["logs"] += 1
                    counts["owner"] += s.st_uid != 0
                    counts["mode"] += bool(mode & ~0o644)
                    verdict = log_verdict(directory, name, s, mode)
                    if verdict == ASK:
                        counts["exceptions"] += 1
                    elif verdict == BAD:
                        counts[67] += 1
                        kind = "로그인 이력" if re.fullmatch(r"(?:btmp|wtmp|lastlog)(?:[-.].*)?",name) else "기타"
                        logs[f"{kind} {mode:04o}"] += 1
        if base in ("/dev","/var/log"):
            i = 26 if base=="/dev" else 67
            denied = counts["errors"]-errors
            number = counts[i]
            state = ASK if number or denied else OK
            detail = "일반 파일"
            if i == 67:
                state = BAD if number else ASK if denied or mounts or linked_dirs or counts["exceptions"] or not counts["logs"] else OK
                detail = (f"일반 파일 {counts['logs']}개, 비root 소유 {counts['owner']}개, 0644 외 비트 {counts['mode']}개, "
                          f"마운트 제외 {mounts}개, 디렉터리 링크 제외 {linked_dirs}개, "
                          f"배포판 예외 후보 {counts['exceptions']}개, 그 외 이탈 분포 {dict(logs)}")
            put(i,state,f"{base} {detail} 후보 {number}개, 조회 오류 {denied}건", failed=bool(denied))
    detail = {
        15: f"대상 {counts['entries']}, 로컬 UID 미등록 {counts['uid']}, GID 미등록 {counts['gid']}",
        17: f"시작 파일 {counts['startup']}, 비root 소유 {counts['startup_owner']}, 그룹·기타 쓰기 {counts['startup_write']}",
        23: f"SUID {counts['suid']}, SGID {counts['sgid']}, 그룹·기타 쓰기 동시 허용 {counts['special_write']}",
        25: f"전체 쓰기 중 실행 비트 {counts['exec']}, root 소유 {counts['root']}",
        33: f"숨김 디렉터리 {counts['hidden_dirs']}, 실행 파일 {counts['hidden_exec']}, 전체 쓰기 {counts['hidden_write']}",
    }
    for i, evidence in detail.items():
        manual(i, f"한정 경로 검토 후보 {counts[i]}개, {evidence}, 조회 오류 {counts['errors']}건 · 예외와 미포함 경로 확인", failed=bool(counts['errors']))


def ftp_shell():
    shells = [u.pw_shell for u in users if u.pw_name == "ftp"]
    blocked = {"/bin/false", "/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin"}
    if not shells:
        state = NA
    elif any(re.fullmatch(r"/(?:usr/)?bin/(?:sh|bash|dash|zsh|ksh|csh|tcsh|fish)", s) for s in shells):
        state = BAD
    elif len(shells) == 1 and shells[0] in blocked:
        state = OK
    else:
        state = ASK
    put(55, state, f"FTP 전용 계정 {len(shells)}개, 표준 차단 셸 {sum(s in blocked for s in shells)}개")


def services():
    # Keep the unit type and the full stem. A process name alone may be a client.
    units, confirmed, failed = set(), set(), []
    try:
        rows = cmd("systemctl", "list-units", "--type=service", "--type=socket",
                   "--state=active,activating", "--no-legend", "--plain", "--no-pager", "--full")
    except (OSError, subprocess.SubprocessError, ValueError):
        rows = ""
    incomplete = not rows.strip()
    for line in rows.splitlines():
        fields = line.split()
        if len(fields) < 4 or not fields[0].endswith((".service", ".socket")):
            incomplete = True
            continue
        name, load, state, substate = fields[:4]
        stem, kind = name.rsplit(".", 1)
        stem = stem.partition("@")[0]
        key = "login.socket" if (stem, kind) == ("login", "socket") else stem
        units.add(key)
        if load != "loaded" or state != "active":
            continue
        if substate == "running" or (kind == "socket" and substate == "listening"):
            confirmed.add(key)
    if incomplete:
        failed.append("유닛")
    try:
        procs = set(cmd("ps", "-eo", "comm=").splitlines())
    except (OSError, subprocess.SubprocessError, ValueError):
        procs = set()
    if not procs:
        failed.append("프로세스")
    names = units | procs
    legacy = bool(names & {"inetd", "xinetd", "openbsd-inetd", "inetutils-inetd"})
    for pattern, controls, dependent in [
        ("finger fingerd in.fingerd",[34],[]),
        ("rlogin rlogind rsh rshd rexec rexecd shell login.socket in.rlogind in.rshd in.rexecd",[36],[27]),
        ("echo echo-stream echo-dgram discard daytime chargen time-stream time-dgram",[38],[]),
        ("nfs-server nfsd rpc.mountd nfs-kernel-server nfs-ganesha ganesha.nfsd",[39],[40]),
        ("autofs automount automountd",[41],[]),
        ("rpcbind portmap rpc.statd rpc.rquotad rpc.mountd",[42],[]),
        ("nis ypserv ypbind yppasswdd rpc.yppasswdd",[43],[]),
        ("tftp tftpd tftpd-hpa atftpd in.tftpd talk talkd ntalk ntalkd in.talkd in.ntalkd",[44],[]),
        ("postfix master sendmail exim exim4 opensmtpd smtpd",[],[45,46,47,48]),
        ("bind9 nsd named named-chroot unbound dnsmasq pdns coredns",[],[49,50,51]),
        ("telnet telnetd inetutils-telnetd in.telnetd",[52],[]),
        ("vsftpd pure-ftpd proftpd ftpd in.ftpd",[54],[53,56,57]),
        ("snmpd snmptrapd",[58],[59,60,61]),
        ("smb smbd samba samba-ad-dc nfs-server nfs-kernel-server nfs-ganesha ganesha.nfsd nfsd rpc.mountd vsftpd proftpd pure-ftpd ftpd in.ftpd",[],[35]),
    ]:
        related = set(pattern.split())
        observed = legacy or bool(names & related)
        direct = bool(confirmed & (related - {"snmptrapd"}))
        for n in controls + dependent:
            if n in (34, 44, 52, 58) and direct:
                state, detail = BAD, "전용 서비스 실행 또는 소켓 수신 확인"
            elif observed:
                state, detail = ASK, "관련 유닛·프로세스 또는 공용 데몬 확인 필요"
            elif failed:
                state, detail = ASK, "서비스 미사용 여부 미확인"
            else:
                state = OK if n in controls or n == 27 else NA
                detail = "표준 호스트 유닛·프로세스 미검출"
            if failed:
                detail += " · " + "·".join(failed) + " 목록 미확인"
            put(n, state, detail, failed=bool(failed))
    # An ssh process alone is an outbound client, unlike ssh.service or ssh.socket.
    attempt([1, 62], ssh_policy, units | (procs & {"sshd"}), confirmed, failed)
    if incomplete:
        for n in (65, 66):
            manual(n, "유닛 목록 미확인", failed=True)
        return
    attempt(66, log_policy, units)
    # Avoid D-Bus activation of timedated. This marker records a successful sync this boot.
    timesync = "systemd-timesyncd" in confirmed
    chrony = bool(confirmed & {"chrony", "chronyd"})
    marker = Path("/run/systemd/timesync/synchronized").is_file()
    ntp = bool(confirmed & {"ntp", "ntpsec"})
    put(65, OK if timesync and marker and not chrony and not ntp else ASK,
        f"timesyncd={timesync}, 이번 부팅 동기화 표식={marker}, chrony={chrony}, "
        f"ntp={ntp} · 현재 오차·동기화 원본 확인")


def journal_policy(base):
    dropins = {}
    for prefix in ("/usr/lib", "/usr/local/lib", "/run", "/etc"):
        directory = Path(prefix) / "systemd/journald.conf.d"
        try:
            for p in directory.iterdir():
                if p.name.endswith(".conf"):
                    dropins[p.name] = p
        except FileNotFoundError:
            continue
        except OSError:
            return "?", "?", len(dropins)
    values = {}
    for source in [None, *sorted(dropins)]:
        if source is None:
            rows = base or []
        else:
            p = dropins[source]
            if p.is_symlink():
                return "?", "링크 제외", len(dropins)
            rows = settings(p)
            if rows is None:
                return "?", "?", len(dropins)
        journal = source is None
        for line in rows:
            if line.startswith("["):
                journal = line == "[Journal]"
            elif journal and "=" in line:
                key, value = map(str.strip, line.split("=", 1))
                values[key] = value
    storage = values.get("Storage")
    if storage not in ("auto", "persistent", "volatile", "none"):
        storage = "?"
    limits = sum(bool(values.get(k)) for k in ("MaxRetentionSec", "SystemMaxUse", "RuntimeMaxUse"))
    return storage, limits, len(dropins)


def rotation_policy(rows):
    periods = [s for s in rows if s in ("hourly", "daily", "weekly", "monthly", "yearly")]
    counts = [m[1] for s in rows if (m := re.fullmatch(r"rotate\s+([0-9]{1,5})", s))]
    return (periods[0] if len(periods) == 1 else "?") + ", rotate=" + (
        counts[0] if len(counts) == 1 else "?")


def log_blocks(rows):
    # Only report explicit directives inside flat blocks. Never interpret script bodies.
    found = {name: [] for name in ("syslog", "auth.log", "kern.log", "cron.log")}
    header, body, script = [], None, False
    for line in rows or []:
        if script:
            script = line != "endscript"
        elif body is None:
            names, brace, rest = line.partition("{")
            header.extend(names.split())
            if brace:
                if rest.strip() or not header or not all(s.startswith("/") for s in header):
                    return "블록 해석 보류"
                body = []
        elif line == "}":
            for name in found:
                if "/var/log/" + name in header:
                    found[name].append(rotation_policy(body))
            header, body = [], None
        elif line in ("postrotate", "prerotate", "firstaction", "lastaction", "preremove"):
            script = True
        elif "{" in line or "}" in line or line.startswith("include"):
            return "블록 해석 보류"
        else:
            body.append(line)
    if header or body is not None:
        return "블록 해석 보류"
    return " / ".join(f"{name}={items[0] if len(items)==1 else '?'}" for name, items in found.items())


def log_policy(units):
    syslog = settings("/etc/rsyslog.conf")
    journal = settings("/etc/systemd/journald.conf")
    rotate = settings("/etc/logrotate.conf")
    dropin = settings("/etc/rsyslog.d/50-default.conf")
    selectors = sum(bool(re.match(r"^(?:authpriv|auth|cron|daemon|\*)[.,]", s)) for s in (syslog or []) + list(dropin or []))
    storage, limits, drops = journal_policy(journal)
    defaults = []
    for line in rotate or []:
        if "{" in line or line.startswith("include"):
            break
        defaults.append(line)
    rules = settings("/etc/logrotate.d/rsyslog")
    blocks = log_blocks(rules)
    manual(66, f"rsyslog={'rsyslog' in units}, auditd={'auditd' in units}, journald={'systemd-journald' in units}, "
           f"본파일·50-default 선택자 {selectors}건, Storage={storage}, 보존·용량 지시 {limits}건, 드롭인 {drops}개, "
           f"전역 순환={rotation_policy(defaults)}, rsyslog 블록 {blocks}, "
           f"기본 파일 미확인 {sum(x in (None, MISSING) for x in (syslog,journal,rotate))}개 · 포함 순서·실제 수집·보존 대조",
           failed=None in (syslog, dropin, journal, rotate, rules) or limits == "?")


def banner_text(path):
    # Stay under /etc. Open each component relative to a pinned directory without following links.
    parts = Path(path).relative_to("/etc").parts
    if not parts or ".." in parts:
        raise ValueError("banner scope")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/etc", flags | os.O_DIRECTORY)
    try:
        for component in parts[:-1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        with os.fdopen(os.open(parts[-1], flags, dir_fd=fd), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("banner type")
            data = stream.read(65537)
            if len(data) > 65536 or b"\0" in data:
                raise ValueError("banner format")
            return data.decode("utf-8-sig").strip()
    finally:
        os.close(fd)


def banner_policy(path, listening, failed):
    state, detail = ASK, "설정 미확인"
    if path == "none":
        detail = "미설정"
    elif path:
        try:
            text = banner_text(path)
        except FileNotFoundError:
            detail = "파일 없음"
        except OSError as error:
            failed |= error.errno not in (errno.ELOOP, errno.ENOTDIR)
            detail = "내용 조회 제한"
        except ValueError:
            detail = "내용 조회 제한"
        else:
            warning = re.search(r"\b(?:warning|unauthori[sz]ed|authori[sz]ed (?:users|access) only|prohibited|monitored)\b"
                                r"|경고|무단|허가된\s*사용자|접근\s*금지|불법\s*접속", text, re.I)
            detail = ("경고 문구 후보 있음" if warning else "경고 문구 미검출") if text else "빈 파일"
    if listening and detail in ("미설정", "파일 없음", "빈 파일"):
        state = BAD
    motd = Path("/etc/motd")
    try:
        present = motd.is_file() and motd.stat().st_size > 0
    except OSError:
        failed = True
        present = "미확인"
    put(62, state, f"SSH 기본 Banner {detail}, MOTD 비어 있지 않음={present} · 인증 전 문안·예외 확인", failed=failed)


def ssh_policy(names, confirmed, failed):
    ssh = {"ssh", "sshd"}
    legacy = any(results[n][0] != OK for n in (36, 52))
    if not ssh & names:
        put(1, ASK if legacy else OK, "표준 SSH 미검출 · 구형 원격 경로 확인", failed=bool(failed))
        return manual(62, "표준 SSH 미검출 · 다른 서비스 경고문 확인", failed=bool(failed))
    # -G works even when ssh.socket has not started ssh.service or created /run/sshd.
    config = dict(s.split(" ", 1) for s in cmd("sshd", "-G").splitlines() if " " in s)
    listening = bool(ssh & confirmed)
    attempt(62, banner_policy, config.get("banner"), listening, bool(failed))
    blocked = config["permitrootlogin"] == "no"
    put(1, BAD if listening and not blocked else ASK,
        f"SSH 서비스 실행 또는 소켓 수신={listening}, 기본 root 차단={blocked}, "
        f"구형 원격 경로 검토 필요={legacy} · Match·실제 수신 설정 확인", failed=bool(failed))


def cron():
    # Periodic scripts must remain executable. Test their ownership and write bits separately.
    bad = scripts = configs = unknown = commands = errors = 0
    def inspect(p, role):
        nonlocal bad, scripts, configs, unknown, commands, errors
        try:
            st = p.lstat()
        except FileNotFoundError:
            return
        except OSError:
            errors += 1
            return
        if not stat.S_ISREG(st.st_mode):
            unknown += 1
            return
        if role=="command":
            commands += 1
            if p.name == "crontab" and not st.st_uid and group_matches(st, "crontab") and stat.S_IMODE(st.st_mode) == 0o2755:
                unknown += 1
                return
            limit = 0o750
        elif role=="script":
            scripts += 1
            limit = 0o755
        else:
            configs += 1
            if not st.st_uid and not st.st_gid and stat.S_IMODE(st.st_mode) == 0o644 and (
                    p.parent == Path("/etc/cron.d") or p.name in ("crontab", "anacrontab", "at.deny")):
                unknown += 1
                return
            limit = 0o640
        bad += bool(st.st_uid or stat.S_IMODE(st.st_mode) & ~limit)
    for name in ("crontab","at"):
        inspect(Path("/usr/bin")/name,"command")
    for name in ("crontab","anacrontab","cron.allow","cron.deny","at.allow","at.deny"):
        inspect(Path("/etc")/name,"config")
    for d in ("cron.d","cron.hourly","cron.daily","cron.weekly","cron.monthly","cron.yearly"):
        directory = Path("/etc")/d
        try:
            if directory.is_dir() and not directory.is_symlink():
                for p in directory.iterdir():
                    if p.name != ".placeholder":
                        inspect(p,"config" if d=="cron.d" else "script")
            elif directory.is_symlink():
                unknown += 1
        except OSError:
            errors += 1
    for path in ("/var/spool/cron/crontabs", "/var/spool/cron/atjobs", "/var/spool/cron/atspool"):
        try:
            if Path(path).is_symlink():
                unknown += 1
                continue
            for p in Path(path).iterdir():
                if not path.endswith("/atjobs") or p.name != ".SEQ":
                    unknown += 1
        except FileNotFoundError:
            pass
        except OSError:
            errors += 1
    state = BAD if bad else ASK if unknown or not commands else OK
    put(37,state,f"명령 {commands}개, 설정 {configs}개, 실행 스크립트 {scripts}개 · 권한 이탈 {bad}개, 배포판 권한·예약·링크 별도 확인 {unknown}건, "
        f"조회 오류 {errors}건", failed=bool(errors))


def firewall():
    # Read persistent UFW intent separately from the kernel rules. Never run ufw init scripts.
    ufw = settings("/etc/ufw/ufw.conf")
    enabled = [m[1] for line in ufw or [] if (m := re.fullmatch("ENABLED=(yes|no)", line))]
    apparmor = settings("/sys/module/apparmor/parameters/enabled")
    detail = (f"UFW 설정={enabled[0] if len(enabled)==1 else '?'}, "
              f"AppArmor 커널 활성={'예' if apparmor == ['Y'] else '미확인'}")
    failed = ufw is None or apparmor is None
    try:
        objects = json.loads(cmd("nft", "-j", "list", "chains"))["nftables"]
        chains = [obj["chain"] for obj in objects if "chain" in obj and obj["chain"].get("hook") == "input"]
        drop = sum(c.get("policy") == "drop" for c in chains)
        detail += f", nft 입력 체인 {len(chains)}개 중 기본 차단 {drop}개"
    except FileNotFoundError:
        detail += ", nft 명령 없음"
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        failed = True
        detail += ", nft 조회 제한"
    manual(28, detail + " · 실제 허용 규칙과 승인 범위 대조", failed=failed)


def patch():
    # Use only local APT lists and dpkg status. Disable both persistent cache files.
    indexes = any("_Packages" in p.name for p in Path("/var/lib/apt/lists").iterdir())
    if not indexes:
        return manual(64, "APT 패키지 색인 미검출 · 최신성 확인")
    rows = cmd("apt", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
               "list", "--upgradable").splitlines()
    if not rows or rows[0] != "Listing...":
        raise ValueError("APT format")
    pending = security = kernel = unknown = 0
    for line in rows[1:]:
        match = re.match(r"^([a-z0-9+.-]+)/(\S+)\s+\S+\s+\S+\s+\[upgradable from: ", line)
        if not match:
            unknown += 1
            continue
        pending += 1
        security += any(s.endswith("-security") for s in match[2].split(","))
        kernel += match[1].startswith(("linux-image-", "linux-modules-", "linux-headers-"))
    manual(64, f"APT 캐시 갱신 후보 {pending}개, 보안 저장소 표시 {security}개, 커널 계열 {kernel}개, "
           f"미분류 {unknown}행 · 색인 시점·보안 공지와 설치 이력 대조", failed=bool(unknown))


def main():
    global users,groups,interactive,uids,gids,local_groups
    osinfo = platform.freedesktop_os_release()
    if osinfo.get("ID") != "ubuntu" or osinfo.get("VERSION_ID") != "24.04":
        sys.exit("Ubuntu 24.04 only")
    users = [pwd.struct_passwd((x[0],x[1],int(x[2]),int(x[3]),*x[4:])) for x in
             (s.split(":") for s in read("/etc/passwd").splitlines() if s)]
    groups = [grp.struct_group((x[0],"",int(x[2]),list(filter(None,x[3].split(","))))) for x in
              (s.split(":") for s in read("/etc/group").splitlines() if s)]
    uids = {u.pw_uid for u in users}
    gids = {u.pw_gid for u in users}
    local_groups = {g.gr_gid for g in groups}
    interactive = [u for u in users if Path(u.pw_shell).name not in ("nologin","false","sync","halt","shutdown")]
    attempt([5,6,7,8,9,10,11],accounts)
    attempt([2,4,13],passwords)
    attempt(3,lockout)
    attempt([24,31,32],homes)
    attempt([12,14,30],defaults)
    attempt([15,17,23,25,26,33,67],files)
    for n, paths, mode in [
        (16, ["/etc/passwd"], 0o644),
        (18, ["/etc/shadow"], 0o400),
        (19, ["/etc/hosts"], 0o644),
        (20, ["/etc/inetd.conf", "/etc/xinetd.conf"], 0o600),
        (21, ["/etc/rsyslog.conf", "/etc/syslog.conf"], 0o640),
        (22, ["/etc/services"], 0o644),
        (29, ["/etc/hosts.lpd"], 0o600),
    ]:
        owner = tuple(u.pw_uid for u in users if u.pw_name in ("root", "bin", "sys")) if n in (21, 22) else (0,)
        attempt(n, access, n, paths, mode, owner, NA if n == 20 else OK if n == 29 else ASK)
    attempt(55,ftp_shell)
    attempt([1,27,62,*range(34,37),*range(38,55),*range(56,62),65,66],services)
    attempt(28,firewall)
    attempt(37,cron)
    attempt(63,access,63,["/etc/sudoers"],0o640, (0,), ASK)
    attempt(64,patch)
    if set(results)!=set(range(1,68)) or not len(PAGES)==len(LEVELS)==len(TITLES)==67:
        raise RuntimeError("Incomplete checklist")
    print(f"# KISA 2026 Unix v{VERSION} · Ubuntu 24.04 · {datetime.datetime.now().astimezone().isoformat()} · root={root}")
    print("# 호스트 한정 · U-63은 0640 이하로 해석, U-37 실행 스크립트는 0755 이하 · 컨테이너 별도")
    print("코드\t중요도\t쪽\t항목\t판정\t근거")
    for n in range(1,68):
        print(f"U-{n:02}",LEVELS[n-1],PAGES[n-1],TITLES[n-1],*results[n],sep="\t")
    print("#",dict(collections.Counter(v[0] for v in results.values())))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, IndexError):
        sys.exit("기본 시스템 정보 조회 실패 · 불완전한 결과는 폐기하세요.")
