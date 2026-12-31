#!/usr/bin/python3 -I
"""Local Rocky Linux 10 configuration review. KISA 2026 Unix pp. 8-171.
https://www.kisa.or.kr/2060204/form?postSeq=22
Run with /usr/bin/python3 -I. Only the caller redirects stdout to a report.
"""
import collections
import datetime
import grp
import ipaddress
import shlex
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import sys

VERSION = "1.1"
LEVELS = "상상상상상상하중하중하하중상상상상상상상상상상상상상상상하중중중하상상상상상상상상상상상상상상중상상중중하중중하중중상중상하중상중중중"
PAGES = list(map(int, "12 15 21 25 27 29 31 32 33 34 35 36 37 39 40 41 42 44 45 46 48 49 50 51 52 53 54 56 61 62 65 66 67 68 70 77 80 83 86 89 93 96 99 102 105 111 113 116 118 121 122 124 127 131 134 135 139 141 143 145 148 150 159 160 164 166 171".split()))
TITLES = """root 원격 로그인|암호 정책|실패 잠금|암호 분리 저장|UID 0|su 그룹 제한|계정 필요성|관리 그룹|그룹 필요성|UID 중복|로그인 셸|유휴 종료|암호 저장 방식
root PATH|소유자 누락|passwd|시작 파일|shadow|hosts|inetd|syslog 설정|services|특수 권한|셸 초기화 파일|전체 쓰기 허용|장치 디렉터리|r 계열 신뢰 파일|접속 제한|hosts.lpd|UMASK|홈 소유권|홈 존재|숨김 항목
Finger|익명 공유|r 서비스|cron 및 at|구형 응답 서비스|NFS 사용|NFS 접근|자동 마운트|RPC|NIS|TFTP 및 Talk|메일 패치|메일 실행|메일 릴레이|메일 조회 제한|DNS 패치|영역 전송|동적 DNS|Telnet|FTP 배너|평문 FTP|FTP 셸|FTP 접근|FTP root 제한|SNMP 사용|SNMP 버전|SNMP 인증|SNMP 접근|경고문|sudo 권한
보안 패치|시각 동기화|로그 정책|로그 권한""".replace("\n","|").split("|")
OK, BAD, ASK, NA = "양호", "취약", "수동 확인", "해당 없음"
results = {}
env = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", HOME=str(Path.home()) if os.geteuid() else "/root")
root = os.geteuid() == 0


def cmd(*args):
    return subprocess.check_output(args, env=env, cwd="/", stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, text=True, timeout=20).strip()


def read(path):
    return Path(path).read_text(errors="replace")


def active(path):
    return [s.partition("#")[0].strip() for s in read(path).splitlines()
            if s.partition("#")[0].strip()]


def put(i, state, evidence):
    if i in results:
        raise ValueError(i)
    results[i] = state, " ".join(str(evidence).split())


def test(i, condition, evidence):
    put(i, OK if condition else BAD, evidence)


def manual(i, evidence):
    put(i, ASK, evidence)


def access(i, files, limit, owners=(0,), absent=NA):
    found, error = [], False
    for f in files:
        try:
            st = Path(f).lstat()
        except FileNotFoundError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISREG(st.st_mode):
            manual(i, "링크 또는 비정규 파일 확인")
            return
        found.append(f"{f} uid={st.st_uid} {mode:04o}")
        error |= st.st_uid not in owners or bool(mode & ~limit)
    if found:
        test(i, not error, ", ".join(found))
    else:
        put(i, absent, "기준 파일 없음")


def attempt(key, fn, *args):
    try:
        fn(*args)
    except (OSError, subprocess.SubprocessError, KeyError, IndexError, ValueError, StopIteration) as e:
        for n in ([key] if isinstance(key, int) else key):
            if n not in results:
                manual(n, f"조회 제한 {type(e).__name__} · 관리자 실행 또는 구성 확인")


def accounts():
    uid = collections.Counter(u.pw_uid for u in users)
    test(5, uid[0] == 1 and any(u.pw_name == "root" and u.pw_uid == 0 for u in users),
         f"UID 0 계정 {uid[0]}개")
    test(10, max(uid.values()) == 1, f"중복 UID {sum(v>1 for v in uid.values())}개")
    manual(7, f"로컬 계정 {len(users)}개 · 사용 목적 대조")
    manual(8, f"wheel 명시적 멤버 {len(grp.getgrnam('wheel').gr_mem)}명 · 승인 명단 대조")
    manual(9, f"멤버·기본 사용자 없는 로컬 그룹 {sum(not g.gr_mem and g.gr_gid not in gids for g in groups)}개 · 파일 소유 용도 확인")
    manual(11, f"로그인 가능 셸 {len(interactive)}개, UID 1~999 중 {sum(0 < u.pw_uid < 1000 for u in interactive)}개 · 계정 용도 확인")
    su = [s.split() for s in active("/etc/pam.d/su") if s.startswith("auth")]
    wheel = [i for i,r in enumerate(su) if r[1:3] in (["required","pam_wheel.so"],["requisite","pam_wheel.so"])
             and set(r[3:]) <= {"group=wheel","debug","use_uid"} and "group=wheel" in r]
    no_auth = not any(s.split()[0]=="auth" for s in active("/etc/pam.d/postlogin"))
    safe = bool(wheel) and all(r[1] in ("required","requisite","substack") or
                              (no_auth and r[1:]==["include","postlogin"]) or
                              r[1:] == ["sufficient","pam_rootok.so"] for r in su[:wheel[0]])
    delegate = [s.split() for s in active("/etc/pam.d/su-l") if s.startswith("auth")]
    put(6, OK if safe and delegate==[["auth","include","su"]] else ASK,
        f"su wheel 필수 경로={safe}, su-l 위임={delegate==[['auth','include','su']]}")


def passwords():
    # Never retain hashes or emit account names.
    fields = {}
    with open("/etc/shadow") as stream:
        for line in stream:
            name, secret, _, low, high, *_ = line.rstrip().split(":")
            kind = ("locked" if secret.startswith(("!", "*")) else
                    "empty" if not secret else "modern" if secret.startswith(("$5$", "$6$", "$y$")) else "review")
            fields[name] = kind, low, high
    test(4, all(u.pw_passwd == "x" and u.pw_name in fields for u in users) and
         all(v[0] != "empty" for v in fields.values()), "로컬 passwd 참조 및 shadow 빈 값 검사")
    count = collections.Counter(v[0] for v in fields.values())
    put(13, ASK if count["review"] or count["empty"] else OK,
        f"SHA-2 또는 yescrypt {count['modern']}개, 잠금 {count['locked']}개, 기타 {count['review']+count['empty']}개")
    live = [fields[u.pw_name] for u in interactive if fields[u.pw_name][0] != "locked"]
    drift = sum(not (lo.isdigit() and hi.isdigit() and 1 <= int(lo) <= int(hi) <= 90)
                for _,lo,hi in live)
    pam = active("/etc/pam.d/system-auth")
    history = any("pam_pwhistory.so" in s for s in pam)
    put(2, BAD if drift else ASK, f"로그인 계정 중 최소 1일·최대 90일 이탈 {drift}개, pwhistory={history} · 조합·재사용 별도 확인")


def lockout():
    limits = re.findall(r"(?m)^deny\s*=\s*(\d+)$", "\n".join(active("/etc/security/faillock.conf")))
    stacks = [active("/etc/pam.d/"+f) for f in ("system-auth","password-auth")]
    modules = [s for stack in stacks for s in stack if "pam_faillock.so" in s.split()]
    if not modules:
        return manual(3, "표준 PAM에 faillock 없음 · 다른 인증 정책 확인")
    if len(limits)!=1 or any(re.search(r"\b(deny|conf)\s*=",s) for s in modules):
        return manual(3, "기본값·개별 모듈 설정의 유효 임계값 확인")
    n = int(limits[0])
    if not 1 <= n <= 10:
        return put(3, BAD, f"deny={n} · 기준 1~10")
    cmd("authselect","check")
    features = cmd("authselect","current","-r").split()
    standard = features[0]=="local" and "with-faillock" in features
    for stack in stacks:
        auth = [s.split()[1:3] for s in stack if s.split()[0]=="auth"]
        standard &= auth == [["required","pam_env.so"],["required","pam_faildelay.so"],
                             ["required","pam_faillock.so"],["sufficient","pam_unix.so"],
                             ["required","pam_faillock.so"],["required","pam_deny.so"]]
        standard &= any(s.split()[:3]==["account","required","pam_faillock.so"] for s in stack)
        standard &= all(any("pam_faillock.so" in s and opt in s.split() for s in stack)
                        for opt in ("preauth","authfail"))
    for name, target in (("login","system-auth"),("sshd","password-auth")):
        lines = [s.split() for s in active("/etc/pam.d/"+name)]
        standard &= [r for r in lines if r[0]=="auth"] == [
            ["auth","substack",target],["auth","include","postlogin"]]
        standard &= ["account","include",target] in lines
    if standard and root:
        standard &= "usepam yes" in cmd("sshd","-T").splitlines()
    put(3, OK if standard and root else ASK, f"deny={n}, authselect 로컬 표준 경로={standard} · login/sshd")


def homes():
    missing = wrong = unsafe = 0
    for u in interactive:
        home = Path(u.pw_dir)
        if not home.is_absolute() or home.is_symlink():
            raise ValueError("home")
        try:
            st = home.stat()
        except FileNotFoundError:
            missing += 1
            continue
        wrong += st.st_uid != u.pw_uid or bool(st.st_mode & 2)
        missing += not stat.S_ISDIR(st.st_mode)
        for f in (".bashrc",".bash_profile",".profile",".cshrc",".login",".kshrc",".exrc",".netrc"):
            try:
                a = (home/f).lstat()
                unsafe += a.st_uid not in (0,u.pw_uid) or bool(a.st_mode & 0o022)
            except FileNotFoundError:
                pass
    put(24, ASK if unsafe or missing else OK, f"로그인 셸 기준 초기화 파일 검토 대상 {unsafe}개")
    put(31, BAD if wrong else ASK if missing else OK, f"로그인 셸 기준 소유권·기타 쓰기 이상 {wrong}개")
    test(32, missing==0, f"로그인 셸 기준 홈 누락 {missing}개")


def defaults():
    profile = [Path("/etc/profile"),Path("/etc/bashrc"),*Path("/etc/profile.d").glob("*.sh")]
    times = [v for p in profile if p.is_file() for l in active(p) for v in re.findall(r"\bTMOUT=(\d+)",l)]
    manual(12, f"전역 셸 TMOUT={times}, 실제 로그인 셸 1~600초 확인")
    manual(14, "sudo 환경과 root 로그인 PATH가 다를 수 있어 실제 로그인 셸에서 확인")
    um = [s.split()[1] for s in active("/etc/login.defs") if s.startswith("UMASK") and len(s.split())>1]
    manual(30, f"login.defs {um} · PAM 및 로그인 셸의 유효값 확인")


def files():
    # Limit work to local configuration trees. Do not follow mount points or links.
    counts = collections.Counter()
    logs = collections.Counter()
    def fail(e):
        counts["errors"] += 1
    for base in ("/dev","/var/log","/etc","/usr/lib/systemd/system","/usr/bin","/usr/sbin"):
        errors = counts["errors"]
        for directory, dirs, files in os.walk(base, onerror=fail):
            dirs[:] = [x for x in dirs if not os.path.ismount(os.path.join(directory,x))]
            for name in dirs+files:
                p = Path(directory)/name
                try:
                    s = p.lstat()
                except OSError:
                    counts["errors"] += 1
                    continue
                if stat.S_ISLNK(s.st_mode):
                    continue
                if base == "/dev":
                    counts[26] += stat.S_ISREG(s.st_mode)
                    continue
                counts[15] += s.st_uid not in uids or s.st_gid not in local_groups
                counts[33] += name.startswith(".")
                if not stat.S_ISREG(s.st_mode):
                    continue
                counts[17] += ("/systemd/system" in directory or directory.startswith("/etc/rc")) and (s.st_uid!=0 or bool(s.st_mode&2))
                counts[23] += bool(s.st_mode & 0o6000)
                counts[25] += bool(s.st_mode & 2)
                if base=="/var/log" and (s.st_uid!=0 or s.st_mode & 0o7133):
                    kind = "로그인 이력" if re.fullmatch(r"(?:btmp|wtmp|lastlog)(?:[-.].*)?",name) else "기타"
                    logs[f"{kind} {stat.S_IMODE(s.st_mode):04o}"] += 1
        if base in ("/dev","/var/log"):
            i = 26 if base=="/dev" else 67
            denied = counts["errors"]-errors
            number = counts[26] if i==26 else sum(logs.values())
            state = BAD if i==67 and number else ASK if number or denied else OK
            detail = f"{dict(logs)} · root 및 0644 권한 비트 기준, 기본값 대조" if i==67 else "일반 파일"
            put(i,state,f"{base} {detail} 후보 {number}개, 조회 오류 {denied}건")
    for i in (15,17,23,25,33):
        manual(i, f"한정 경로 검토 후보 {counts[i]}개, 조회 오류 {counts['errors']}건 · 예외와 미포함 경로 별도 확인")


def services():
    units = {line.split()[0].split(".")[0].split("@")[0] for line in
             cmd("systemctl","list-units","--type=service","--type=socket","--state=active,activating","--no-legend","--plain","--no-pager").splitlines() if line.strip()}
    procs = set(cmd("ps","-eo","comm=").split())
    if not units or not procs:
        raise ValueError("incomplete")
    names = units | procs
    legacy = bool(names & {"inetd","xinetd"})
    def running(pattern):
        return legacy or bool(names.intersection(pattern.split()))
    for pattern, controls, dependent in [
        ("finger fingerd in.fingerd",[34],[]),
        ("rlogin rlogind rsh rshd rexec rexecd shell login.socket in.rlogind in.rshd in.rexecd",[36],[27]),
        ("echo echo-stream echo-dgram discard daytime chargen time-stream time-dgram",[38],[]),
        ("nfs-server nfsd rpc.mountd nfs-kernel-server",[39],[40]),
        ("autofs automount automountd",[41],[]),
        ("rpcbind portmap rpc.statd rpc.rquotad rpc.mountd",[42],[]),
        ("ypserv ypbind yppasswdd rpc.yppasswdd",[43],[]),
        ("tftp tftpd in.tftpd talk talkd ntalk ntalkd",[44],[]),
        ("postfix master sendmail exim exim4 opensmtpd smtpd",[],[45,46,47,48]),
        ("named named-chroot unbound dnsmasq pdns coredns",[],[49,50,51]),
        ("telnet telnetd in.telnetd",[52],[]),
        ("vsftpd pure-ftpd proftpd ftpd in.ftpd",[54],[53,56,57]),
        ("snmpd snmptrapd",[58],[59,60,61]),
        ("smb smbd samba nfs-server nfsd vsftpd proftpd pure-ftpd ftpd",[],[35]),
    ]:
        enabled = running(pattern)
        for n in controls+dependent:
            put(n, ASK if enabled else OK if n in controls or n==27 else NA,
                "관련 서비스 또는 inetd 확인 필요" if enabled else "표준 호스트 유닛·프로세스 미검출")
    ftp = [u for u in users if u.pw_name=="ftp"]
    put(55, NA if not ftp else BAD if ftp[0] in interactive else OK, f"ftp 계정 {len(ftp)}개")
    synced = cmd("timedatectl","show","-p","NTPSynchronized","--value")
    put(65, OK if synced=="yes" and "chronyd" in units else ASK, f"chronyd={'chronyd' in units}, NTP={synced}")
    manual(66, f"rsyslog={'rsyslog' in units}, auditd={'auditd' in units} · 정책과 실제 수집·보존 대조")

def ssh_policy():
    def config(*args):
        return dict(s.split(" ",1) for s in cmd("sshd","-T",*args).splitlines() if " " in s)
    base = config()
    banner = base.get("banner")
    motd = Path("/etc/motd")
    missing = banner=="none" and cmd("systemctl","is-active","sshd")=="active"
    put(62, BAD if missing else ASK,
        f"SSH 기본 Banner={'없음' if missing else '내용 확인'}, MOTD 비어 있지 않음={motd.is_file() and motd.stat().st_size>0} · 인증 전 경고 별도 확인")
    if base["permitrootlogin"]!="no":
        return put(1,BAD,"SSH 기본 root 직접 로그인 차단 미설정")
    legacy = any(results[n][0]!=OK for n in (36,52))
    zones = [s.split()[0] for s in cmd("firewall-cmd","--get-active-zones").splitlines()
             if s and not s[0].isspace()]
    checked = 0
    narrow = len(zones)==1 and base.get("port")=="22"
    for z in zones:
        zone = "--zone="+z
        narrow &= not cmd("firewall-cmd",zone,"--list-services")
        narrow &= not cmd("firewall-cmd",zone,"--list-ports")
        narrow &= bool(re.search(r"(?m)^\s*target: (default|DROP|REJECT)$",cmd("firewall-cmd",zone,"--list-all")))
        for line in cmd("firewall-cmd",zone,"--list-rich-rules").splitlines():
            r = shlex.split(line)
            if len(r)!=7 or r[:3]!=["rule","family=ipv4","source"] or not r[3].startswith("address=") or r[4:]!=["service","name=ssh","accept"]:
                narrow = False
                continue
            net = ipaddress.IPv4Network(r[3].split("=")[1])
            if net.prefixlen!=32:
                narrow = False
                continue
            addr = net.network_address
            ctx = f"user=root,addr={addr},host={addr}"
            if config("-C",ctx)["permitrootlogin"]!="no":
                return put(1,BAD,"허용 IP 중 SSH root 직접 로그인 예외 존재")
            checked += 1
    put(1, OK if narrow and checked and not legacy else ASK,
        f"SSH 기본 및 단일 IP {checked}개 root 차단, 단일 영역 제한={narrow}, 구형 원격 경로 검토 필요={legacy}")


def cron():
    # Periodic scripts must remain executable. Test their ownership and write bits separately.
    bad = scripts = configs = unknown = commands = 0
    def inspect(p, role):
        nonlocal bad, scripts, configs, unknown, commands
        try:
            st = p.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISREG(st.st_mode):
            unknown += 1
            return
        if role=="command":
            commands += 1
            limit = 0o750
        elif role=="script":
            scripts += 1
            limit = 0o755
        else:
            configs += 1
            limit = 0o640
        bad += bool(st.st_uid or stat.S_IMODE(st.st_mode) & ~limit)
    for name in ("crontab","at"):
        inspect(Path("/usr/bin")/name,"command")
    for name in ("crontab","anacrontab","cron.allow","cron.deny","at.allow","at.deny"):
        inspect(Path("/etc")/name,"config")
    for d in ("cron.d","cron.hourly","cron.daily","cron.weekly","cron.monthly"):
        directory = Path("/etc")/d
        if directory.is_dir() and not directory.is_symlink():
            for p in directory.iterdir():
                inspect(p,"config" if d=="cron.d" else "script")
        elif directory.is_symlink():
            unknown += 1
    for path in ("/var/spool/cron","/var/spool/at"):
        try:
            for p in Path(path).iterdir():
                if path!="/var/spool/at" or p.name!=".SEQ":
                    unknown += 1
        except FileNotFoundError:
            pass
        except PermissionError:
            unknown += 1
    state = BAD if bad else ASK if unknown or not commands else OK
    put(37,state,f"명령 {commands}개, 설정 {configs}개, 실행 스크립트 {scripts}개 · 권한 이탈 {bad}개, 별도 확인 {unknown}건")


def firewall():
    live = cmd("firewall-cmd","--get-active-zones")
    zones = [s.split()[0] for s in live.splitlines() if s and not s[0].isspace()]
    counts = []
    for z in zones:
        options = ["--zone="+z,"--list-rich-rules"]
        rules = set(cmd("firewall-cmd",*options).splitlines())
        permanent = set(cmd("firewall-cmd","--permanent",*options).splitlines())
        counts.append(f"rich 규칙 {len(rules)}개, 영구 일치={rules==permanent}")
    manual(28, f"활성 영역 {len(zones)}개 {counts} · 허용 범위와 승인 목록 대조")


def patch():
    p = subprocess.run(["dnf","-C","-q","check-update","--security"],env=env,cwd="/",
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
    manual(64, {0:"캐시상 대기 없음",100:"캐시상 대기 있음"}.get(p.returncode,"캐시 조회 실패")+" · 최신 공지와 정기 패치 이력 대조")


def main():
    global users,groups,interactive,uids,gids,local_groups
    osinfo = platform.freedesktop_os_release()
    if osinfo["ID"]!="rocky" or osinfo["VERSION_ID"].split(".")[0]!="10":
        sys.exit("Rocky Linux 10 only")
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
    for n,paths,mode in [(16,"passwd",0o644),(18,"shadow",0o400),(19,"hosts",0o644),
                          (20,"inetd.conf xinetd.conf",0o600),(21,"rsyslog.conf syslog.conf",0o640),
                          (22,"services",0o644),(29,"hosts.lpd",0o600)]:
        owner = tuple(g.pw_uid for g in users if g.pw_name in ("root","bin","sys")) if n in (21,22) else (0,)
        attempt(n,access,n,["/etc/"+x for x in paths.split()],mode,owner,NA if n==20 else OK if n==29 else ASK)
    attempt([27,*range(34,37),*range(38,62),65,66],services)
    attempt([1,62],ssh_policy)
    attempt(28,firewall)
    attempt(37,cron)
    attempt(63,access,63,["/etc/sudoers"],0o640, (0,), ASK)
    attempt(64,patch)
    if set(results)!=set(range(1,68)) or not len(PAGES)==len(LEVELS)==len(TITLES)==67:
        raise RuntimeError("Incomplete checklist")
    print(f"# KISA 2026 Unix v{VERSION} · {os.uname().nodename} · {osinfo['VERSION_ID']} · {datetime.datetime.now().astimezone().isoformat()} · root={root}")
    print("# 호스트 한정 · U-63은 0640 이하로 해석, U-37 실행 스크립트는 0755 이하 · 컨테이너 별도")
    print("코드\t중요도\t쪽\t항목\t판정\t근거")
    for n in range(1,68):
        print(f"U-{n:02}",LEVELS[n-1],PAGES[n-1],TITLES[n-1],*results[n],sep="\t")
    print("#",dict(collections.Counter(v[0] for v in results.values())))


if __name__ == "__main__":
    main()
