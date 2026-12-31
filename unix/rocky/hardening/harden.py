#!/usr/bin/python3 -I
"""Opt-in controls for stock Rocky Linux 10. Never import or evaluate host configuration."""
import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path("/")
OWNER = GROUP = 0
STORE = "var/lib/kisa-hardening"
SSH = "etc/ssh/sshd_config"
NOTICE = "etc/issue.net"
JOURNAL = "etc/systemd/journald.conf.d"
DROP = JOURNAL + "/90-kisa.conf"
ROTATE = "etc/logrotate.d/rsyslog"
RULES = "etc/audit/rules.d/70-kisa.rules"
LOGS = ("messages", "secure", "cron")
ENV = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", HOME="/root")


class Stop(Exception):
    pass


def require(condition, reason="Unsupported configuration or conflicting policy"):
    if not condition:
        raise Stop(reason)


def run(*args):
    try:
        return subprocess.check_output(args, cwd="/", env=ENV, stdin=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=40, text=True,
                                       errors="replace" if args[0] == "tail" else "strict").strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise Stop("Command failed: " + args[0]) from None


def path(name):
    # No operator-supplied paths. Reject links, writable parents, ACLs and shared inodes.
    require(name and not name.startswith("/") and ".." not in name.split("/"))
    p = ROOT
    for part in name.split("/"):
        p /= part
        try:
            st = p.lstat()
        except FileNotFoundError:
            continue
        require(st.st_uid == OWNER and not stat.S_ISLNK(st.st_mode))
        if stat.S_ISDIR(st.st_mode):
            require(not st.st_mode & 0o022)
        else:
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
            require(not set(os.listxattr(p)) - {"security.selinux"})
    return p


def read(name):
    p = path(name)
    require(p.stat().st_size <= 1024 * 1024 and not p.stat().st_mode & 0o022)
    return p.read_bytes().decode("utf-8")


def files(directory, pattern):
    p = path(directory)
    if p.exists():
        for item in sorted(p.iterdir()):
            if item.match(pattern):
                yield directory + "/" + item.name


def active(text):
    return [s.partition("#")[0].strip() for s in text.splitlines() if s.partition("#")[0].strip()]


def state(name, metadata):
    p = path(name)
    if not p.exists():
        return None
    st = p.stat()
    data = dict(mode=stat.S_IMODE(st.st_mode), gid=st.st_gid)
    if metadata:
        data.update(dev=st.st_dev, ino=st.st_ino)
    else:
        require(not data["mode"] & 0o7000)
        data["text"] = read(name)
    return data


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def write(name, data):
    p = path(name)
    if data is None:
        p.unlink(missing_ok=True)
    elif "text" not in data:
        p.chmod(data["mode"])
    else:
        with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
            tmp = Path(f.name)
        try:
            tmp.write_text(data["text"], encoding="utf-8")
            os.chown(tmp, OWNER, data["gid"])
            tmp.chmod(data["mode"])
            os.replace(tmp, p)
            run("restorecon", str(p))
        finally:
            tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def signals(recovering=False):
    watched = (signal.SIGHUP, signal.SIGTERM, signal.SIGINT)
    armed = True

    def interrupted(signum, frame):
        nonlocal armed
        # A second Python handler can already be pending when the first one runs.
        if not armed:
            return
        armed = False
        raise Stop("Interrupted")

    previous = {}
    try:
        for sig in watched:
            previous[sig] = signal.signal(sig, signal.SIG_IGN if recovering else interrupted)
        yield
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)


class Plan:
    def __init__(self, kind):
        self.kind = kind
        self.items = {}
        self.extra = {}
        self.candidate = None
        self.installed = None

    def config(self, name, text, mode=0o600, new=False):
        old = state(name, False)
        require(new or old is not None)
        target = dict(old or dict(mode=mode, gid=GROUP), text=text)
        if new and old:
            require(old["text"] == text)
        if name == MATCH:
            require(not target["mode"] & 0o077)
        self.add(name, old, target)

    def limit(self, name, mask):
        old = state(name, True)
        require(old is not None and stat.S_ISREG(path(name).stat().st_mode))
        self.add(name, old, dict(old, mode=old["mode"] & mask))

    def add(self, name, old, target):
        if old != target:
            self.items[name] = (old, target)

    @signals()
    def apply(self, preview):
        changed = bool(self.items or self.extra.get("features"))
        print(self.kind, "planned file changes:", len(self.items),
              "profile change:", bool(self.extra.get("features")))
        if preview:
            print({
                "ssh": "Deny root login; require publickey from the selected source",
                "login-banner": "Replace pre-auth notices; restrict accounting modes",
                "permissions": "Limit configuration to 0640, crontab to 0750 and scripts to 0755",
                "pam": "Enable local lockout, password quality and history including root",
                "auditd": "Add audit watches and clock syscalls; rotate at >=64 MiB with >=10 files",
                "log-retention": "Rotate three logs weekly x53; persist journal at 2G and probe delivery",
            }[self.kind])
            return
        if not changed:
            if self.installed:
                self.installed()
            # A previous process may have stopped between installation and activation.
            activate(self.kind, self.extra, False)
            verify(self.kind)
            print("Already configured")
            return
        if self.candidate:
            self.candidate()
        save = path(STORE)
        save.mkdir(mode=0o700, exist_ok=True)
        require(stat.S_IMODE(save.stat().st_mode) == 0o700)
        token = secrets.token_hex(12)
        folder = save / token
        folder.mkdir(mode=0o700)
        entries = {n: [old, fingerprint(target)] for n, (old, target) in self.items.items()}
        record = dict(kind=self.kind, entries=entries, extra=self.extra)
        with (folder / "backup.json").open("x") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(record, f)
            f.flush()
            os.fsync(f.fileno())
        print("Backup:", token, flush=True)
        touched = set()
        activating = False
        try:
            if self.extra.get("directory"):
                path(JOURNAL).mkdir(mode=0o755)
                path(JOURNAL).chmod(0o755)
            for name, (old, target) in self.items.items():
                require(state(name, "text" not in target) == old, "Concurrent change")
                touched.add(name)
                write(name, target)
                require(state(name, "text" not in target) == target)
            if self.installed:
                self.installed()
            activating = True
            activate(self.kind, self.extra, False)
            verify(self.kind)
        except BaseException:
            try:
                restore(token, touched=touched, reactivate=activating)
            except BaseException:
                raise Stop("Rollback incomplete; inspect backup from console") from None
            raise
        print("Applied and verified")


@signals(recovering=True)
def restore(token, preview=False, touched=None, reactivate=True):
    require(re.fullmatch("[0-9a-f]{24}", token))
    for name in (STORE, STORE + "/" + token):
        require(stat.S_IMODE(path(name).stat().st_mode) == 0o700)
    backup = path(STORE + "/" + token + "/backup.json")
    require(not backup.stat().st_mode & 0o077)
    record = json.loads(backup.read_text())
    kind, extra = record["kind"], record["extra"]
    pending = []
    for name, (old, digest) in record["entries"].items():
        if touched is not None and name not in touched:
            continue
        now = state(name, old is not None and "text" not in old)
        if now != old:
            require(fingerprint(now) == digest, "Restore refused: file changed")
            pending.append((name, old))
    if reactivate and extra.get("features"):
        require(profile() in [extra["features"], extra["desired"]])
    if reactivate and kind == "auditd":
        audit_status()
    if preview:
        print(kind, "restore file changes:", len(pending))
        return
    for name, old in reversed(pending):
        write(name, old)
        require(state(name, old is not None and "text" not in old) == old)
    if extra.get("directory") and path(JOURNAL).exists() and not any(path(JOURNAL).iterdir()):
        path(JOURNAL).rmdir()
    if reactivate:
        activate(kind, extra, True)
    print("Restored", kind)


def service(action, unit):
    return run("systemctl", action, unit)


def activate(kind, extra, undo):
    if kind in ("ssh", "login-banner"):
        run("sshd", "-t")
        service("reload", "sshd")
        service("is-active", "sshd")
    elif kind == "pam" and extra.get("features"):
        target = extra["features" if undo else "desired"]
        if profile() != target:
            run("authselect", "select", *target)
        require(profile() == target)
    elif kind == "auditd":
        update_rules(extra.get("rules", []), undo)
    elif kind == "log-retention":
        run("logrotate", "-d", "/etc/logrotate.conf")
        service("restart", "systemd-journald")
        run("journalctl", "--flush")
        service("is-active", "systemd-journald")
        if undo:
            service("restart", "rsyslog")
            service("is-active", "rsyslog")


def verify(kind):
    if kind == "pam":
        verify_pam()
    elif kind == "auditd":
        check_rules()
    elif kind == "log-retention":
        delivery()
    elif kind in ("ssh", "login-banner"):
        run("sshd", "-t")


MATCH = "etc/ssh/kisa-admin.conf"
INCLUDE = "Include /" + MATCH
BANNER = "Banner /" + NOTICE
WARNING = "WARNING: Authorized access only. Unauthorized access is prohibited and may be monitored.\n"
STOCK_NOTICE = "\\S\nKernel \\r on \\m\n"


def check_console():
    fragments = list(files("etc/issue.d", "*.issue"))
    if fragments:
        # Inspect the packaged link itself. Never traverse it or edit its generated target.
        require(fragments == ["etc/issue.d/cockpit.issue"])
        for link, target in ((ROOT / fragments[0], "../../run/cockpit/issue"),
                             (path("run/cockpit") / "issue", "active.issue")):
            require(link.lstat().st_uid == OWNER and link.is_symlink() and os.readlink(link) == target)
        require(read("run/cockpit/active.issue") == "Web console: https://localhost:9090/\n\n")


def ssh_values(config, user, addr):
    args = ("-f", config) if config else ()
    output = run("sshd", "-T", *args, "-C", f"user={user},addr={addr},host={addr}")
    return dict(line.split(" ", 1) for line in output.splitlines() if " " in line)


def ssh(plan, args):
    service("is-active", "sshd")
    run("sshd", "-t")
    original = read(SSH)
    conf = original
    # Limit includes to the stock top-level directory, with no nested Match contexts.
    lines = active(original)
    includes = [s for s in lines if re.match(r"(?i)^include\b", s)]
    require(set(includes) <= {"Include /etc/ssh/sshd_config.d/*.conf", INCLUDE})
    if INCLUDE in includes:
        require(lines[-1] == INCLUDE and includes.count(INCLUDE) == 1)
        require(re.fullmatch(r"Match Address [0-9a-f:.]+\n    AuthenticationMethods publickey\n", read(MATCH)))
    options = active(read("etc/sysconfig/sshd")) if path("etc/sysconfig/sshd").exists() else []
    require(not any(s.startswith("OPTIONS=") and s not in ('OPTIONS=""', 'OPTIONS=') for s in options))
    for name in files("etc/ssh/sshd_config.d", "*.conf"):
        fragment = active(read(name))
        require(all(s == "Include /etc/crypto-policies/back-ends/opensshserver.config"
                    for s in fragment if re.match(r"(?i)^include\b", s)))
        lines.extend(fragment)
    require(not any(re.match(r"(?i)^(match|allowusers|denyusers|allowgroups|denygroups)\b", s)
                    for s in lines))
    banner = plan.kind == "login-banner"
    insert = ""
    if banner:
        require(all(s == BANNER for s in lines if re.match(r"(?i)^banner\b", s)))
        if BANNER not in lines:
            conf = BANNER + "\n" + conf
        check_console()
        for name, stock in ((NOTICE, STOCK_NOTICE), ("etc/issue", STOCK_NOTICE + "\n")):
            plan.config(name, WARNING, 0o644, new=not path(name).exists())
            if name in plan.items:
                old = plan.items[name][0]
                require(old is None or old["text"] in ("", stock), "Review existing notice first")
        for name, limit in (("wtmp", 0o644), ("lastlog", 0o644), ("btmp", 0o640)):
            if path("var/log/" + name).exists():
                plan.limit("var/log/" + name, limit)
        contexts = [("root", "192.0.2.1")]
        if INCLUDE in includes:
            contexts.append(("root", read(MATCH).split()[2]))
    else:
        require(re.fullmatch("[a-z_][a-z0-9_-]{0,30}", args.admin))
        user = pwd.getpwnam(args.admin)
        require(user.pw_uid >= 1000 and user.pw_shell in ("/bin/bash", "/bin/sh", "/usr/bin/bash"))
        ip = ipaddress.ip_address(args.address)
        require(not getattr(ip, "ipv4_mapped", None), "Use a native source address")
        require(not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or "%" in args.address))
        require(not args.apply or args.access_checked, "Confirm console, sudo and fresh key login first")
        address = str(ip)
        other = "192.0.2.2" if address == "192.0.2.1" else "192.0.2.1"
        contexts = [(u, a) for u in ("root", args.admin) for a in (address, other)]
        insert = f"Match Address {address}\n    AuthenticationMethods publickey\n"
        require((INCLUDE in includes) == path(MATCH).exists())
        plan.config(MATCH, insert, new=True)
        if not original.removeprefix(BANNER + "\n").startswith("PermitRootLogin no\n"):
            conf = "PermitRootLogin no\n" + conf
        if INCLUDE not in includes:
            conf = conf.rstrip("\n") + "\n" + INCLUDE + "\n"
    plan.config(SSH, conf)
    before = {c: ssh_values(None, *c) for c in contexts}
    if not banner:
        for c, baseline in before.items():
            if c[1] == address:
                require(baseline.get("authenticationmethods") in ("any", "publickey") and
                        baseline.get("pubkeyauthentication") == "yes", "Check key access or MFA first")

    def check(candidate):
        if banner:
            check_console()
        run("sshd", "-t", *(("-f", candidate) if candidate else ()))
        for context, baseline in before.items():
            values = ssh_values(candidate, *context)
            expected = baseline.copy()
            if banner:
                expected["banner"] = "/" + NOTICE
            else:
                expected["permitrootlogin"] = "no"
                if context[1] == address:
                    expected["authenticationmethods"] = "publickey"
            require(values == expected, "Effective SSH policy mismatch")

    def candidate():
        with tempfile.NamedTemporaryFile(mode="w", dir=ROOT / "run") as f:
            f.write(conf.replace(INCLUDE + "\n", insert) if insert else conf)
            f.flush()
            check(f.name)

    plan.candidate = candidate
    plan.installed = lambda: check(None)


def profile():
    run("authselect", "check")
    current = run("authselect", "current", "-r").split()
    require(current and current[0] == "local" and
            set(current[1:]) <= {"with-faillock", "with-pwhistory"})
    return [current[0]] + sorted(current[1:])


def configure(plan, name, numbers, flags=(), fragments=()):
    text = read(name)
    seen = {}
    for src in [*fragments, name]:
        for line in active(read(src)):
            key, _, value = map(str.strip, line.partition("="))
            require(re.fullmatch("[a-z_0-9]+", key))
            if name.endswith("auditd.conf"):
                key = key.lower()
            if key in numbers or key in flags:
                require(key not in seen)
                seen[key] = (value, src)
            elif name.endswith("faillock.conf"):
                require(key in {"silent", "audit", "no_log_info", "even_deny_root", "local_users_only"})
            elif name.endswith("pwquality.conf"):
                require(key not in {"enforcing", "local_users_only"} or (key == "enforcing" and value == "1"))
            elif name.endswith("pwhistory.conf"):
                require(key in {"retry", "debug"})
    for key, goal in numbers.items():
        if key in seen:
            raw, src = seen[key]
            if isinstance(goal, int):
                value = int(raw)
                if key in ("unlock_time", "root_unlock_time") and value == 0:
                    continue
                if key == "deny":
                    goal = min(value, goal) if value > 0 else goal
                elif key.endswith("credit"):
                    goal = min(value, goal)
                else:
                    goal = max(value, goal)
            if raw == str(goal):
                continue
            require(src == name)
            text, count = re.subn(r"(?im)^([ \t]*" + key + r"[ \t]*=[ \t]*)[^#\n]*",
                                  lambda m: m[1] + str(goal) + (" " if m[0].endswith(" ") else ""), text)
            require(count == 1)
        else:
            text = text.rstrip("\n") + f"\n{key} = {goal}\n"
    for key in flags:
        if key in seen:
            require(not seen[key][0])
        else:
            text = text.rstrip("\n") + "\n" + key + "\n"
    plan.config(name, text)


def pam(plan):
    current = profile()
    desired = ["local", "with-faillock", "with-pwhistory"]
    if current != desired:
        plan.extra.update(features=current, desired=desired)
    base = "etc/security/"
    require(not any(s.startswith("root_unlock_time") for s in active(read(base + "faillock.conf"))))
    configure(plan, base + "faillock.conf", dict(deny=5, fail_interval=900, unlock_time=600),
              ["even_deny_root"])
    configure(plan, base + "pwquality.conf",
              dict(minlen=9, dcredit=-1, ucredit=-1, lcredit=-1, ocredit=-1, minclass=4),
              ["enforce_for_root"], files(base + "pwquality.conf.d", "*.conf"))
    configure(plan, base + "pwhistory.conf", dict(remember=10), ["enforce_for_root"])


def verify_pam():
    require(profile() == ["local", "with-faillock", "with-pwhistory"])
    for stack in ("system-auth", "password-auth"):
        rows = active(read("etc/authselect/" + stack))
        for module in ("pam_faillock.so", "pam_pwquality.so", "pam_pwhistory.so"):
            uses = [row.split(module)[1].split() for row in rows if module in row]
            require(uses and all(set(args) <= {"silent", "preauth", "authfail", "authsucc",
                                               "use_authtok", "local_users_only", "try_first_pass"}
                                 for args in uses))


def permissions(plan):
    plan.limit("etc/rsyslog.conf", 0o640)
    require(path("usr/bin/crontab").stat().st_mode & 0o100)
    plan.limit("usr/bin/crontab", 0o750)
    require(not list(files("var/spool/cron", "*")), "Inspect per-user cron jobs first")
    for name in ["etc/crontab", "etc/anacrontab", *files("etc/cron.d", "*")]:
        if not path(name).exists():
            continue
        for line in active(read(name)):
            if re.match(r"^[A-Za-z_]\w*\s*=", line) or name == "etc/anacrontab":
                continue
            parts = line.split()
            field = 1 if line.startswith("@") else 5
            require(len(parts) > field + 1 and parts[field] == "root", "Inspect non-root cron jobs")
        require(not path(name).stat().st_mode & 0o111, "Executable cron configuration")
        plan.limit(name, 0o640)
    for name in ("etc/cron.allow", "etc/cron.deny"):
        if path(name).exists():
            if name.endswith("allow"):
                require(set(active(read(name))) <= {"root"})
            plan.limit(name, 0o640)
    for interval in ("hourly", "daily", "weekly", "monthly"):
        for name in files("etc/cron." + interval, "*"):
            plan.limit(name, 0o755 if path(name).stat().st_mode & 0o111 else 0o640)


def audit_status():
    service("is-active", "auditd")
    require(service("is-enabled", "audit-rules.service") in ("enabled", "static"))
    require(re.search(r"(?m)^enabled\s+1$", run("auditctl", "-s")), "Audit disabled or immutable")


def audit_rules():
    require(platform.machine() == "x86_64")
    watches = ("passwd group shadow gshadow security/ pam.d/ ssh/ sudoers sudoers.d/ "
               "firewalld/ audit/ localtime")
    result = []
    for item in watches.split():
        name = "/etc/" + item.rstrip("/")
        if item == "firewalld/":
            directory = path("etc/firewalld")
            if not directory.exists():
                packages = run("rpm", "-qa", "--queryformat", "%{NAME}\\n").splitlines()
                require("audit" in packages and not {"firewalld", "firewalld-filesystem"}.intersection(packages))
                for query in ("list-unit-files", "list-units"):
                    units = run("systemctl", query, "--type=service", "--all", "--no-legend", "--plain").split()
                    require("auditd.service" in units and "firewalld.service" not in units)
                print("No firewalld installation detected; /etc/firewalld is not watched")
                continue
            require(directory.is_dir())
        require((ROOT / name[1:]).exists())
        result.append(f"-w {name} -p wa -k kisa_changes")
    for arch in ("b64", "b32"):
        calls = "adjtimex,settimeofday,clock_settime" + (",stime" if arch == "b32" else "")
        result.append(f"-a always,exit -F arch={arch} -S {calls} -k kisa_time")
    return result


def live_rules():
    lines = run("auditctl", "-l").splitlines()
    require(not any("never," in s or ",never" in s for s in lines))
    return lines


def present(rule, lines):
    # auditctl may reorder syscalls and render the key as a filter.
    def parts(s):
        return set(s.replace("-F key=", "-k ").replace('"', "").replace(",", " ").split())
    return any(parts(rule) == parts(s) for s in lines)


def audit(plan):
    audit_status()
    live = live_rules()
    for name in files("etc/audit/rules.d", "*.rules"):
        if name != RULES:
            for line in active(read(name)):
                require(not re.search(r"(^-e\s*2|never|kisa_)", line))
    rules = audit_rules()
    missing = [s for s in rules if not present(s, live)]
    require(not any("kisa_" in s for s in live) or path(RULES).exists())
    require(not path(RULES).exists() or not missing, "Resolve audit rule drift first")
    for rule in missing:
        if rule.startswith("-w"):
            require(not any(rule.split()[1] in row.split() for row in live))
    plan.extra["rules"] = missing
    plan.config(RULES, "\n".join(rules) + "\n", new=True)
    conf = "etc/audit/auditd.conf"
    for line in active(read(conf)):
        key, _, val = line.partition("=")
        if key.strip().lower() == "max_log_file_action":
            require(val.strip().lower() == "rotate")
    configure(plan, conf, dict(max_log_file=64, num_logs=10, max_log_file_action="ROTATE"))


def update_rules(rules, undo):
    audit_status()
    for rule in rules:
        if present(rule, live_rules()) == undo:
            args = rule.split()
            if undo:
                args[0] = "-W" if args[0] == "-w" else "-d"
            run("auditctl", *args)
            require(present(rule, live_rules()) != undo)
    run("auditctl", "--signal", "reload")
    audit_status()


def check_rules():
    lines = live_rules()
    require(all(present(s, lines) for s in audit_rules()))


POLICY = """    weekly
    rotate 53
    compress
    delaycompress
    create 0600 root root
"""
HEADER = " ".join("/var/log/" + log for log in LOGS)
MARKER = "# KISA local retention\n"


def rotation(text):
    if text.startswith(MARKER):
        original, sep, managed = text[len(MARKER):].partition("# KISA selected logs\n")
        require(sep and managed.startswith(HEADER + " {\n" + POLICY))
        body = managed[len(HEADER + " {\n" + POLICY):]
        require(original.endswith(" {\n" + body))
        text = HEADER + " " + original
    header, sep, body = text.partition("{")
    names = header.split()
    require(sep and len(names) == len(set(names)) and
            all(re.fullmatch("/var/log/[a-zA-Z0-9_.-]+", s) for s in names))
    rest = [s for s in names if s not in HEADER.split()]
    require(rest and set(HEADER.split()) <= set(names))
    # Parse the literal hook, without stripping shell metacharacters as comments.
    lines = []
    in_hook = False
    for raw in body.split("\n"):
        line = raw.strip(" \t")
        if not in_hook and not line.startswith("postrotate"):
            line = line.partition("#")[0].rstrip(" \t")
        if line:
            lines.append(line)
        if line in ("postrotate", "endscript"):
            in_hook = line == "postrotate"
    require(lines[-1:] == ["}"] and lines.count("postrotate") == 1)
    index = lines.index("postrotate")
    require(set(lines[:index]) <= {"missingok", "sharedscripts", "notifempty"} and
            lines[index+2:] == ["endscript", "}"])
    require(lines[index+1] == "/usr/bin/systemctl reload rsyslog.service >/dev/null 2>&1 || true"
            or re.fullmatch(r"(?:/usr/bin/|/bin/)?systemctl kill -s HUP rsyslog\.service"
                            r"(?:[ \t]*>[ \t]*/dev/null 2>&1)?(?: \|\| true)?", lines[index+1]))
    body = body.strip("\n") + "\n"
    return (MARKER + " ".join(rest) + " {\n" + body +
            "# KISA selected logs\n" + HEADER + " {\n" + POLICY + body)


def retention(plan):
    service("is-active", "rsyslog")
    service("is-active", "systemd-journald")
    run("rsyslogd", "-N1")
    run("logrotate", "-d", "/etc/logrotate.conf")
    global_rows = active(read("etc/logrotate.conf"))
    require(global_rows.count("include /etc/logrotate.d") == 1)
    require(not any(s.split()[0] in {"size", "minsize", "maxsize", "maxage", "copytruncate",
                                     "olddir", "copy", "renamecopy"} for s in global_rows))
    # A lower cap could evict retained journals on restart or flush.
    used = 0
    for directory in ("var/log/journal", "run/log/journal"):
        if path(directory).exists():
            used += int(run("du", "-sB1", "/" + directory).split()[0])
    require(used < 2 * 1024**3, "Archive or review journal size before setting a 2G limit")
    for log in LOGS:
        require(stat.S_ISREG(path("var/log/" + log).stat().st_mode))
    plan.config(ROTATE, rotation(read(ROTATE)))
    for base in ("etc", "run", "usr/local/lib", "usr/lib"):
        for name in files(base + "/systemd/journald.conf.d", "*.conf"):
            if name != DROP:
                require(not any(re.match(r"(Storage|SystemMaxUse)\s*=", s) for s in active(read(name))))
    plan.extra["directory"] = not path(JOURNAL).exists()
    plan.config(DROP, "[Journal]\nStorage=persistent\nSystemMaxUse=2G\n", 0o644, new=True)


def delivery():
    for attempt in range(2):
        tokens = {}
        for log, facility in zip(LOGS, ("user", "authpriv", "cron")):
            token = "kisa-" + secrets.token_hex(16)
            tokens[log] = token
            run("logger", "-p", facility + ".notice", "-t", "kisa-check", "--", token)
        for _ in range(6):
            time.sleep(1)
            run("journalctl", "--sync")
            journal = run("journalctl", "--file=/var/log/journal/*/system.journal", "--no-pager",
                          "-o", "cat", "-t", "kisa-check", "-n", "32")
            disk = all(t in journal.splitlines() for t in tokens.values())
            if disk and all(t in run("tail", "-n", "500", "/var/log/" + log)
                            for log, t in tokens.items()):
                return
        require(disk, "Missing persistent journal markers")
        if not attempt:
            service("restart", "rsyslog")
            service("is-active", "rsyslog")
    raise Stop("Incomplete log delivery")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; see --help\n")


def main():
    parser = Parser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="kind", required=True)
    for name in ("ssh", "auditd", "pam", "permissions", "login-banner", "log-retention", "restore"):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument("--apply", action="store_true", help="commit changes (default: preview)")
        if name == "ssh":
            sub.add_argument("--admin", required=True)
            sub.add_argument("--address", required=True)
            sub.add_argument("--access-checked", action="store_true")
        if name == "restore":
            sub.add_argument("token")
    args = parser.parse_args()
    os.umask(0o077)
    info = platform.freedesktop_os_release()
    require(os.geteuid() == 0 and info["ID"] == "rocky" and info["VERSION_ID"].split(".")[0] == "10",
            "Requires root on Rocky Linux 10")
    with contextlib.ExitStack() as stack:
        fd = os.open("/etc", os.O_DIRECTORY)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.kind == "restore":
            return restore(args.token, not args.apply)
        plan = Plan(args.kind)
        if args.kind in ("login-banner", "ssh"):
            ssh(plan, args)
        else:
            {"auditd": audit, "pam": pam, "permissions": permissions,
             "log-retention": retention}[args.kind](plan)
        plan.apply(not args.apply)


if __name__ == "__main__":
    try:
        main()
    except Stop as e:
        sys.exit(str(e))
    except (Exception, KeyboardInterrupt):
        sys.exit("Stopped; check prerequisites and backup status from console")
