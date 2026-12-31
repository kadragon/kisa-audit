"""Disposable GenericCloud guest only. Emit fixed labels and aggregate results."""
from collections import Counter
import hashlib
import os
from pathlib import Path
import platform
import re
import runpy
import secrets
import stat
import subprocess
import sys
import time
import traceback


def check(condition):
    if not condition:
        raise RuntimeError


def report(*fields):
    print("\nKISA-VM", *fields, flush=True)


def run(*args, data="", **kwargs):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=True,
                          timeout=180, **kwargs).stdout


def snapshot():
    def fail(error):
        raise error

    paths = [Path("/usr/bin/crontab"), Path("/usr/bin/at")]
    for root in ("/etc", "/usr/lib/systemd/system", "/run/cockpit"):
        for directory, dirs, names in os.walk(root, onerror=fail):
            paths.extend(Path(directory, name) for name in dirs + names)
    paths.extend(Path("/var/log", name) for name in ("btmp", "wtmp", "lastlog"))
    result = {}
    for path in paths:
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        content = None
        if stat.S_ISLNK(st.st_mode):
            content = os.readlink(path)
        elif stat.S_ISREG(st.st_mode) and path.parent != Path("/var/log"):
            with path.open("rb") as stream:
                content = hashlib.file_digest(stream, "sha256").digest()
        result[path] = st.st_uid, st.st_gid, st.st_mode, content
    return result, run("auditctl", "-l"), run("authselect", "current", "-r")


def diagnose():
    before = snapshot()
    out = run(sys.executable, "-I", "-B", "/mnt/kisa_rocky.py")
    check(snapshot() == before)
    path = Path("/run/kisa.tsv")
    path.write_text(out)
    version, release, rows = runpy.run_path("/mnt/compare.py")["read_report"](path)
    path.unlink()
    check(list(rows) == [f"U-{i:02}" for i in range(1, 68)])
    counts = Counter(state for state, _ in rows.values())
    report("diagnosis", *(counts[k] for k in ("양호", "취약", "수동 확인", "해당 없음")),
           "failed", sum(failed for _, failed in rows.values()))
    return version, release, rows


def harden(*args):
    return run(sys.executable, "-I", "-B", "/mnt/harden.py", *args)


def backup_ids():
    return set(Path("/var/lib/kisa-hardening").glob("*"))


def cycle(action, baseline, settings):
    report(action, "preview")
    check(settings == snapshot())
    backups = backup_ids()
    args = [action]
    if action == "ssh":
        # Documentation address only for offline sshd -T, never used for a connection.
        args.extend(["--admin", USER, "--address", "192.0.2.1"])
    harden(*args)
    check(backup_ids() == backups and settings == snapshot())
    if action == "ssh":
        login(False)
        check(diagnose() == baseline and settings == snapshot())
        report(action, "key-sudo-ok apply-skipped loopback")
        return

    report(action, "apply")
    output = harden(action, "--apply")
    folder, = backup_ids() - backups
    check(re.fullmatch("[0-9a-f]{24}", folder.name) and "Applied and verified" in output)
    try:
        check(stat.S_IMODE(folder.stat().st_mode) == 0o700)
        check(stat.S_IMODE((folder / "backup.json").stat().st_mode) == 0o600)
        installed = snapshot()
        check(installed != settings)
        after = diagnose()
        changed = [code for code, row in after[2].items() if row != baseline[2][code]]
        report(action, "changes", *changed)
        expected = {"permissions": {"U-21": "양호", "U-37": "양호"},
                    "pam": {"U-03": "양호"}, "login-banner": {"U-62": "수동 확인", "U-67": "양호"}}
        targets = expected.get(action, {})
        check(set(changed) == set(targets))
        check(all(after[2][code] == (state, False) for code, state in targets.items()))
        functionality(action, True)
        check(installed == snapshot())
    finally:
        report(action, "restore")
        before_restore = snapshot()
        harden("restore", folder.name)
        check(snapshot() == before_restore)
        harden("restore", folder.name, "--apply")
        check(snapshot() == settings)
        check(diagnose() == baseline)
        functionality(action, False)
        check(snapshot() == settings)
        report(action, "restored 67/67")


def delivery(persistent):
    markers = {}
    for log, facility in zip(("messages", "secure", "cron"), ("user", "authpriv", "cron")):
        marker = secrets.token_hex(16)
        markers[log] = marker
        run("logger", "-p", facility + ".notice", "-t", "vm-test", "--", marker)
    source = ["--file=/var/log/journal/*/system.journal"] if persistent else []
    for _ in range(15):
        time.sleep(1)
        run("journalctl", "--sync")
        journal = run("journalctl", *source, "-t", "vm-test", "-o", "cat", "-n", "32")
        if all(token in journal.splitlines() and token.encode() in Path("/var/log", log).read_bytes()
               for log, token in markers.items()):
            return
    raise RuntimeError


def rotate_selected():
    # Exercise only the installed policy prefix, never a configuration-supplied script.
    files = [Path("/var/log", name) for name in ("messages", "secure", "cron")]
    policy = " ".join(map(str, files)) + " {\n" + (
        "    weekly\n    rotate 53\n    compress\n    delaycompress\n    create 0600 root root\n")
    check(policy in Path("/etc/logrotate.d/rsyslog").read_text())
    config = Path("/run/kisa-rotate")
    config.write_text(policy + "}\n")
    previous = [p.stat().st_ino for p in files]
    run("logrotate", "-f", "-s", "/run/kisa-state", str(config))
    run("systemctl", "reload", "rsyslog.service")
    for path, inode in zip(files, previous):
        check(path.stat().st_ino != inode and stat.S_IMODE(path.stat().st_mode) == 0o600)
        check(path.with_suffix(".1").stat().st_ino == inode)
    delivery(True)


def functionality(action, installed):
    report(action, "functional", int(installed))
    if action == "auditd":
        run("systemctl", "is-active", "auditd")
        if installed:
            target = Path("/etc/ssh", "vm-" + secrets.token_hex(8))
            target.touch(exist_ok=False)
            target.unlink()
            for _ in range(15):
                time.sleep(1)
                lines = Path("/var/log/audit/audit.log").read_text().splitlines()
                events = {line.split()[1] for line in lines if line.startswith("type=PATH ") and target.name in line}
                if any(line.startswith("type=SYSCALL ") and line.split()[1] in events
                       and "kisa_changes" in line for line in lines):
                    break
            else:
                raise RuntimeError
    elif action == "login-banner":
        login(installed)
        report("ssh-banner-ok", int(installed))
        console = run("script", "-qec", "/usr/sbin/agetty --show-issue", "/dev/null")
        check(("WARNING: Authorized access only." in console) == installed)
        check("Web console: https://localhost:9090/" in console)
    elif action == "log-retention":
        run("logrotate", "-d", "/etc/logrotate.conf")
        delivery(installed)
        if installed:
            rotate_selected()
    elif action == "permissions":
        run("rsyslogd", "-N1")
        run("systemctl", "is-active", "crond")
        marker = Path("/tmp/kisa-cron")
        marker.unlink(missing_ok=True)
        for _ in range(90):
            time.sleep(1)
            if marker.is_file():
                return
        raise RuntimeError
    elif action == "pam":
        run("authselect", "check")
        login(False)
        if installed:
            lock_test()


USER = "kisaonce"
PASSWORD = secrets.token_urlsafe(32) + "Aa1!"
SUDO = ["sudo", "-k", "-S", "/usr/bin/id", "-u"]


def fixtures():
    run("useradd", "-m", "-s", "/bin/bash", USER)
    run("chpasswd", data=f"{USER}:{PASSWORD}\n")
    sudoers = Path("/etc/sudoers.d/kisa-test")
    with sudoers.open("x") as f:
        f.write(f"Defaults:{USER} passwd_tries=1\n")
        f.write(f"{USER} ALL=(root) PASSWD: /usr/bin/id -u\n")
    sudoers.chmod(0o440)
    run("visudo", "-c")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/run/vmkey")
    ssh = Path("/home", USER, ".ssh")
    ssh.mkdir(mode=0o700)
    keys = ssh / "authorized_keys"
    keys.write_bytes(Path("/run/vmkey.pub").read_bytes())
    run("chown", USER, str(ssh), str(keys))
    run("restorecon", "-R", str(ssh), str(sudoers))
    hostkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text()
    Path("/run/vmhosts").write_text("127.0.0.1 " + hostkey)
    with Path("/etc/cron.d/kisa-test").open("x") as f:
        f.write("* * * * * root /usr/bin/touch /tmp/kisa-cron\n")
    run("restorecon", "/etc/cron.d/kisa-test")


def login(banner):
    result = subprocess.run(
        ["ssh", "-F", "/dev/null", "-i", "/run/vmkey", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
         "-oPreferredAuthentications=publickey", "-oUserKnownHostsFile=/run/vmhosts",
         "-oStrictHostKeyChecking=yes", USER + "@127.0.0.1", *SUDO],
        input=PASSWORD + "\n", text=True, capture_output=True, timeout=60, check=True)
    check(result.stdout.strip() == "0")
    check(("WARNING: Authorized access only." in result.stderr) == banner)


def lock_test():
    def tally():
        return len(re.findall(r"(?m)\sV\s*$", run("faillock", "--user", USER)))

    def authenticate():
        check(run(*SUDO, data=PASSWORD + "\n", user=USER, group=USER, extra_groups=[]).strip() == "0")

    def denied(value):
        result = subprocess.run(SUDO, input=value + "\n", capture_output=True, text=True,
                                user=USER, group=USER, extra_groups=[], timeout=30)
        check(result.returncode == 1 and not result.stdout)

    authenticate()
    # Five identical negative controls, only for the just-created guest fixture.
    check(tally() == 0)
    try:
        for expected in range(1, 6):
            denied("fixture-invalid")
            check(tally() == expected)
        denied(PASSWORD)
    finally:
        run("faillock", "--user", USER, "--reset")
    check(tally() == 0)
    authenticate()
    login(False)


def main():
    check(Path("/sys/class/dmi/id/product_serial").read_text().strip() == "kisa-offline-test")
    check(os.geteuid() == 0 and os.listdir("/sys/class/net") == ["lo"])
    info = platform.freedesktop_os_release()
    check(info["ID"] == "rocky" and info["VERSION_ID"] == "10.3")
    check(run("getenforce").strip() == "Enforcing")
    report("stock")
    diagnose()
    fixtures()
    report("fixtures")
    login(False)
    settings = snapshot()
    baseline = diagnose()
    for action in ("ssh", "login-banner", "log-retention", "pam", "permissions", "auditd"):
        cycle(action, baseline, settings)
    report("PASS")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        if isinstance(exc, subprocess.CalledProcessError):
            report("command-exit", Path(exc.cmd[0]).name, exc.returncode)
        frames = traceback.extract_tb(exc.__traceback__)
        report("FAIL", type(exc).__name__, *(f.lineno for f in frames if f.filename == __file__))
        sys.exit(1)
