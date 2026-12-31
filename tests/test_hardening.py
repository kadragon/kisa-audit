"""All host mutations and service calls are confined to fixtures or replaced."""
import importlib.util
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch
from contextlib import redirect_stdout

src = Path(__file__).resolve().parents[1] / "unix/rocky/hardening/harden.py"
spec = importlib.util.spec_from_file_location("harden", src)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
real_run = h.run


class Controls(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.multiple(h, ROOT=self.root, OWNER=os.getuid(), GROUP=os.getgid()))
        self.enterContext(patch.object(h.time, "sleep"))
        self.enterContext(patch.object(h.platform, "machine", return_value="x86_64"))
        account = SimpleNamespace(pw_uid=1000, pw_shell="/bin/bash")
        self.enterContext(patch.object(h, "pwd", SimpleNamespace(getpwnam=lambda name: account)))
        self.enterContext(patch.object(h.os, "chown"))
        self.commands = self.enterContext(patch.object(h, "run", side_effect=self.run_command))
        for name in ("run", "var/lib", "etc/systemd", "var/log"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.current = ["local"]
        self.live = ["-w /other -p wa -k other"]
        self.markers = {}
        self.delay = self.bad_ssh = self.no_disk = False
        self.restarts = 0
        self.args = SimpleNamespace(admin="operator", address="192.0.2.9", apply=True, access_checked=True)

    def put(self, name, data="", mode=0o644):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data)
        p.chmod(mode)
        return p

    def snapshot(self):
        return {str(p): (p.read_bytes(), p.stat().st_mode & 0o7777)
                for p in self.root.rglob("*") if p.is_file() and h.STORE not in str(p)}

    def run_command(self, *a):
        if a[:2] == ("systemctl", "is-enabled"):
            return "enabled"
        if a[:2] == ("authselect", "current"):
            return " ".join(self.current)
        if a[:2] == ("authselect", "select"):
            self.current = list(a[2:])
        if a[:2] == ("sshd", "-T"):
            conf = Path(a[3]).read_text() if a[2] == "-f" else h.read(h.SSH)
            if h.INCLUDE in conf:
                conf = conf.replace(h.INCLUDE, h.read(h.MATCH))
            root = "no" if conf.startswith("PermitRootLogin no") and not self.bad_ssh else "yes"
            auth = "publickey" if "Match Address" in conf and self.args.address in a[-1] else "any"
            banner = "/etc/issue.net" if h.BANNER in conf else "none"
            return (f"permitrootlogin {root}\nauthenticationmethods {auth}\n"
                    f"pubkeyauthentication yes\nbanner {banner}")
        if a[0] == "systemctl" and a[1] in ("list-units", "list-unit-files"):
            return "auditd.service"
        if a[0] == "rpm":
            return "audit"
        if a[0] == "auditctl":
            if a[1] == "-s":
                return "enabled 1"
            if a[1] == "-l":
                return "\n".join(self.live)
            if a[1] in ("-w", "-a"):
                self.live.append(" ".join(a[1:]))
            if a[1] in ("-W", "-d"):
                self.live.remove(("-w " if a[1] == "-W" else "-a ") + " ".join(a[2:]))
        if a[0] == "logger":
            self.markers[a[2]] = a[-1]
        if a[0] == "journalctl" and "-o" in a:
            return "" if self.no_disk else "\n".join(self.markers.values())
        if a[0] == "tail" and not (self.delay and not self.restarts):
            return self.markers[dict(messages="user", secure="authpriv", cron="cron")[Path(a[-1]).name] + ".notice"]
        if a == ("systemctl", "restart", "rsyslog"):
            self.restarts += 1
        return ""

    def build(self, name):
        plan = h.Plan(name)
        if name in ("login-banner", "ssh"):
            h.ssh(plan, self.args)
        else:
            {"permissions": h.permissions, "auditd": h.audit, "pam": h.pam,
             "log-retention": h.retention}[name](plan)
        return plan

    def cycle(self, name):
        before = self.snapshot()
        self.build(name).apply(True)
        self.assertEqual(before, self.snapshot())
        self.assertFalse(h.path(h.STORE).exists())
        self.assertNotIn(call("systemctl", "reload", "sshd"), self.commands.call_args_list)
        self.build(name).apply(False)
        changed = self.snapshot()
        self.assertNotEqual(before, changed)
        self.build(name).apply(False)
        self.assertEqual(changed, self.snapshot())
        token, = list(h.path(h.STORE).iterdir())
        self.assertEqual(token.stat().st_mode & 0o777, 0o700)
        backup = token / "backup.json"
        self.assertEqual(backup.stat().st_mode & 0o7777, 0o600)
        self.assertNotIn("PRIVATE", backup.read_text())
        h.restore(token.name, True)
        self.assertEqual(changed, self.snapshot())
        h.restore(token.name)
        self.assertEqual(before, self.snapshot())
        for secret in ("PRIVATE", self.args.address, self.args.admin):
            self.assertNotIn(secret, self.output.getvalue())
        return changed

    def test_ssh_precedence_and_access_gate(self):
        self.put(h.SSH, "Include /etc/ssh/sshd_config.d/*.conf\n")
        self.put("etc/ssh/sshd_config.d/01.conf", "PermitRootLogin yes\n")
        self.args.access_checked = False
        with self.assertRaises(h.Stop):
            self.build("ssh")
        self.args.access_checked = True
        changed = self.cycle("ssh")
        self.assertTrue(changed[str(self.root / h.SSH)][0].startswith(b"PermitRootLogin no"))
        contexts = {c.args[-1] for c in self.commands.call_args_list if c.args[:2] == ("sshd", "-T")}
        self.assertEqual(contexts, {
            f"user={user},addr={addr},host={addr}"
            for user in ("root", self.args.admin) for addr in (self.args.address, "192.0.2.1")
        })

    def test_loopback_cannot_confirm_ssh_access(self):
        self.put(h.SSH)
        for address in ("127.0.0.1", "::1"):
            self.args.address = address
            with self.subTest(address=address), self.assertRaises(h.Stop):
                self.build("ssh")
        self.assertFalse(h.path(h.STORE).exists())

    def test_ssh_effective_mismatch(self):
        self.put(h.SSH, "PermitRootLogin yes\n")
        self.bad_ssh = True
        before = self.snapshot()
        with self.assertRaisesRegex(h.Stop, "mismatch"):
            self.build("ssh").apply(False)
        self.assertEqual(before, self.snapshot())
        self.assertFalse(h.path(h.STORE).exists())
        self.put(h.SSH, "Match User other\n")
        with self.assertRaises(h.Stop):
            self.build("ssh")

    def test_banner(self):
        self.put(h.SSH)
        remote = self.put(h.NOTICE, h.STOCK_NOTICE)
        local = self.put("etc/issue", h.STOCK_NOTICE + "\n")
        wtmp = self.put("var/log/wtmp", "PRIVATE", 0o664)
        lastlog = self.put("var/log/lastlog", "PRIVATE", 0o664)
        btmp = self.put("var/log/btmp", "PRIVATE", 0o644)
        changed = self.cycle("login-banner")
        for notice in (remote, local):
            self.assertEqual(changed[str(notice)][0], h.WARNING.encode())
        for log, mode in ((wtmp, 0o644), (lastlog, 0o644), (btmp, 0o640)):
            self.assertEqual(changed[str(log)], (b"PRIVATE", mode))

    def test_cockpit_notice_preserved(self):
        self.put(h.SSH)
        link = self.root / "etc/issue.d/cockpit.issue"
        link.parent.mkdir()
        link.symlink_to("../../run/cockpit/issue")
        generated = self.put("run/cockpit/active.issue", "Web console: https://localhost:9090/\n\n", 0o640)
        active_link = self.root / "run/cockpit/issue"
        active_link.symlink_to("active.issue")
        inode = generated.stat().st_ino
        changed = self.cycle("login-banner")
        self.assertEqual(changed[str(generated)], (generated.read_bytes(), 0o640))
        self.assertEqual(generated.stat().st_ino, inode)
        self.assertEqual(os.readlink(link), "../../run/cockpit/issue")
        extra = self.put("etc/issue.d/custom.issue", "Other")
        with self.assertRaises(h.Stop):
            self.build("login-banner")
        extra.unlink()
        active_link.unlink()
        active_link.symlink_to("inactive.issue")
        with self.assertRaises(h.Stop):
            self.build("login-banner")
        active_link.unlink()
        active_link.symlink_to("active.issue")
        plan = self.build("login-banner")
        generated.write_text("Other")
        with self.assertRaises(h.Stop):
            plan.apply(False)
        with self.assertRaises(h.Stop):
            self.build("login-banner")
        generated.unlink()
        generated.symlink_to(self.put("run/other", "Web console: https://localhost:9090/\n\n"))
        with self.assertRaises(h.Stop):
            self.build("login-banner")
        link.unlink()
        link.symlink_to("../../run/other")
        with self.assertRaises(h.Stop):
            self.build("login-banner")

    def test_custom_notices_refused(self):
        self.put(h.SSH)
        for name in (h.NOTICE, "etc/issue"):
            custom = self.put(name, "Existing policy")
            with self.assertRaises(h.Stop):
                self.build("login-banner")
            self.assertEqual(custom.read_text(), "Existing policy")
            custom.unlink()
        self.assertFalse(h.path(h.STORE).exists())

    def test_permissions_reaudit(self):
        spec = importlib.util.spec_from_file_location("audit", src.parents[1] / "kisa_rocky.py")
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)
        config = self.put("etc/rsyslog.conf", mode=0o644)
        self.put("usr/bin/crontab", mode=0o750)
        self.put("etc/crontab", "* * * * * root true", 0o640)

        def diagnose(expected):
            snapshot = self.snapshot()
            audit.results.clear()
            audit.access(21, [config], 0o640, (os.getuid(),))
            self.assertEqual(audit.results[21][0], expected)
            self.assertEqual(snapshot, self.snapshot())

        diagnose(audit.BAD)
        self.build("permissions").apply(False)
        diagnose(audit.OK)
        token, = h.path(h.STORE).iterdir()
        h.restore(token.name)
        diagnose(audit.BAD)

    def test_permissions(self):
        rsyslog = self.put("etc/rsyslog.conf")
        command = self.put("usr/bin/crontab", "PRIVATE", 0o4755)
        script = self.put("etc/cron.daily/job", "PRIVATE", 0o775)
        tab = self.put("etc/crontab", "* * * * * root true")
        changed = self.cycle("permissions")
        self.assertEqual(changed[str(rsyslog)][1], 0o640)
        self.assertEqual(changed[str(command)], (b"PRIVATE", 0o750))
        self.assertEqual(changed[str(tab)][1], 0o640)
        self.assertEqual(changed[str(script)][1], 0o755)
        tab.write_text("* * * * * nobody true")
        with self.assertRaises(h.Stop):
            self.build("permissions")
        tab.unlink()
        tab.symlink_to(script)
        with self.assertRaises(h.Stop):
            self.build("permissions")

    def test_pam(self):
        for name in ("system-auth", "password-auth"):
            self.put("etc/authselect/" + name, "auth required pam_faillock.so preauth\n"
                     "password requisite pam_pwquality.so\npassword required pam_pwhistory.so use_authtok\n")
        quality = self.put("etc/security/pwquality.conf", "minlen = 14\ndcredit = -2\n")
        history = self.put("etc/security/pwhistory.conf", "remember = 5\n")
        lock = self.put("etc/security/faillock.conf", "unlock_time = 0\ndeny = 3\n")
        changed = self.cycle("pam")
        self.assertCountEqual(changed[str(quality)][0].splitlines(), [
            b"minlen = 14", b"dcredit = -2", b"ucredit = -1", b"lcredit = -1",
            b"ocredit = -1", b"minclass = 4", b"enforce_for_root",
        ])
        self.assertCountEqual(changed[str(history)][0].splitlines(), [
            b"remember = 10", b"enforce_for_root",
        ])
        self.assertCountEqual(changed[str(lock)][0].splitlines(), [
            b"unlock_time = 0", b"deny = 3", b"fail_interval = 900", b"even_deny_root",
        ])
        self.assertEqual(self.current, ["local"])
        self.current = ["sssd"]
        with self.assertRaises(h.Stop):
            self.build("pam")

    def test_audit(self):
        conf = self.put("etc/audit/auditd.conf", "max_log_file = 8\nnum_logs = 5\nmax_log_file_action = ROTATE\n")
        self.put("etc/audit/rules.d/10-base.rules", "-D\n")
        rules = ["-w /etc/passwd -p wa -k kisa_changes", "-a always,exit -F arch=b64 -S adjtimex -k kisa_time"]
        with patch.object(h, "audit_rules", return_value=rules):
            changed = self.cycle("auditd")
            self.assertCountEqual(changed[str(conf)][0].splitlines(), [
                b"max_log_file = 64", b"num_logs = 10", b"max_log_file_action = ROTATE",
            ])
            self.assertEqual(changed[str(self.root / h.RULES)][0].decode().splitlines(), rules)
            self.assertEqual(self.live, ["-w /other -p wa -k other"])
            self.put("etc/audit/rules.d/99.rules", "-e 2")
            with self.assertRaises(h.Stop):
                self.build("auditd")

    def test_audit_cloud_scope(self):
        for name in ("passwd", "group", "shadow", "gshadow", "sudoers", "localtime"):
            self.put("etc/" + name)
        for directory in ("security", "pam.d", "ssh", "sudoers.d", "audit/rules.d"):
            (self.root / "etc" / directory).mkdir(parents=True)
        self.put("etc/audit/auditd.conf", "max_log_file_action = ROTATE\n")
        changed = self.cycle("auditd")
        rules = changed[str(self.root / h.RULES)][0].decode().splitlines()
        self.assertEqual(len(rules), 13)
        self.assertNotIn("firewalld", " ".join(rules))
        self.assertIn("firewalld", self.output.getvalue())
        self.assertEqual(self.live, ["-w /other -p wa -k other"])
        for command, output in (("rpm", ""), ("rpm", "audit\nfirewalld"), ("systemctl", ""),
                                ("systemctl", "auditd.service\nfirewalld.service")):
            with self.subTest(command=command, output=output):
                self.commands.side_effect = lambda *a: output if a[0] == command else self.run_command(*a)
                with self.assertRaises(h.Stop):
                    h.audit_rules()
        self.commands.side_effect = self.run_command
        firewalld = self.root / "etc/firewalld"
        firewalld.symlink_to("missing")
        with self.assertRaises(h.Stop):
            h.audit_rules()
        firewalld.unlink()
        firewalld.mkdir()
        self.assertIn("-w /etc/firewalld -p wa -k kisa_changes", h.audit_rules())
        (self.root / "etc/shadow").unlink()
        with self.assertRaises(h.Stop):
            h.audit_rules()

    def logs(self):
        self.put("etc/logrotate.conf", "weekly\nrotate 4\ninclude /etc/logrotate.d\n")
        self.put(h.ROTATE, h.HEADER + " /var/log/maillog /var/log/spooler\n{\n"
                 "    sharedscripts\n    postrotate\n    /usr/bin/systemctl kill -s HUP rsyslog.service\n"
                 "    endscript\n}\n")
        for log in h.LOGS:
            self.put("var/log/" + log, "PRIVATE")

    def test_preserve_rotation_comments(self):
        self.logs()
        rule = h.path(h.ROTATE)
        comments = "# site note\n    missingok # site policy\n    sharedscripts"
        rule.write_text(rule.read_text().replace("sharedscripts", comments))
        changed = self.cycle("log-retention")
        self.assertEqual(changed[str(rule)][0].decode().count(comments), 2)

    def test_stock_postrotate_only(self):
        stock_hook = "/usr/bin/systemctl reload rsyslog.service >/dev/null 2>&1 || true"
        self.logs()
        rule = h.path(h.ROTATE)
        stock = rule.read_text().replace("/usr/bin/systemctl kill -s HUP rsyslog.service", stock_hook)
        rule.write_text(stock)
        changed = self.cycle("log-retention")
        self.assertEqual(changed[str(rule)][0].decode().count(stock_hook), 2)
        for extra in ("; other", "\n    other", "#$(other)", " && other", " \\\n    other"):
            with self.subTest(extra=extra), self.assertRaises(h.Stop):
                h.rotation(stock.replace(stock_hook, stock_hook + extra))
        with self.assertRaises(h.Stop):
            h.rotation(stock.replace("rsyslog.service", "other.service"))

    def test_rsyslog_stalled_after_flush(self):
        self.logs()
        self.delay = True
        changed = self.cycle("log-retention")
        rotated = changed[str(self.root / h.ROTATE)][0]
        original, managed = rotated.decode().split("# KISA selected logs\n")
        tail = ["sharedscripts", "postrotate", "/usr/bin/systemctl kill -s HUP rsyslog.service", "endscript", "}"]
        self.assertEqual(h.active(original), ["/var/log/maillog /var/log/spooler {", *tail])
        self.assertEqual(h.active(managed), [
            "/var/log/messages /var/log/secure /var/log/cron {",
            "weekly", "rotate 53", "compress", "delaycompress", "create 0600 root root", *tail,
        ])
        self.assertEqual(rotated.count(b"rotate 53"), 1)
        self.assertEqual(changed[str(self.root / h.DROP)][0].splitlines(), [
            b"[Journal]", b"Storage=persistent", b"SystemMaxUse=2G",
        ])
        self.assertEqual(self.restarts, 2)  # recovery and restore
        sent = [c.args[-1] for c in self.commands.call_args_list if c.args[0] == "logger"]
        self.assertEqual(len(set(sent)), 9)

    def test_disk_delivery_failure_rolls_back(self):
        self.logs()
        self.no_disk = True
        before = self.snapshot()
        with self.assertRaisesRegex(h.Stop, "journal markers"):
            self.build("log-retention").apply(False)
        self.assertEqual(before, self.snapshot())
        self.assertFalse(h.path(h.JOURNAL).exists())
        self.assertEqual(self.restarts, 1)

    def test_restore_refuses_drift(self):
        self.logs()
        self.build("log-retention").apply(False)
        token, = list(h.path(h.STORE).iterdir())
        h.path(h.DROP).write_text("changed")
        before = self.snapshot()
        with self.assertRaisesRegex(h.Stop, "file changed"):
            h.restore(token.name)
        self.assertEqual(before, self.snapshot())

    def test_pam_incomplete_stack_reverts_profile(self):
        for name in ("system-auth", "password-auth"):
            self.put("etc/authselect/" + name, "auth required pam_faillock.so\n")
        for name in ("faillock", "pwquality", "pwhistory"):
            self.put("etc/security/" + name + ".conf")
        before = self.snapshot()
        with self.assertRaises(h.Stop):
            self.build("pam").apply(False)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.current, ["local"])

    def test_ssh_invalid_source_and_reload_failure(self):
        self.put(h.SSH, "PermitRootLogin yes\n")
        before = self.snapshot()
        self.args.address = "192.0.2.1/24"
        with self.assertRaises(ValueError):
            self.build("ssh")
        self.args.address = "192.0.2.9"
        calls = []

        def fail_first(*a):
            if a == ("systemctl", "reload", "sshd"):
                calls.append(a)
                if len(calls) == 1:
                    raise h.Stop("reload failed")
            return self.run_command(*a)

        self.commands.side_effect = fail_first
        with self.assertRaisesRegex(h.Stop, "reload failed"):
            self.build("ssh").apply(False)
        self.assertEqual(len(calls), 2)
        self.assertEqual(before, self.snapshot())

    def test_conflicting_journal_dropin(self):
        self.logs()
        self.put(h.JOURNAL + "/99-site.conf", "[Journal]\nStorage=volatile\n")
        with self.assertRaises(h.Stop):
            self.build("log-retention")
        self.assertFalse(h.path(h.STORE).exists())

    def test_immutable(self):
        self.commands.side_effect = lambda *a: "enabled 2" if a[0] == "auditctl" else self.run_command(*a)
        with self.assertRaisesRegex(h.Stop, "immutable"):
            self.build("auditd")
        self.assertFalse(h.path(h.STORE).exists())

    def test_disconnect_rolls_back_and_shields_restore(self):
        self.logs()
        before = self.snapshot()
        observed = []

        def disconnect(*a):
            if a[0] == "logger":
                h.signal.getsignal(h.signal.SIGHUP)(h.signal.SIGHUP, None)
            if a == ("systemctl", "restart", "systemd-journald"):
                observed.append(h.signal.getsignal(h.signal.SIGTERM))
            return self.run_command(*a)

        previous = h.signal.getsignal(h.signal.SIGHUP)
        self.commands.side_effect = disconnect
        with self.assertRaisesRegex(h.Stop, "Interrupted"):
            self.build("log-retention").apply(False)
        self.assertEqual(len(observed), 2)
        self.assertTrue(callable(observed[0]))
        self.assertEqual(observed[1], h.signal.SIG_IGN)
        self.assertEqual(h.signal.getsignal(h.signal.SIGHUP), previous)
        self.assertEqual(before, self.snapshot())

    def test_unchanged_ssh_still_reloads(self):
        self.put(h.SSH, "PermitRootLogin no\n" + h.INCLUDE + "\n")
        self.put(h.MATCH, "Match Address 192.0.2.9\n    AuthenticationMethods publickey\n", 0o600)
        self.build("ssh").apply(False)
        self.commands.assert_any_call("systemctl", "reload", "sshd")
        self.assertFalse(h.path(h.STORE).exists())

    def test_concurrent_change_preserved(self):
        config = self.put(h.SSH, "PermitRootLogin yes\n")
        plan = self.build("ssh")
        config.write_text("# external change\n")
        with self.assertRaisesRegex(h.Stop, "Concurrent change"):
            plan.apply(False)
        self.assertFalse(h.path(h.MATCH).exists())
        self.assertEqual(config.read_text(), "# external change\n")

    def test_dropin_mode_with_private_umask(self):
        self.logs()
        previous = os.umask(0o077)
        try:
            self.build("log-retention").apply(False)
        finally:
            os.umask(previous)
        self.assertEqual(h.path(h.JOURNAL).stat().st_mode & 0o777, 0o755)

    def test_mapped_peer_rejected(self):
        self.put(h.SSH)
        self.args.address = "::ffff:192.0.2.9"
        with self.assertRaisesRegex(h.Stop, "native"):
            self.build("ssh")

    def test_log_decoding_tolerates_legacy_text(self):
        with patch.object(h.subprocess, "check_output", return_value="marker") as command:
            self.assertEqual(real_run("tail", "-n", "500", "/var/log/messages"), "marker")
            self.assertEqual(command.call_args.kwargs["errors"], "replace")

    def test_paired_shutdown_signals(self):
        self.logs()
        before = self.snapshot()
        sig = h.signal

        def during_sleep(_):
            # Queue both signals on this test thread before dispatching either.
            pair = {sig.SIGTERM, sig.SIGHUP}
            self.assertTrue(all(callable(sig.getsignal(s)) for s in pair))
            original = sig.pthread_sigmask(sig.SIG_BLOCK, pair)
            try:
                for s in pair:
                    sig.raise_signal(s)
            finally:
                sig.pthread_sigmask(sig.SIG_SETMASK, original)

        h.time.sleep.side_effect = during_sleep
        with self.assertRaisesRegex(h.Stop, "Interrupted"):
            self.build("log-retention").apply(False)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.restarts, 1)
