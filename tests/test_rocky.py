"""Offline tests for the Rocky Linux classifier. Run on Linux without privileges."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "unix/rocky/kisa_rocky.py"
spec = importlib.util.spec_from_file_location("audit", path)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class RockyTests(unittest.TestCase):
    def setUp(self):
        audit.results.clear()

    def test_metadata(self):
        for data in (audit.LEVELS, audit.PAGES, audit.TITLES):
            self.assertEqual(len(data), 67)
        self.assertEqual([audit.LEVELS.count(x) for x in "상중하"], [40, 18, 9])

    def test_unsupported_os(self):
        for os_id, version in [("rocky", "9.6"), ("other", "10")]:
            with patch.object(audit.platform, "freedesktop_os_release",
                              return_value={"ID": os_id, "VERSION_ID": version}):
                with self.assertRaises(SystemExit):
                    audit.main()

    def test_permission_bits(self):
        for mode, uid, expected in [(0o440, 0, audit.OK), (0o640, 0, audit.OK),
                                    (0o604, 0, audit.BAD), (0o440, 1, audit.BAD)]:
            audit.results.clear()
            with patch.object(Path, "lstat", return_value=SimpleNamespace(
                    st_mode=0o100000 | mode, st_uid=uid)):
                audit.access(63, ["sudoers"], 0o640)
            self.assertEqual(audit.results[63][0], expected)

    def test_unreadable_is_not_pass(self):
        with patch.object(Path, "lstat", side_effect=PermissionError):
            audit.attempt(63, audit.access, 63, ["sudoers"], 0o640)
        self.assertEqual(audit.results[63][0], audit.ASK)

    def test_pam(self):
        stack = ["auth required pam_env.so", "auth required pam_faildelay.so",
                 "auth required pam_faillock.so preauth silent",
                 "auth sufficient pam_unix.so", "auth required pam_faillock.so authfail",
                 "auth required pam_deny.so", "account required pam_faillock.so"]
        for limit, incomplete, expected in [(1, False, audit.OK), (10, False, audit.OK),
                                             (11, False, audit.BAD), (0, False, audit.BAD),
                                             (5, True, audit.ASK)]:
            audit.results.clear()
            data = {"/etc/security/faillock.conf": [f"deny = {limit}"]}
            for service, target in [("login", "system-auth"), ("sshd", "password-auth")]:
                data["/etc/pam.d/"+service] = [f"auth substack {target}", "auth include postlogin",
                                               f"account include {target}"]
                data["/etc/pam.d/"+target] = stack[:-1] if incomplete else stack
            with patch.object(audit, "active", side_effect=data.__getitem__), \
                    patch.object(audit, "root", True), \
                    patch.object(audit, "cmd", side_effect=["", "local with-faillock", "usepam yes"]):
                audit.lockout()
            self.assertEqual(audit.results[3][0], expected)

    def test_cron(self):
        for mode, expected in [(0o750, audit.OK), (0o4750, audit.BAD), (0o751, audit.BAD)]:
            audit.results.clear()
            def lookup(p):
                bits = mode if str(p).startswith("/usr/bin/") else 0o640
                return SimpleNamespace(st_mode=0o100000 | bits, st_uid=0)

            with patch.object(Path, "lstat", lookup), \
                    patch.object(Path, "is_dir", return_value=False), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "iterdir", return_value=[]):
                audit.cron()
            self.assertEqual(audit.results[37][0], expected)

    def test_ssh_match_and_motd(self):
        for decision, expected in [("no", audit.OK), ("yes", audit.BAD)]:
            audit.results = {36: (audit.OK, ""), 52: (audit.OK, "")}
            responses = ["port 22\npermitrootlogin no\nbanner none", "active",
                         "public\n  interfaces: eth0", "", "", "  target: default",
                         'rule family="ipv4" source address="192.0.2.1/32" service name="ssh" accept',
                         "permitrootlogin "+decision]
            with patch.object(audit, "cmd", side_effect=responses), \
                    patch.object(Path, "is_file", return_value=True), \
                    patch.object(Path, "stat", return_value=SimpleNamespace(st_size=512)):
                audit.ssh_policy()
            self.assertEqual(audit.results[1][0], expected)
            self.assertEqual(audit.results[62][0], audit.BAD)
