"""Offline macOS desktop checks. Never invoke host utilities."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "pc/macos/kisa_macos.py"
spec = importlib.util.spec_from_file_location("macos", path)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
# Command, expected desktop configuration, opposite configuration.
CASES = [
    ((FW, "--getglobalstate"), b"Firewall is enabled. (State = 1)", b"Firewall is disabled. (State = 0)"),
    ((FW, "--getstealthmode"), b"Firewall stealth mode is on", b"Firewall stealth mode is off"),
    (("/usr/sbin/spctl", "--status"), b"assessments enabled", b"assessments disabled"),
    (("/usr/bin/csrutil", "status"), b"System Integrity Protection status: enabled.",
     b"System Integrity Protection status: disabled."),
    (("/usr/bin/csrutil", "authenticated-root", "status"), b"Authenticated Root status: enabled",
     b"Authenticated Root status: disabled"),
    (("/usr/bin/fdesetup", "status"), b"FileVault is On.", b"FileVault is Off."),
    (("/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"), b"0", b"1"),
    (("/usr/sbin/sysctl", "-n", "net.inet6.ip6.forwarding"), b"0", b"1"),
]


class MacTests(unittest.TestCase):
    def report(self, overrides=None):
        replies = {cmd: good + b" \n" for cmd, good, _ in CASES}
        replies.update(overrides or {})

        def run(args, **kwargs):
            self.assertEqual(kwargs["cwd"], "/")
            self.assertEqual(kwargs["env"], {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(kwargs["stderr"], subprocess.PIPE)
            self.assertFalse(kwargs.get("shell"))
            self.assertTrue(kwargs["check"])
            self.assertTrue(0 < kwargs["timeout"] <= 5)
            reply = replies[args]
            if isinstance(reply, Exception):
                raise reply
            if isinstance(reply, subprocess.CompletedProcess):
                return reply
            return subprocess.CompletedProcess(args, 0, reply, b"")

        out, err = io.StringIO(), io.StringIO()
        with patch.object(audit.sys, "platform", "darwin"), \
                patch.object(audit.subprocess, "run", side_effect=run) as execute, \
                redirect_stdout(out), redirect_stderr(err):
            audit.main()
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn("PRIVATE", out.getvalue())
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 12)
        self.assertTrue(lines[0].startswith("# macOS PC v"))
        self.assertTrue(lines[1].startswith("# 프로젝트 자체 기준"))
        self.assertEqual(lines[2], "코드\t중요도\t쪽\t항목\t판정\t근거")
        rows = [line.split("\t") for line in lines[3:-1]]
        self.assertEqual([row[3] for row in rows], [
            "응용 프로그램 방화벽", "방화벽 은폐 모드", "Gatekeeper 앱 평가", "시스템 무결성 보호(SIP)",
            "시스템 볼륨 인증(Authenticated Root)", "FileVault", "IPv4 패킷 전달", "IPv6 패킷 전달",
        ])
        for index, row in enumerate(rows, 1):
            self.assertEqual(len(row), 6)
            self.assertEqual(row[:3], [f"MACOS-{index:02}", "-", "-"])
            self.assertTrue(row[3] and row[5])
        expected = [cmd for cmd, _, _ in CASES]
        if rows[0][4] != "양호":
            expected.pop(1)
        self.assertEqual([call.args[0] for call in execute.call_args_list], expected)
        return [row[4:] for row in rows], lines[-1]

    def test_desktop_defaults_and_inverted_forwarding(self):
        rows, total = self.report()
        self.assertEqual(rows, [["양호", "켜짐"]] * 6 + [["양호", "꺼짐"]] * 2)
        self.assertEqual(total, "# {'양호': 8}")
        rows, total = self.report({cmd: bad for cmd, _, bad in CASES[1:]})
        self.assertEqual(rows[1:], [["취약", "꺼짐"]] * 5 + [["취약", "켜짐"]] * 2)
        self.assertEqual(total, "# {'양호': 1, '취약': 7}")

    def test_gatekeeper_disabled_exit_status(self):
        cmd, enabled, disabled = CASES[2]
        for code, output, stderr, expected in [
            (1, disabled + b"\n", b"", "취약"),
            (1, enabled, b"", "수동 확인"),
            (1, disabled, b"PRIVATE", "수동 확인"),
            (2, disabled, b"", "수동 확인"),
        ]:
            with self.subTest(code=code, output=output, stderr=stderr):
                error = subprocess.CalledProcessError(code, cmd, output=output, stderr=stderr)
                rows, _ = self.report({cmd: error})
                self.assertEqual(rows[2][0], expected)

    def test_firewall_and_stealth_dependency(self):
        cmd, _, disabled = CASES[0]
        for value, state in [(disabled, "취약"), (b"Firewall is enabled. (State = 0)", "수동 확인")]:
            rows, _ = self.report({cmd: value})
            self.assertEqual(rows[0][0], state)
            self.assertEqual(rows[1][0], "수동 확인")
        for mode, state in [(b"Stealth mode enabled", "양호"), (b"Stealth mode disabled", "취약")]:
            rows, _ = self.report({
                cmd: b"Firewall is blocking all non-essential incoming connections. (State = 2)",
                CASES[1][0]: mode,
            })
            self.assertEqual(rows[0][0], "양호")
            self.assertEqual(rows[1][0], state)

    def test_ambiguous_and_private_output(self):
        rows, total = self.report({
            CASES[1][0]: b"",
            CASES[2][0]: b"assessments enabled\nassessments disabled",
            CASES[3][0]: b"System Integrity Protection status: unknown (Custom Configuration).\nPRIVATE",
            CASES[4][0]: b"Authenticated Root status: disabled\tPRIVATE",
            CASES[5][0]: b"FileVault is On.\nEncryption in progress: PRIVATE",
            CASES[6][0]: b"0\xff",
            CASES[7][0]: b"2",
        })
        self.assertEqual([row[0] for row in rows[1:]], ["수동 확인"] * 7)
        self.assertEqual(total, "# {'양호': 1, '수동 확인': 7}")

    def test_command_failures_are_private_and_local(self):
        rows, total = self.report({
            CASES[0][0]: PermissionError("PRIVATE"),
            CASES[2][0]: FileNotFoundError("PRIVATE"),
            CASES[3][0]: subprocess.TimeoutExpired("PRIVATE", 5, output=b"PRIVATE"),
            CASES[4][0]: subprocess.CalledProcessError(1, "PRIVATE", output=CASES[4][1], stderr=b"PRIVATE"),
            CASES[5][0]: subprocess.CompletedProcess("PRIVATE", 0, CASES[5][2], b"PRIVATE"),
        })
        self.assertEqual([row[0] for row in rows], ["수동 확인"] * 6 + ["양호"] * 2)
        self.assertEqual(total, "# {'수동 확인': 6, '양호': 2}")

    def test_reject_other_platforms_before_collection(self):
        out = io.StringIO()
        with patch.object(audit.sys, "platform", "linux"), patch.object(audit.subprocess, "run") as run, \
                redirect_stdout(out), self.assertRaises(SystemExit) as error:
            audit.main()
        self.assertIn("macOS", str(error.exception))
        run.assert_not_called()
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
