"""Offline Ubuntu controls using synthetic files, metadata and command output."""
import ast
from collections import Counter
from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import stat
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / "unix" / name / f"kisa_{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = load("ubuntu")
OK, BAD, ASK, NA = audit.OK, audit.BAD, audit.ASK, audit.NA
BASE = "base.service loaded active running"
SSH = "permitrootlogin prohibit-password\nbanner none"


def metadata(uid, gid, mode, links=1):
    return SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=stat.S_IFREG | mode, st_nlink=links)


class UbuntuTests(unittest.TestCase):
    def setUp(self):
        audit.results.clear()
        self.enterContext(patch.multiple(
            audit, create=True, interactive=[], gids=set(),
            users=[SimpleNamespace(pw_name="syslog", pw_uid=111), SimpleNamespace(pw_name="www-data", pw_uid=33)],
            groups=[audit.grp.struct_group((name, "", gid, [])) for gid, name in
                    enumerate(("root", "shadow", "adm", "utmp", "crontab"))],
            uids={0, 33, 111}, local_groups=set(range(5))))

    def tearDown(self):
        self.assertNotIn("PRIVATE", str(audit.results))

    def test_platform_before_collection(self):
        for name, version in (("rocky", "10"), ("ubuntu", "22.04"), ("ubuntu", "24.04.1"),
                              ("ubuntu", "26.04"), ("debian", "24.04")):
            with self.subTest(name=name, version=version), patch.object(
                    audit.platform, "freedesktop_os_release", return_value={"ID": name, "VERSION_ID": version}), \
                    patch.object(audit, "cmd") as cmd, patch.object(audit, "read") as read:
                with self.assertRaises(SystemExit):
                    audit.main()
                read.assert_not_called()
                cmd.assert_not_called()
                self.assertFalse(audit.results)

    def test_full_report(self):
        rocky = load("rocky")
        release = {"ID": "ubuntu", "VERSION_ID": "24.04", "PRETTY_NAME": "PRIVATE"}
        data = {"/etc/passwd": "root:x:0:0::/root:/bin/bash\nPRIVATE:x:1000:1000::/PRIVATE:/bin/bash",
                "/etc/group": "root:x:0:\nsudo:x:27:PRIVATE",
                "/etc/pam.d/su": "auth required pam_wheel.so use_uid group=sudo\n@include common-auth",
                "/etc/pam.d/su-l": "auth include su",
                "/etc/pam.d/common-password": "password [success=1 default=ignore] pam_unix.so yescrypt PRIVATE",
                "/etc/pam.d/common-session": "session optional pam_umask.so",
                "/etc/rsyslog.d/50-default.conf": "auth,authpriv.* PRIVATE"}
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp:
            def local(path):
                return path if isinstance(path, Path) else Path(temp) / path.lstrip("/")
            for name, content in data.items():
                local(name).parent.mkdir(parents=True, exist_ok=True)
                local(name).write_text(content)
            with patch.object(audit.platform, "freedesktop_os_release", return_value=release), \
                    patch.object(audit, "Path", side_effect=local), patch.object(audit.os, "walk", return_value=[]), \
                    patch.object(audit, "shadow_fields", return_value={"root": ("locked", "", ""),
                                                                       "PRIVATE": ("modern", "0", "99999")}), \
                    patch.object(audit, "cmd", side_effect=[BASE, "systemd", FileNotFoundError()]), \
                    patch.object(audit, "root", True), redirect_stdout(out):
                audit.main()
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 71)
        self.assertNotIn("PRIVATE", out.getvalue())
        self.assertIn(" · Ubuntu 24.04 · ", lines[0])
        counts = Counter()
        for n, row in enumerate(lines[3:-1], 1):
            code, level, page, title, state, detail = row.split("\t")
            self.assertEqual((code, level, int(page), title),
                             (f"U-{n:02}", rocky.LEVELS[n-1], rocky.PAGES[n-1], rocky.TITLES[n-1]))
            self.assertIn(state, (OK, BAD, ASK, NA))
            self.assertTrue(detail)
            counts[state] += 1
        self.assertEqual(dict(counts), ast.literal_eval(lines[-1][2:]))
        self.assertEqual(audit.results[2][0], BAD)
        self.assertIn("unix(복합 제어", audit.results[2][1])
        self.assertEqual(audit.results[6][0], OK)
        self.assertIn("sudo 그룹 1개, 명시 1", audit.results[8][1])
        self.assertIn("common-session 1건", audit.results[30][1])
        self.assertIn("선택자 1건", audit.results[66][1])

    def test_lockout_threshold_and_override(self):
        for deny, args, expected in [(0, "", BAD), (1, "", ASK), (10, "", ASK),
                                     (11, "", BAD), (11, "conf=PRIVATE", ASK)]:
            audit.results.clear()
            with self.subTest(deny=deny, args=args), patch.object(
                    audit, "read", side_effect=[f"deny = {deny}",
                                                f"auth required pam_faillock.so authfail {args}",
                                                "account required pam_faillock.so"]):
                audit.lockout()
                self.assertEqual(audit.results[3][0], expected)
                self.assertIn("authfail", audit.results[3][1])

    def services(self, unit=BASE, processes="systemd", ssh=SSH, marker=False):
        audit.results.clear()
        with patch.object(audit, "cmd", side_effect=[unit, processes, ssh]) as cmd, \
                patch.object(Path, "is_file", return_value=marker), patch.object(audit, "log_policy"):
            audit.services()
        return cmd

    def test_ssh_socket_and_service(self):
        for unit in ("ssh.socket loaded active listening", "ssh.service loaded active running"):
            cmd = self.services(unit)
            self.assertEqual(cmd.call_args.args, ("sshd", "-G"))
            for n in (1, 62):
                self.assertEqual(audit.results[n][0], BAD)
            self.services(unit, ssh="permitrootlogin no\nbanner /PRIVATE")
            for n in (1, 62):
                self.assertEqual(audit.results[n][0], ASK)
            self.services(unit, processes=PermissionError("PRIVATE"))
            for n in (1, 62):
                self.assertEqual(audit.results[n][0], BAD)
                self.assertTrue(audit.results[n][1].startswith("조회 실패"))
        self.assertEqual(self.services(processes="ssh").call_count, 2)
        self.assertEqual(audit.results[1][0], OK)
        self.services(processes="sshd")
        self.assertEqual(audit.results[1][0], ASK)

    def test_service_aliases_and_incomplete_inventory(self):
        self.services("\n".join(f"{unit}.service loaded active running" for unit in
                                ("tftpd-hpa", "nfs-kernel-server", "bind9", "systemd-timesyncd")), marker=True)
        self.assertEqual(audit.results[44][0], BAD)
        for n in (35, 39, 40, 49, 50, 51):
            self.assertEqual(audit.results[n][0], ASK)
        self.assertEqual(audit.results[65][0], OK)
        self.services("chrony.service loaded active running", marker=True)
        self.assertEqual(audit.results[65][0], ASK)
        self.services("openbsd-inetd.service loaded active running")
        self.assertEqual(audit.results[52][0], ASK)
        self.services(PermissionError("PRIVATE"))
        for n in (1, 34, 35, 52, 62, 65, 66):
            self.assertEqual(audit.results[n][0], ASK)
            self.assertTrue(audit.results[n][1].startswith("조회 실패"))

    def test_other_server_names(self):
        self.services("atftpd.service loaded active running")
        self.assertEqual(audit.results[44][0], BAD)
        for alias in ("nfs-ganesha.service", "ganesha.nfsd"):
            self.services(alias + " loaded active running" if alias.endswith(".service") else BASE,
                          "systemd" if alias.endswith(".service") else alias)
            for n in (35, 39, 40):
                self.assertEqual(audit.results[n][0], ASK)
        self.services("nsd.service loaded active running")
        for n in (49, 50, 51):
            self.assertEqual(audit.results[n][0], ASK)

    def test_environment_path(self):
        for data in (['PATH=".:/PRIVATE:/usr/bin"'], None):
            audit.results.clear()
            with patch.object(Path, "glob", return_value=[]), patch.object(Path, "is_file", return_value=False), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(audit, "settings", side_effect=lambda p: data if str(p) == "/etc/environment" else []):
                audit.defaults()
                self.assertIn("조회 실패" if data is None else "현재·빈 경로 포함 1건", audit.results[14][1])

    def test_yearly_cron_script(self):
        def attrs(p):
            if p.name == "PRIVATE":
                return metadata(0, 0, 0o777)
            raise FileNotFoundError
        with patch.object(Path, "lstat", attrs), patch.object(Path, "is_symlink", return_value=False), \
                patch.object(Path, "is_dir", return_value=True), \
                patch.object(Path, "iterdir", lambda p: [p/"PRIVATE"] if p.name == "cron.yearly" else []):
            audit.cron()
            self.assertEqual(audit.results[37][0], BAD)

    def test_rsyslog_fragments(self):
        for mode, expected in [(0o640, OK), (0o644, ASK), (0o660, BAD)]:
            audit.results.clear()
            with patch.object(Path, "iterdir", return_value=[Path("/etc/rsyslog.d/PRIVATE.conf")]), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "lstat", lambda p: metadata(0, 0, mode if p.name == "PRIVATE.conf" else 0o640)):
                audit.access(21, ["/etc/rsyslog.conf"], 0o640)
                self.assertEqual(audit.results[21][0], expected)

    def test_ubuntu_permissions(self):
        for code, group, mode, expected in [(18, 1, 0o640, ASK), (18, 2, 0o640, BAD),
                                            (18, 1, 0o400, OK), (18, 1, 0o660, BAD),
                                            (21, 0, 0o644, ASK), (21, 0, 0o646, BAD)]:
            audit.results.clear()
            with patch.object(Path, "iterdir", return_value=[]), patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "lstat", return_value=metadata(0, group, mode)):
                audit.access(code, ["PRIVATE" if code == 18 else "/etc/rsyslog.conf"], 0o400 if code == 18 else 0o640)
                self.assertEqual(audit.results[code][0], expected)

    def test_logs(self):
        for name, uid, gid, mode, expected in [
                ("auth.log", 111, 2, 0o640, ASK), ("syslog.1", 111, 2, 0o640, ASK),
                ("auth.log", 111, 0, 0o640, BAD), ("auth.log", 111, 2, 0o666, BAD),
                ("PRIVATE", 111, 2, 0o640, BAD), ("wtmp", 0, 3, 0o664, ASK),
                ("btmp.1", 0, 3, 0o660, ASK), ("btmp.1", 0, 3, 0o664, BAD),
                ("ufw.log.2.gz", 111, 2, 0o640, ASK), ("PRIVATE", 0, 0, 0o644, OK)]:
            audit.results.clear()
            with patch.object(audit.os, "walk", side_effect=lambda base, **kw:
                              [(base, [], [name])] if base == "/var/log" else []), \
                    patch.object(Path, "lstat", return_value=metadata(uid, gid, mode)):
                audit.files()
                self.assertEqual(audit.results[67][0], expected)
        summary = audit.log_blocks(["/var/log/syslog", "/var/log/auth.log", "{", "weekly", "rotate 7", "}"])
        self.assertIn("auth.log=weekly, rotate=7", summary)

    def check_nginx(self, entries, expected, exceptions=0, *, directory_links=()):
        audit.results.clear()
        rows = [(str(p.parent), [], [p.name]) for p in entries]
        attrs = entries.copy()
        for p in directory_links:
            rows.append((str(p.parent), [p.name], []))
            attrs[p] = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
        with patch.object(audit.os, "walk", side_effect=lambda base, **kw: rows if base == "/var/log" else []), \
                patch.object(audit.os.path, "ismount", return_value=False), \
                patch.object(Path, "lstat", lambda p: attrs[p]):
            audit.files()
        state, detail = audit.results[67]
        self.assertEqual(state, expected)
        self.assertIn(f"배포판 예외 후보 {exceptions}개", detail)
        self.assertIn(f"디렉터리 링크 제외 {len(directory_links)}개", detail)
        self.assertNotIn("PRIVATE", detail)

    def test_nginx_root_logs(self):
        log = Path("/var/log/nginx/access.log")
        for gid, mode, expected in [(2, 0o640, OK), (0, 0o644, OK), (0, 0o664, BAD)]:
            with self.subTest(gid=gid, mode=mode):
                self.check_nginx({log: metadata(0, gid, mode)}, expected)

    def test_nginx_symlinks(self):
        directory = Path("/var/log/nginx")
        link = {directory / "PRIVATE.log": SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)}
        compliant = {Path("/var/log/other"): metadata(0, 0, 0o644)}
        with self.subTest(case="no regular logs"):
            self.check_nginx(link, ASK)
        with self.subTest(case="file link"):
            self.check_nginx({**compliant, **link}, OK)
        for path in (directory, directory / "PRIVATE"):
            with self.subTest(directory_link=path):
                self.check_nginx(compliant, ASK, directory_links=(path,))

    def test_nginx_logs(self):
        directory = Path("/var/log/nginx")
        for name, mode in [("access.log", 0o640), ("error.log.1", 0o600), ("PRIVATE.log.12.gz", 0o440)]:
            with self.subTest(name=name):
                self.check_nginx({directory / name: metadata(33, 2, mode)}, ASK, 1)
        for attrs in [metadata(111, 2, 0o640), metadata(33, 0, 0o640),
                      metadata(33, 2, 0o644), metadata(33, 2, 0o660), metadata(33, 2, 0o4640),
                      metadata(33, 2, 0o640, links=2)]:
            with self.subTest(attrs=attrs):
                self.check_nginx({directory / "access.log": attrs}, BAD)
        for name in ("PRIVATE", ".PRIVATE.log", "access.log.gz", "access.log.old", "access.log.1.gz.bak",
                     "subdir/access.log", "/var/log/access.log", "/var/log/nginx-other/access.log"):
            with self.subTest(name=name):
                self.check_nginx({directory / name: metadata(33, 2, 0o640)}, BAD)

    def test_nginx_mixed_violations(self):
        self.check_nginx({Path("/var/log/nginx/access.log"): metadata(33, 2, 0o640),
                          Path("/var/log/PRIVATE"): metadata(0, 0, 0o666)}, BAD, 1)

    def test_cron(self):
        for mode, expected in [(0o2755, ASK), (0o2775, BAD), (0o750, OK)]:
            audit.results.clear()
            def attrs(path):
                if str(path) == "/usr/bin/crontab":
                    return metadata(0, 4, mode)
                raise FileNotFoundError
            with patch.object(Path, "lstat", attrs), patch.object(Path, "is_dir", return_value=False), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "iterdir", autospec=True, return_value=[]) as spool:
                audit.cron()
                self.assertEqual(audit.results[37][0], expected)
                self.assertEqual({str(c.args[0]) for c in spool.call_args_list},
                                 {"/var/spool/cron/" + n for n in ("crontabs", "atjobs", "atspool")})

    def test_firewall(self):
        data = '{"nftables":[{"chain":{"hook":"input","policy":"drop","name":"PRIVATE"}}]}'
        with patch.object(audit, "read", side_effect=["ENABLED=yes", "Y"]), \
                patch.object(audit, "cmd", return_value=data) as cmd:
            audit.firewall()
            cmd.assert_called_once_with("nft", "-j", "list", "chains")
            self.assertEqual(audit.results[28][0], ASK)
            self.assertIn("UFW 설정=yes", audit.results[28][1])
            self.assertIn("기본 차단 1개", audit.results[28][1])

    def test_local_apt(self):
        with patch.object(Path, "iterdir", return_value=[Path("PRIVATE_Packages")]), \
                patch.object(audit, "cmd", return_value="Listing...\nlinux-image-private/noble-security,noble-updates "
                             "2 amd64 [upgradable from: 1]\nPRIVATE") as cmd:
            audit.patch()
            cmd.assert_called_once_with("apt", "-o", "Dir::Cache::pkgcache=", "-o",
                                        "Dir::Cache::srcpkgcache=", "list", "--upgradable")
            self.assertEqual(audit.results[64][0], ASK)
            self.assertIn("조회 실패", audit.results[64][1])
            self.assertIn("보안 저장소 표시 1개, 커널 계열 1개", audit.results[64][1])
            self.assertNotIn("linux-image-private", audit.results[64][1])
