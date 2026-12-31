"""Offline tests for the Rocky Linux classifier. Run on Linux without privileges."""
import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import stat
import tempfile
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

    def check_manual(self, number, *parts):
        state, evidence = audit.results[number]
        self.assertEqual(state, audit.ASK)
        self.assertNotIn("PRIVATE", evidence)
        for part in parts:
            self.assertIn(part, evidence)

    def local_users(self):
        def user(name, uid, gid, shell):
            return audit.pwd.struct_passwd((name,"x",uid,gid,"","/PRIVATE",shell))
        users = [user("PRIVATE",1001,10,"/bin/bash"), user("daemon",42,42,"/bin/PRIVATE"),
                 user("locked",1002,42,"/sbin/nologin")]
        groups = [audit.grp.struct_group(("wheel","",10,["PRIVATE","PRIVATE2"])),
                  audit.grp.struct_group(("PRIVATE3","",2000,[]))]
        self.enterContext(patch.multiple(audit, create=True, users=users, interactive=users[:2],
                                         groups=groups, gids={10,42}))

    def collect_services(self, units="base.service loaded active running", processes="systemd"):
        audit.results.clear()
        with patch.object(audit, "cmd", side_effect=[units, processes, "yes"]), \
                patch.object(audit, "log_policy"), patch.object(audit, "users", [], create=True):
            audit.services()

    def test_remote_login_units(self):
        for unit, expected in [
            ("login.socket", audit.ASK), ("in.rlogind.service", audit.ASK),
            ("in.rshd@PRIVATE.service", audit.ASK), ("login.service", audit.OK),
            ("unrelated.login.socket", audit.OK), ("rsh.other.service", audit.OK),
        ]:
            with self.subTest(unit=unit):
                self.collect_services(unit + " loaded active " + ("listening" if unit.endswith(".socket") else "running"), "login")
                for number in (27, 36):
                    self.assertEqual(audit.results[number][0], expected)
                    self.assertNotIn("PRIVATE", audit.results[number][1])

    def test_service_evidence(self):
        for code, unit, hint in [(34, "finger.socket", "finger"), (44, "tftp.socket", "talk"),
                                 (52, "telnet@PRIVATE.service", "telnet"), (58, "snmpd.service", "snmptrapd")]:
            base = "base.service loaded active running"
            active = unit + " loaded active " + ("listening" if unit.endswith(".socket") else "running")
            for units, processes, verdict, reason in [
                    (active, "systemd", audit.BAD, "전용"),
                    (unit + " loaded activating start", "systemd", audit.ASK, "범위 제한"),
                    (base, hint, audit.ASK, "범위 제한"),
                    (base, "xinetd", audit.ASK, "범위 제한"),
                    (base, "systemd", audit.OK, "표준"),
                    ("PRIVATE", "systemd", audit.ASK, "조회 실패"),
                    (PermissionError("PRIVATE"), hint, audit.ASK, "조회 실패"),
                    (base, "", audit.ASK, "조회 실패"),
                    (active, PermissionError("PRIVATE"), audit.BAD, "조회 실패"),
                    (active + "\nPRIVATE", "systemd", audit.BAD, "조회 실패")]:
                with self.subTest(code=code, units=units, processes=processes):
                    self.collect_services(units, processes)
                    state, evidence = audit.results[code]
                    self.assertEqual(state, verdict)
                    self.assertTrue(evidence.startswith(reason), evidence)
                    self.assertNotIn("PRIVATE", str(audit.results))
                    if code == 58:
                        for n in (59, 60, 61):
                            self.assertEqual(audit.results[n][0], audit.NA if verdict == audit.OK else audit.ASK)
        self.collect_services("snmptrapd.service loaded active running")
        self.check_manual(58, "범위 제한")
        self.collect_services("nfs-server.service loaded active running\nrpc.mountd.service loaded active running")
        for n in (39, 42):
            self.check_manual(n, "승인 필요")

    def test_unit_load_is_local(self):
        self.collect_services("chronyd.service loaded active running\n"
                              "telnet.service not-found active running\nold.service masked active exited")
        self.assertEqual(audit.results[34][0], audit.OK)
        self.assertEqual(audit.results[65][0], audit.OK)
        self.check_manual(52, "범위 제한")
        self.assertNotIn("조회 실패", str(audit.results))

    def test_missing_optional_files_and_permission_denied(self):
        self.local_users()
        for exception, reason in [(FileNotFoundError, "범위 제한"), (PermissionError, "조회 실패")]:
            audit.results.clear()
            with patch.object(audit, "active", side_effect=exception), patch.object(Path, "iterdir", return_value=[]), \
                    patch.object(Path, "glob", return_value=[]), patch.object(Path, "is_file", return_value=False), \
                    patch.object(Path, "is_symlink", return_value=False), patch.object(audit, "shadow_fields", return_value={}):
                audit.log_policy({"systemd-journald"})
                audit.defaults()
                audit.passwords()
                audit.attempt([5,6,7,8,9,10,11], audit.accounts)
            for code in (2, 11, 30, 66):
                self.check_manual(code, reason)
                self.assertTrue(audit.results[code][1].startswith(reason))

    def test_excluded_paths_are_scope_limits(self):
        users = [SimpleNamespace(pw_dir="/link"), SimpleNamespace(pw_dir="relative")]
        with patch.object(audit, "interactive", users, create=True), patch.object(Path, "is_symlink", return_value=True):
            audit.homes()
        for code in (24, 31, 32):
            self.check_manual(code, "범위 제한", "제외 2개")
        with patch.object(audit, "banner_text", side_effect=OSError(audit.errno.ELOOP, "PRIVATE")), \
                patch.object(Path, "is_file", return_value=False):
            audit.banner_policy("/etc/PRIVATE")
        self.check_manual(62, "범위 제한")

    def test_known_command_statuses(self):
        error = audit.subprocess.CalledProcessError
        for status, reason in [(252, "범위 제한"), (1, "조회 실패")]:
            audit.results.clear()
            audit.results.update({36: (audit.OK, ""), 52: (audit.OK, "")})
            replies = ["permitrootlogin no\nbanner none", error(3, "PRIVATE", output="inactive"),
                       error(status, "PRIVATE"), error(status, "PRIVATE")]
            with patch.object(audit, "cmd", side_effect=replies), patch.object(Path, "is_file", return_value=False):
                audit.attempt([1, 62], audit.ssh_policy)
                audit.attempt(28, audit.firewall)
            self.check_manual(62, "범위 제한", "sshd 비활성")
            self.check_manual(1, reason)
            self.check_manual(28, reason)
        for status in (2, 3, 5, 6):
            audit.results.clear()
            stack = ["auth required pam_faillock.so preauth"]
            with patch.object(audit, "active", side_effect=[["deny=5"], stack, stack]), \
                    patch.object(audit, "cmd", side_effect=error(status, "PRIVATE")):
                audit.lockout()
            self.check_manual(3, "조회 실패" if status == 5 else "범위 제한", "deny=5")

    def test_partial_access_and_failure_detail(self):
        with patch.object(Path, "lstat", side_effect=[PermissionError("PRIVATE"),
                          SimpleNamespace(st_mode=stat.S_IFREG | 0o666, st_uid=0)]):
            audit.access(21, ["a", "b"], 0o640)
        self.assertEqual(audit.results[21][0], audit.BAD)
        self.assertTrue(audit.results[21][1].startswith("조회 실패"))
        self.assertIn("0666", audit.results[21][1])
        audit.attempt(7, lambda: int("PRIVATE"))
        self.check_manual(7, "조회 실패")
        self.assertNotIn("PRIVATE", str(audit.results))

    def test_partial_home_and_cron_results(self):
        users = [SimpleNamespace(pw_dir="/one", pw_uid=1), SimpleNamespace(pw_dir="/two", pw_uid=2)]
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o750)
        with patch.object(audit, "interactive", users, create=True), patch.object(Path, "is_symlink", return_value=False), \
                patch.object(Path, "stat", side_effect=[directory, PermissionError]), \
                patch.object(Path, "lstat", side_effect=FileNotFoundError):
            audit.homes()
        command = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
        with patch.object(Path, "lstat", return_value=command), patch.object(Path, "is_dir", return_value=False), \
                patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "iterdir", side_effect=PermissionError):
            audit.cron()
        for n in (31, 37):
            self.assertEqual(audit.results[n][0], audit.BAD)
            self.assertTrue(audit.results[n][1].startswith("조회 실패"))
        self.check_manual(32, "조회 실패")

    def test_faillock_absent_and_denied(self):
        stack = ["auth required pam_faillock.so preauth"]
        for error, reason in [(FileNotFoundError, "범위 제한"), (PermissionError, "조회 실패")]:
            audit.results.clear()
            with patch.object(audit, "active", side_effect=[error, stack, stack]):
                audit.lockout()
            self.check_manual(3, reason)

    def test_faillock_unspecified_and_override(self):
        for config, option in [([], ""), (["deny=11"], " deny=5"), (["deny=5"], " conf=/PRIVATE")]:
            audit.results.clear()
            stack = ["auth required pam_faillock.so preauth" + option]
            with patch.object(audit, "active", side_effect=[config, stack, stack]):
                audit.lockout()
            self.check_manual(3, "범위 제한")

    def test_ftp_shell(self):
        for shells, expected in [
            ([], audit.NA), (["/bin/false"], audit.OK), (["/usr/sbin/nologin"], audit.OK),
            (["/sbin/nologin"], audit.OK), (["/bin/bash"], audit.BAD), (["/usr/bin/sh"], audit.BAD),
            (["/bin/sync"], audit.ASK), (["/sbin/halt"], audit.ASK), (["/sbin/shutdown"], audit.ASK),
            (["/PRIVATE/false"], audit.ASK), ([""], audit.ASK), (["/bin/false", "/bin/sh"], audit.BAD),
        ]:
            users = [SimpleNamespace(pw_name="ftp", pw_shell=s) for s in shells]
            with self.subTest(shells=shells), patch.object(audit, "users", users, create=True):
                audit.results.clear()
                audit.ftp_shell()
                self.assertEqual(audit.results[55][0], expected)
                self.assertNotIn("PRIVATE", audit.results[55][1])

    def test_local_purpose(self):
        self.local_users()
        with patch.object(audit, "active", side_effect=lambda p: ["/bin/bash"] if p=="/etc/shells" else []), \
                patch.object(audit.grp, "getgrnam", side_effect=AssertionError):
            audit.accounts()
        self.check_manual(7, "제외) 2개 중 로그인 셸 1개")
        self.check_manual(8, "명시 2, 기본 1, 로그인 셸 1, 로컬 미등록 1")
        self.check_manual(9, "GID 1000 이상 1개", "미등록 멤버 포함 그룹 1개")
        self.check_manual(11, "1~999 중 1개", "등록 목록 외 1개")

    def test_shadow_and_policy(self):
        self.local_users()
        data = {
            "/etc/login.defs": ["PASS_MIN_DAYS 1", "PASS_MAX_DAYS 90"],
            "/etc/security/pwquality.conf": ["minlen = 12", "minclass=3", "ucredit=-1"],
            "/etc/security/pwhistory.conf": ["remember = 5", "enforce_for_root"],
            "/etc/pam.d/system-auth": ["auth required pam_pwhistory.so remember=99",
                "password requisite pam_pwquality.so minlen=14",
                "password required pam_pwhistory.so remember=6 use_authtok"],
            "/etc/pam.d/password-auth": ["password optional pam_pwhistory.so conf=/PRIVATE",
                                         "password sufficient pam_unix.so remember=PRIVATE"],
        }
        complete = {"PRIVATE": ("modern","1","90"), "daemon": ("modern","1","90"), "locked": ("locked","","")}
        for shadow, state, expected, separated, storage in [
                ({"PRIVATE":("modern","0","90"),"daemon":("modern","1","91")}, audit.BAD,
                 "최소 1일 이탈 1개, 최대 90일 이탈 1개", audit.BAD, audit.OK),
                ({"PRIVATE":("modern","5","4")}, audit.BAD, "최소>최대 1개", audit.BAD, audit.OK),
                ({"PRIVATE":("modern","1","90")}, audit.ASK, "shadow 누락 1개", audit.BAD, audit.OK),
                (complete, audit.ASK, "shadow 누락 0개", audit.OK, audit.OK),
                (dict(complete, daemon=("empty","1","90")), audit.ASK, "shadow 누락 0개", audit.BAD, audit.ASK),
                (dict(complete, daemon=("review","1","90")), audit.ASK, "shadow 누락 0개", audit.OK, audit.ASK),
                (PermissionError, audit.ASK, "사용일 조회 제한", audit.ASK, audit.ASK)]:
            audit.results.clear()
            with patch.object(audit, "active", side_effect=lambda p: data[str(p)]), \
                    patch.object(Path,"glob",return_value=[]), \
                    patch.object(audit,"shadow_fields", return_value=shadow,
                                 side_effect=shadow if shadow is PermissionError else None):
                audit.attempt([2,4,13], audit.passwords)
            result, text = audit.results[2]
            self.assertEqual(result,state)
            self.assertEqual(audit.results[4][0], separated)
            self.assertEqual(audit.results[13][0], storage)
            for number in (4, 13):
                self.assertNotIn("PRIVATE", audit.results[number][1])
            for part in (expected,"PASS_MIN_DAYS=1","PASS_MAX_DAYS=90","minlen=14","minclass=3",
                         "ucredit=-1","remember=6","enforce_for_root=yes","optional,별도 설정"):
                self.assertIn(part,text)
            for part in ("PRIVATE","remember=99","remember=5","minlen=12"):
                self.assertNotIn(part,text)

    def test_profiles_are_static(self):
        data = {"/etc/profile": ["readonly TMOUT=600", "export PATH=.:/PRIVATE::$PATH","umask 027"],
                "/etc/bashrc": ["TMOUT=0", "umask 002", "PATH=$(PRIVATE)"],
                "/etc/login.defs":["UMASK 022"],"/etc/pam.d/system-auth":["session required pam_umask.so"]}
        with patch.object(audit, "settings", side_effect=lambda p: data.get(str(p))), \
                patch.object(Path,"glob",return_value=[]), patch.object(Path,"is_symlink",return_value=False), \
                patch.object(Path,"is_file",return_value=True), patch.object(audit,"cmd",side_effect=AssertionError):
            audit.defaults()
        self.check_manual(12,"1~600초 1건, 범위 밖 1건, readonly 1건")
        self.check_manual(14,"PATH 대입 2건", "현재·빈 경로 포함 1건")
        self.check_manual(30,"UMASK=022","0022 비트 누락 1건","pam_umask","system-auth 1건",
                          "password-auth 조회 실패","postlogin 조회 실패","실제 적용 미확인")

    def test_path_assignments(self):
        for line, assignments, current, variables in [
                ("PATH+=:.", 1, 1, 0),
                ('export PATH="/PRIVATE tools/bin:."', 1, 1, 0),
                ("PATH='/PRIVATE tools/bin:./'", 1, 1, 0),
                ('PATH="/PRIVATE tools/bin:$PATH";PATH+=":/more tools"', 2, 0, 1),
                ("PATH=/PRIVATE::.; PATH+=:/bin:", 2, 2, 0),
                ('OTHER="text PATH=:."; MYPATH+=:.', 0, 0, 0),
                ('echo "PATH=.:$PATH"; su -c "PATH=.:$PATH cmd"', 0, 0, 0),
                ('PATH="/PRIVATE:.:\\\n/opt/bin"', 1, 1, 0),
                ('PATH="$PATH:.\n"; PATH=/PRIVATE', 2, 1, 1),
                ('PATH="${PATH#:}:/PRIVATE"', 1, 0, 1),
                ('PATH="unfinished\nPATH=$(PRIVATE)', 2, 0, 1)]:
            with self.subTest(line=line):
                audit.results.clear()
                with patch.object(audit, "read", side_effect=lambda p: line if str(p)=="/etc/profile" else ""), \
                        patch.object(Path,"glob",return_value=[]), patch.object(Path,"is_symlink",return_value=False), \
                        patch.object(Path,"is_file",return_value=True), patch.object(audit.subprocess,"Popen",side_effect=AssertionError):
                    audit.defaults()
                self.check_manual(14, f"PATH 대입 {assignments}건, 현재·빈 경로 포함 {current}건, 변수 참조 {variables}건")

    def test_tmout_readonly(self):
        for line, within, outside, locked in [
                ("{ readonly TMOUT; }", 0, 0, 1),
                ("f() { readonly TMOUT=600; }", 1, 0, 1),
                ("builtin readonly TMOUT", 0, 0, 1),
                ("command readonly TMOUT=600", 1, 0, 1),
                ("if readonly TMOUT; then :; fi", 0, 0, 1),
                ("! readonly TMOUT", 0, 0, 1),
                ("TMOUT=600 readonly TMOUT", 1, 0, 1),
                ("readonly TMOUT=600 PRIVATE \\", 1, 0, 1),
                ('readonly TMOUT PRIVATE="unfinished', 0, 0, 1),
                ("readonly\u00a0TMOUT", 0, 0, 0),
                ("echo readonly TMOUT", 0, 0, 0),
                ("echo { builtin readonly TMOUT", 0, 0, 0),
                ("PRIVATE=1 command echo readonly TMOUT", 0, 0, 0),
                ('echo "f() { readonly TMOUT; }"', 0, 0, 0),
                ('echo ";" readonly TMOUT', 0, 0, 0),
                ('"if" readonly TMOUT', 0, 0, 0),
                ('"PRIVATE=1" readonly TMOUT', 0, 0, 0),
                ('if ! PRIVATE="two words" builtin readonly TMOUT; then :; fi', 0, 0, 1),
                ("'readonly TMOUT'", 0, 0, 0),
                ('PRIVATE="if readonly TMOUT; then :; fi"', 0, 0, 0),
                ("declare -r TMOUT=600", 1, 0, 1),
                ("typeset -xr TMOUT=900", 0, 1, 1),
                ("readonly PRIVATE TMOUT OTHER", 0, 0, 1),
                ('readonly PRIVATE="two words" TMOUT=600', 1, 0, 1),
                ("TMOUT=600; readonly PRIVATE TMOUT", 1, 0, 1),
                ("declare -x TMOUT=600", 1, 0, 0),
                ("typeset -r PRIVATE; TMOUT=900", 0, 1, 0),
                ("readonly PRIVATE=TMOUT TMOUT_EXTRA", 0, 0, 0),
                ('readonly PRIVATE="text TMOUT here"', 0, 0, 0),
                ("declare -pr TMOUT", 0, 0, 0),
                ("declare -x -r -- PRIVATE TMOUT", 0, 0, 1),
                ("readonly PRIVATE='TMOUT", 0, 0, 0),
                ("echo declare -r TMOUT", 0, 0, 0)]:
            with self.subTest(line=line):
                audit.results.clear()
                with patch.object(audit, "read", side_effect=lambda p: line if str(p)=="/etc/profile" else ""), \
                        patch.object(Path,"glob",return_value=[]), patch.object(Path,"is_symlink",return_value=False), \
                        patch.object(Path,"is_file",return_value=True), patch.object(audit.subprocess,"Popen",side_effect=AssertionError):
                    audit.defaults()
                self.check_manual(12, f"1~600초 {within}건, 범위 밖 {outside}건, readonly {locked}건")

    def test_umask_values(self):
        for value, missing in [("0", 1), ("2", 1), ("22", 0), ("022", 0), ("0022", 0)]:
            with self.subTest(value=value):
                audit.results.clear()
                data = {"/etc/profile": f"umask {value}; export PRIVATE=1",
                        "/etc/login.defs": f"UMASK {value} # PRIVATE"}
                with patch.object(audit, "read", side_effect=lambda p: data.get(str(p), "")), \
                        patch.object(Path,"glob",return_value=[]), patch.object(Path,"is_symlink",return_value=False), \
                        patch.object(Path,"is_file",return_value=True), patch.object(audit.subprocess,"Popen",side_effect=AssertionError):
                    audit.defaults()
                self.check_manual(30, f"UMASK={value}, 셸 명시 1건 중 0022 비트 누락 {missing}건")

    def test_umask_postlogin(self):
        for postlogin, expected in [
                ("session optional pam_umask.so silent # PRIVATE", "1건"),
                ("-session [default=ignore] /usr/lib64/security/pam_umask.so\n"
                 "session required pam_umask.so", "2건"),
                ("# session optional pam_umask.so\nauth optional pam_umask.so\n"
                 "session optional pam_other.so pam_umask.so", "0건"),
                (None, "조회 실패")]:
            with self.subTest(expected=expected):
                audit.results.clear()
                def synthetic(path):
                    if path == "/etc/pam.d/postlogin":
                        if postlogin is None:
                            raise PermissionError("PRIVATE")
                        return postlogin
                    return {"/etc/login.defs":"UMASK 022",
                            "/etc/pam.d/system-auth":"session include postlogin",
                            "/etc/pam.d/password-auth":"session required pam_unix.so"}[path]
                with patch.object(audit,"read",side_effect=synthetic), \
                        patch.object(Path,"glob",return_value=[]), patch.object(Path,"is_symlink",return_value=False), \
                        patch.object(Path,"is_file",return_value=False), patch.object(audit,"cmd",side_effect=AssertionError):
                    audit.defaults()
                self.check_manual(30,"pam_umask","system-auth 0건","password-auth 0건",
                                  f"postlogin {expected}","실제 적용 미확인")

    def test_extended_pam_control(self):
        def config(path):
            if path == "/etc/pam.d/system-auth":
                return ["password [success=1 default=ignore] pam_unix.so remember=5"]
            return []
        with patch.object(audit,"settings",side_effect=config), patch.object(Path,"glob",return_value=[]):
            self.assertIn("unix(복합 제어,remember=5)", audit.password_policy()[0])

    def scan(self, logs, error=False, mount=False):
        data = {"/var/log": logs,
                "/usr/lib/systemd/system": {".PRIVATE":(0o6777,7,8),"unit":(0o664,0,0)}}
        def walk(base, onerror):
            if error and base=="/var/log":
                onerror(PermissionError())
            return [(base, ["PRIVATE_DIR"] if mount and base=="/var/log" else [], list(data.get(base,{})))]
        def lookup(p):
            mode, uid, gid = data[str(p.parent)][p.name]
            return SimpleNamespace(st_mode=stat.S_IFREG | mode,st_uid=uid,st_gid=gid)
        with patch.object(audit.os, "walk", side_effect=walk) as calls, \
                patch.object(audit.os.path, "ismount", return_value=mount), \
                patch.object(Path, "lstat", lookup), \
                patch.multiple(audit,create=True,uids={0},local_groups={0}):
            audit.files()
        self.assertCountEqual([c.args[0] for c in calls.call_args_list], [
            "/dev", "/var/log", "/etc", "/usr/lib/systemd/system", "/usr/bin", "/usr/sbin",
        ])

    def test_file_categories(self):
        self.scan({"wtmp":(0o664,0,0), "PRIVATE":(0o600,7,0)})
        self.check_manual(15,"UID 미등록 2, GID 미등록 1")
        self.check_manual(17,"시작 파일 2, 비root 소유 1, 그룹·기타 쓰기 2")
        self.check_manual(23,"SUID 1, SGID 1, 그룹·기타 쓰기 동시 허용 1")
        self.check_manual(25,"실행 비트 1, root 소유 0")
        self.check_manual(33,"실행 파일 1, 전체 쓰기 1")
        self.assertEqual(audit.results[67][0],audit.BAD)
        self.assertIn("비root 소유 1개, 0644 외 비트 1개",audit.results[67][1])
        self.assertIn("로그인 이력 0664",audit.results[67][1])
        self.assertNotIn("PRIVATE",audit.results[67][1])

    def test_log_permission_recheck(self):
        for mode,error,state in [(0o644,False,audit.OK),(0o440,False,audit.OK),(0o602,False,audit.BAD),
                                 (0o4644,False,audit.BAD),(0o640,True,audit.ASK),(None,False,audit.ASK)]:
            audit.results.clear()
            self.scan({"log":(mode,0,0)} if mode else {},error)
            self.assertEqual(audit.results[67][0],state)

    def test_log_mount(self):
        self.scan({"log":(0o644,0,0)},mount=True)
        self.check_manual(67,"마운트 제외 1개")
        audit.results.clear()
        self.scan({"log":(0o666,0,0)},mount=True)
        self.assertEqual(audit.results[67][0],audit.BAD)

    def test_firewall_scope(self):
        responses = ["PRIVATE\n  interfaces: PRIVATE", "rule service name=PRIVATE accept\nrule source address=PRIVATE accept",
                     "", "PRIVATE", "PRIVATE", "80/tcp", PermissionError, "target: ACCEPT", "target: default"]
        with patch.object(audit,"cmd",side_effect=responses) as cmd:
            audit.firewall()
        expected = [("firewall-cmd", "--get-active-zones")]
        for option in ("--list-rich-rules", "--list-services", "--list-ports", "--list-all"):
            expected.append(("firewall-cmd", "--zone=PRIVATE", option))
            expected.append(("firewall-cmd", "--permanent", "--zone=PRIVATE", option))
        self.assertEqual([c.args for c in cmd.call_args_list], expected)
        self.check_manual(28,"ACCEPT 대상 1","서비스 1, 포트 1","출발지 미명시 허용 1","차이 2건","조회 제한 1건")

    def test_cache_only(self):
        for rc, expected in [(100,"패키지 2개 중 커널 계열 1개"),(0,"대기 없음"),(1,"조회 실패")]:
            audit.results.clear()
            response = SimpleNamespace(returncode=rc, stdout="kernel-core.x86_64 1 PRIVATE\nPRIVATE.noarch 2 repo")
            with patch.object(audit.subprocess,"run",return_value=response) as run, \
                    patch.object(audit,"cmd",return_value="PRIVATE Critical/Sec. PRIVATE") as cmd:
                audit.patch()
            self.assertIn("-C",run.call_args.args[0])
            self.assertIn("--security",run.call_args.args[0])
            self.assertIn("-C",cmd.call_args.args)
            self.assertIn("--security",cmd.call_args.args)
            self.check_manual(64,expected,"Critical 1")

    def test_patch_obsoletes(self):
        updates = ("PRIVATE-tools.x86_64 2.0 PRIVATE-repo\n"
                   "Obsoleting Packages\n"
                   "PRIVATE-replacement.noarch 3.0 PRIVATE-repo\n"
                   "    kernel-core.x86_64 6.12.0 @PRIVATE-repo\n")
        notices = ("PRIVATE-1 Critical/Sec. PRIVATE-tools\n"
                   "PRIVATE-2 Important/Sec. PRIVATE-replacement\n"
                   "PRIVATE-3 Important/Sec. PRIVATE-tools\n"
                   "PRIVATE-4 Moderate/Sec. PRIVATE-tools\n"
                   "PRIVATE-5 Low/Sec. PRIVATE-tools\n")
        with patch.object(audit.subprocess, "run", return_value=SimpleNamespace(returncode=100, stdout=updates)), \
                patch.object(audit, "cmd", return_value=notices):
            audit.patch()
        self.check_manual(64, "캐시상 대기 있음, 식별 패키지 2개 중 커널 계열 0개",
                          "캐시 보안 공지 식별 행 5개 중 Critical 1, Important 2")

    def test_log_policy(self):
        with patch.object(Path,"iterdir",return_value=[]), patch.object(audit,"settings",side_effect=[["authpriv.* PRIVATE"],["Storage=persistent",
                          "MaxRetentionSec=PRIVATE"],["weekly","rotate 4"],None]):
            audit.log_policy({"rsyslog","systemd-journald"})
        self.check_manual(66,"선택자 1건","Storage=persistent","보존·용량 지시 1건","순환=weekly, rotate=4")

    def test_journal_denied_preserves_rotation_evidence(self):
        with patch.object(Path, "iterdir", side_effect=PermissionError), \
                patch.object(audit, "settings", side_effect=[[], [], ["weekly", "rotate 4"], None]):
            audit.log_policy({"rsyslog"})
        self.check_manual(66, "Storage=?", "rsyslog=True", "전역 순환=weekly, rotate=4")

    def test_rotation_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            drop = Path(tmp)/"90-private.conf"
            runtime = Path(tmp)/"run"/drop.name
            runtime.parent.mkdir()
            runtime.write_text("[Journal]\nStorage=volatile\n")
            directories = {
                Path("/run/systemd/journald.conf.d"): [runtime],
                Path("/etc/systemd/journald.conf.d"): [drop],
            }
            drop.write_text("[Journal]\nStorage=persistent\nSystemMaxUse=2G\n")
            rows = [[], ["[Journal]", "Storage=volatile"], ["weekly", "rotate 4", "include /etc/logrotate.d"],
                    ["/var/log/PRIVATE {", "rotate 8", "}", "/var/log/messages", "/var/log/secure /var/log/cron {",
                     "weekly", "rotate 53", "postrotate", "rotate 99", "endscript", "}"], audit.active(drop)]
            data = dict(zip(["/etc/rsyslog.conf", "/etc/systemd/journald.conf", "/etc/logrotate.conf",
                             "/etc/logrotate.d/rsyslog", drop], rows))
            data[runtime] = audit.active(runtime)
            with patch.object(Path, "iterdir", lambda p: iter(directories.get(p, []))), \
                    patch.object(audit, "settings", side_effect=data.__getitem__):
                audit.log_policy(set())
                del directories[Path("/etc/systemd/journald.conf.d")]
                self.assertEqual(audit.journal_policy([]), ("volatile", 0, 1))
            self.check_manual(66, "전역 순환=weekly, rotate=4", "Storage=persistent", "드롭인 1개",
                              "messages=weekly, rotate=53", "secure=weekly, rotate=53", "cron=weekly, rotate=53")
            self.assertNotIn("rotate=99", audit.results[66][1])
        self.assertIn("보류", audit.log_blocks(["/var/log/messages {", "rotate 53"]))
        self.assertIn("messages=?", audit.log_blocks(["/var/log/messages {", "}"] * 2))

    def test_banner(self):
        for data,expected,state in [("WARNING PRIVATE","경고 문구 후보 있음",audit.ASK),
                                    ("무단 접근 금지","경고 문구 후보 있음",audit.ASK),
                                    ("Welcome PRIVATE","미검출",audit.ASK),("","빈 파일",audit.BAD),
                                    (FileNotFoundError,"파일 없음",audit.BAD),(PermissionError,"조회 제한",audit.ASK)]:
            audit.results.clear()
            with patch.object(audit,"banner_text",return_value=data,side_effect=None if isinstance(data,str) else data), \
                    patch.object(Path,"is_file",return_value=False),patch.object(audit,"cmd",return_value="active"):
                audit.banner_policy("/etc/PRIVATE")
            self.assertEqual(audit.results[62][0],state)
            self.assertIn(expected,audit.results[62][1])
            self.assertNotIn("PRIVATE",audit.results[62][1])

    def test_banner_read_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"notice"
            path.write_text(" warning \n")
            (Path(tmp)/"link").symlink_to(path)
            real_open = audit.os.open
            def synthetic(name, flags, **kwargs):
                return real_open(tmp if name=="/etc" else name,flags,**kwargs)
            with patch.object(audit.os,"open",side_effect=synthetic):
                self.assertEqual(audit.banner_text("/etc/notice"),"warning")
                for name in ("/etc/link","/etc/../notice","/tmp/notice"):
                    with self.assertRaises((ValueError,OSError)):
                        audit.banner_text(name)
                path.write_bytes(b"x"*65537)
                with self.assertRaises(ValueError):
                    audit.banner_text("/etc/notice")

    def test_report(self):
        from ast import literal_eval

        states = [audit.OK] + [audit.BAD] * 2 + [audit.NA] * 3 + [audit.ASK] * 61
        data = {"/etc/passwd":"PRIVATE:x:101:10::/PRIVATE:/bin/bash", "/etc/group":"PRIVATE:x:10:"}
        def fill(keys,fn,*args):
            for key in [keys] if isinstance(keys,int) else keys:
                audit.put(key, states[key - 1], f"offline\tevidence\n{key}", failed=key in (2, 20))
        out = io.StringIO()
        self.enterContext(patch.multiple(audit, create=True, users=[], groups=[], interactive=[],
                                         uids=set(), gids=set(), local_groups=set()))
        with patch.object(audit.platform,"freedesktop_os_release",return_value={"ID":"rocky","VERSION_ID":"10"}), \
                patch.object(audit,"read",side_effect=data.__getitem__), patch.object(audit,"attempt",side_effect=fill), \
                patch.object(audit.os,"uname",return_value=SimpleNamespace(nodename="PRIVATE")), redirect_stdout(out):
            audit.main()
        lines = out.getvalue().splitlines()
        self.assertNotIn("PRIVATE",out.getvalue())
        self.assertIn("v1.4.0",lines[0])
        self.assertEqual(len(lines),71)
        for i, line in enumerate(lines[3:-1]):
            prefix = ""
            if i + 1 in (2, 20):
                prefix = "조회 실패 · "
            elif states[i] == audit.ASK:
                prefix = "승인 필요 · " if i+1 in (7, 8, 9, 11, 28, 39, 42) else "범위 제한 · "
            self.assertEqual(line.split("\t"), [
                f"U-{i + 1:02}", audit.LEVELS[i], str(audit.PAGES[i]), audit.TITLES[i],
                states[i], prefix + f"offline evidence {i + 1}",
            ])
        self.assertTrue(lines[-1].startswith("#"))
        self.assertEqual(literal_eval(lines[-1][1:].strip()), {
            audit.OK: 1, audit.BAD: 2, audit.NA: 3, audit.ASK: 61,
        })

    def test_metadata(self):
        for data in (audit.LEVELS, audit.PAGES, audit.TITLES):
            self.assertEqual(len(data), 67)
        self.assertEqual([audit.LEVELS.count(x) for x in "상중하"], [40, 18, 9])

    def test_unsupported_os(self):
        for os_id, version in [("rocky", "9.6"), ("other", "10")]:
            info = {"ID": os_id, "VERSION_ID": version}
            with self.subTest(info=info), patch.object(audit.platform, "freedesktop_os_release", return_value=info), \
                    patch.object(audit, "read", return_value="") as read, patch.object(audit, "attempt") as attempt, \
                    patch.object(audit, "cmd") as cmd, redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(SystemExit) as error:
                    audit.main()
                self.assertEqual(error.exception.code, "Rocky Linux 10 only")
                read.assert_not_called()
                attempt.assert_not_called()
                cmd.assert_not_called()
                self.assertEqual(out.getvalue(), "")

    def test_permission_bits(self):
        for mode, uid, expected in [(0o440, 0, audit.OK), (0o640, 0, audit.OK),
                                    (0o644, 0, audit.BAD), (0o604, 0, audit.BAD), (0o440, 1, audit.BAD)]:
            audit.results.clear()
            with patch.object(Path, "lstat", return_value=SimpleNamespace(
                    st_mode=0o100000 | mode, st_uid=uid)):
                audit.access(63, ["sudoers"], 0o640)
            self.assertEqual(audit.results[63][0], expected)

        audit.results.clear()
        with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o440)):
            audit.access(63, ["sudoers"], 0o640)
        self.check_manual(63, "비정규")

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
        config = Path("/etc/cron.d/job")
        script = Path("/etc/cron.daily/job")
        entries = {config.parent: [config], script.parent: [script]}
        for command, config_mode, script_mode, expected in [
                (0o750, 0o640, 0o755, audit.OK),
                (0o4750, 0o640, 0o755, audit.BAD),
                (0o751, 0o640, 0o755, audit.BAD),
                (0o750, 0o644, 0o755, audit.BAD),
                (0o750, 0o640, 0o775, audit.BAD)]:
            audit.results.clear()
            def lookup(p):
                if p.parent == Path("/usr/bin"):
                    bits = command
                else:
                    bits = {config: config_mode, script: script_mode}.get(p, 0o640)
                return SimpleNamespace(st_mode=0o100000 | bits, st_uid=0)

            with self.subTest(command=command, config=config_mode, script=script_mode), \
                    patch.object(Path, "lstat", lookup), \
                    patch.object(Path, "is_dir", lambda p: p in entries), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "iterdir", lambda p: iter(entries.get(p, []))):
                audit.cron()
                self.assertEqual(audit.results[37][0], expected)

    def test_ssh_match_and_motd(self):
        for decision, expected in [("no", audit.OK), ("yes", audit.BAD)]:
            audit.results = {36: (audit.OK, ""), 52: (audit.OK, "")}
            responses = ["port 22\npermitrootlogin no\nbanner none", "active",
                         "public\n  interfaces: eth0", "", "", "  target: default",
                         'rule family="ipv4" source address="192.0.2.1/32" service name="ssh" accept',
                         "permitrootlogin "+decision]
            with patch.object(audit, "cmd", side_effect=responses) as cmd, \
                    patch.object(Path, "is_file", return_value=True), \
                    patch.object(Path, "stat", return_value=SimpleNamespace(st_size=512)):
                audit.ssh_policy()
            cmd.assert_any_call("sshd", "-T", "-C", "user=root,addr=192.0.2.1,host=192.0.2.1")
            self.assertEqual(audit.results[1][0], expected)
            self.assertEqual(audit.results[62][0], audit.BAD)
