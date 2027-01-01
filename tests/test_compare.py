"""Only synthetic reports, including hostile fields and invalid summaries."""
from collections import Counter
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

script = Path(__file__).resolve().parents[1] / "unix/rocky/compare.py"
spec = importlib.util.spec_from_file_location("compare", script)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
OK, BAD, ASK, NA = compare.OK, compare.BAD, compare.ASK, compare.NA


def fixture(states, version="1.3.5", release="10.3", failures=()):
    states = states + [OK] * (67 - len(states))
    header = f"# KISA 2026 Unix v{version} · {release} · 2026-12-30T10:30:00+09:00 · root=True"
    lines = [header, compare.SCOPE, compare.COLUMNS]
    for i, state in enumerate(states, 1):
        detail = "조회 실패 · " if i in failures else "조회 오류 0건 · "
        lines.append(f"U-{i:02}\t상\t12\tPRIVATE\t{state}\t{detail}<script>PRIVATE</script>")
    return "\n".join([*lines, "# " + str(dict(Counter(states))), ""])


class Comparison(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.old, self.new, self.out = [root / name for name in ("PRIVATE.tsv", "after.tsv", "result.html")]
        for path in (self.old, self.new):
            path.write_text(fixture([BAD]), encoding="utf-8")
            path.chmod(0o600)

    def run_tool(self, success):
        result = subprocess.run([sys.executable, "-I", "-B", script, self.old, self.new, self.out],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        self.assertNotIn("PRIVATE", result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_transitions_and_private_output(self):
        self.old.write_text(fixture([BAD, OK, BAD, ASK, NA, BAD, BAD], failures=(6,)))
        self.new.write_text(fixture([OK, BAD, NA, OK, ASK, OK, OK], failures=(7,)))
        self.run_tool(True)
        html = self.out.read_text()
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)
        self.assertEqual(html.count("<tr><th scope=row>"), 67)
        self.assertIn("<th scope=row>U-01</th><td>취약</td><td>양호</td><td>개선</td>", html)
        self.assertIn("<th scope=row>U-02</th><td>양호</td><td>취약</td><td>악화</td>", html)
        self.assertIn("<th scope=row>U-06</th><td>취약 (조회 실패)</td><td>양호</td><td>조회 실패</td>", html)
        self.assertIn("<th scope=row>U-07</th><td>취약</td><td>양호 (조회 실패)</td><td>조회 실패</td>", html)
        for label, count in zip(compare.GROUPS, [1, 1, 2, 2, 1, 0, 60]):
            self.assertIn(f"{label}<strong>{count}</strong>", html)
        self.assertNotIn("PRIVATE", html)
        self.assertNotIn("<script", html)
        self.run_tool(False)
        self.assertEqual(self.out.read_text(), html)

    def test_reason_prefix_supersedes_legacy_text(self):
        for version, failed in [("1.3.5", True), ("1.4.0", False), ("1.10.0", False)]:
            data = fixture([ASK], version).replace("조회 오류 0건", "범위 제한 · SSH 기본 Banner 내용 조회 제한", 1)
            self.old.write_text(data)
            report = compare.read_report(self.old)
            self.assertEqual(report[2]["U-01"], (ASK, failed))
            self.assertIn("조회 실패<strong>" + str(int(failed)), compare.render(report, report))

    def test_versions(self):
        for version, release in [("1.4.0", "10.3"), ("1.3.5", "10.2")]:
            self.new.write_text(fixture([OK, BAD], version, release))
            html = compare.render(compare.read_report(self.old), compare.read_report(self.new))
            self.assertIn("개선<strong>0", html)
            self.assertIn("악화<strong>0</strong>", html)
            self.assertIn("버전 차이<strong>2</strong>", html)
        self.old.write_text(fixture([ASK], "1.1 · PRIVATE").replace("조회 오류 0건", "조회 제한 OSError"))
        self.run_tool(True)
        self.assertNotIn("PRIVATE", self.out.read_text())
        self.assertIn("조회 실패<strong>67", self.out.read_text())

    def test_ubuntu_only_pairs(self):
        self.old.write_text(fixture([BAD], "1.4.0", "Ubuntu 24.04"))
        for release in ("10.3", "24.04", "Ubuntu 22.04", "Ubuntu 24.04.5", "Ubuntu 24.04 PRIVATE"):
            with self.subTest(release=release):
                self.new.write_text(fixture([OK], "1.4.0", release))
                self.run_tool(False)
                self.assertFalse(self.out.exists())
        self.new.write_text(fixture([OK], "1.4.0", "Ubuntu 24.04"))
        self.run_tool(True)
        html = self.out.read_text()
        self.assertIn("Ubuntu 재점검", html)
        self.assertIn("개선<strong>1</strong>", html)
        self.assertNotIn("Rocky", html)
        self.assertNotIn("PRIVATE", html)

    def test_reject_invalid(self):
        source = fixture([BAD])
        for key, replacement in [
            ("U-02", "U-01"), ("U-03", "U-68"), ("v1.3.5", "vPRIVATE"),
            ("root=True", "root=False"), ("10.3 ·", "9.3 ·"), ("2026-12", "2026-15"),
            ("항목", "PRIVATE"), ("취약", "PRIVATE"), ("상\t12", "상\t12\t13"),
            ("'양호': 66", "'양호': 65"), ("'취약': 1", "'취약': 2, '취약': 1"),
            ("'취약': 1", "'취약': True"), ("# {", "# PRIVATE{")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.old.write_text(source.replace(key, replacement, 1))
                compare.read_report(self.old)
        self.old.write_text(source.rsplit("\n", 2)[0])
        self.run_tool(False)
        self.assertFalse(self.out.exists())

    def test_reject_blank_fields(self):
        lines = fixture([BAD]).splitlines()
        fields = lines[3].split("\t")
        for column in (3, 5):
            for blank in ("", "   "):
                with self.subTest(column=column, blank=blank):
                    row = fields.copy()
                    row[column] = blank
                    lines[3] = "\t".join(row)
                    self.old.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    with self.assertRaises(ValueError):
                        compare.read_report(self.old)

    def test_report_size_limit(self):
        data = fixture([BAD]).encode("utf-8")
        padding = b"x" * (1024 * 1024 - len(data))
        self.old.write_bytes(data.replace(b"PRIVATE", b"PRIVATE" + padding, 1))
        compare.read_report(self.old)
        self.old.write_bytes(data.replace(b"PRIVATE", b"PRIVATE" + padding + b"x", 1))
        with self.assertRaises(ValueError):
            compare.read_report(self.old)

    def test_reject_public_and_symlink(self):
        self.old.chmod(0o640)
        self.run_tool(False)
        self.old.chmod(0o644)
        self.run_tool(False)
        self.old.unlink()
        self.old.symlink_to(self.new)
        self.run_tool(False)
        self.assertFalse(self.out.exists())
