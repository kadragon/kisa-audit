#!/usr/bin/python3 -I
"""Compare two saved Rocky or Ubuntu reports locally. Never emit input text or paths."""
import argparse
from collections import Counter
from datetime import datetime
from html import escape
import os
import re
import stat


OK, BAD, ASK, NA = "양호", "취약", "수동 확인", "해당 없음"
CODES = {f"U-{n:02}" for n in range(1, 68)}
COLUMNS = "코드\t중요도\t쪽\t항목\t판정\t근거"
SCOPE = "# 호스트 한정 · U-63은 0640 이하로 해석, U-37 실행 스크립트는 0755 이하 · 컨테이너 별도"
GROUPS = ("개선", "악화", "조회 실패", "적용 범위 변동", "수동 확인 전환", "버전 차이", "유지")


def read_report(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024 or b"\0" in data:
        raise ValueError
    lines = data.decode("utf-8").splitlines()
    if len(lines) != 71 or lines[1:3] != [SCOPE, COLUMNS]:
        raise ValueError
    header = lines[0].split(" · ")
    ubuntu = len(header) == 4 and header[1] == "Ubuntu 24.04"
    if header[0] == "# KISA 2026 Unix v1.1" and len(header) == 5:
        del header[1]  # Older reports included a host identifier.
    label, release, timestamp, privilege = header
    version = re.fullmatch(r"# KISA 2026 Unix v([0-9]{1,3}(?:\.[0-9]{1,3}){1,2})", label)
    if not version or privilege != "root=True":
        raise ValueError
    if not ubuntu and not re.fullmatch(r"10(?:\.[0-9]{1,3})?", release):
        raise ValueError
    if datetime.fromisoformat(timestamp).tzinfo is None:
        raise ValueError

    legacy = not ubuntu and tuple(map(int, version[1].split("."))) < (1, 4)
    rows = {}
    for line in lines[3:-1]:
        code, level, page, title, state, detail = line.split("\t")
        if (code not in CODES or code in rows or level not in ("상", "중", "하")
                or not re.fullmatch("[0-9]{1,3}", page) or not title.strip()
                or state not in (OK, BAD, ASK, NA) or not detail.strip()):
            raise ValueError
        # Recognize old failure text without treating zero error counts as failures.
        failed = detail.startswith("조회 실패")
        if legacy:
            failed |= bool(re.search(
                r"^조회 제한 |조회 (?:오류|제한) [1-9][0-9]*건|사용일 조회 제한|캐시 조회 실패|"
                r"공지 조회 제한|내용 조회 제한|(?:auth|postlogin) 조회 (?:실패|제한)", detail))
        rows[code] = state, failed

    totals = {}
    if not lines[-1].startswith("# {") or not lines[-1].endswith("}"):
        raise ValueError
    for field in lines[-1][3:-1].split(", "):
        match = re.fullmatch(r"'(양호|취약|수동 확인|해당 없음)': ([1-9][0-9]?)", field)
        if not match or match[1] in totals:
            raise ValueError
        totals[match[1]] = int(match[2])
    if rows.keys() != CODES or totals != dict(Counter(state for state, _ in rows.values())):
        raise ValueError
    return version[1], release, rows


def classify(before, after, comparable):
    old, failed_before = before
    new, failed_after = after
    if failed_before or failed_after:
        return "조회 실패"
    if old == new:
        return "유지"
    if NA in (old, new):
        return "적용 범위 변동"
    if ASK in (old, new):
        return "수동 확인 전환"
    if not comparable:
        return "버전 차이"
    return "개선" if old == BAD else "악화"


def render(before, after):
    ubuntu = before[1] == "Ubuntu 24.04"
    if ubuntu != (after[1] == "Ubuntu 24.04"):
        raise ValueError
    distro = "Ubuntu" if ubuntu else "Rocky Linux"
    prefix = "" if ubuntu else "Rocky "
    comparable = before[:2] == after[:2]
    rows = []
    counts = Counter()
    for code in sorted(CODES):
        old, new = before[2][code], after[2][code]
        group = classify(old, new, comparable)
        counts[group] += 1
        cells = [state + (" (조회 실패)" if failed else "") for state, failed in (old, new)]
        rows.append((GROUPS.index(group), f"<tr><th scope=row>{code}</th>" +
                     "".join(f"<td>{escape(cell)}</td>" for cell in [*cells, group]) + "</tr>"))
    summary = "".join(f"<li>{g}<strong>{counts[g]}</strong></li>" for g in GROUPS)
    versions = " → ".join(f"v{escape(v)} · {prefix}{escape(os_version)}" for v, os_version, _ in (before, after))
    note = ("동일 버전에서 취약 → 양호는 개선, 양호 → 취약은 악화로 집계합니다." if comparable else
            "버전이 달라 개선·악화를 집계하지 않았습니다. 같은 판정도 기준이 달라졌을 수 있습니다.")
    return f"""<!doctype html>
<html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{distro} 재점검 비교</title>
<style>
body{{max-width:960px;margin:auto;padding:4vw;color:#172e42;font:1rem/1.6 system-ui,sans-serif}}
h1{{font-size:1.6rem;margin:0}}ul{{display:flex;flex-wrap:wrap;list-style:none;padding:0;gap:6px}}
li{{background:#edf4f6;padding:.6rem;flex:auto}}strong{{display:block;font-size:1.4rem}}
li:first-child{{color:#075941}}li:nth-child(2){{color:#942513}}
table{{width:100%;border-collapse:collapse;text-align:left}}th,td{{padding:.45em;border-bottom:1px solid #ccdbe4}}
thead{{background:#17374f;color:white;position:sticky;top:0}}tbody tr:nth-child(even){{background:#f4f8fa}}
@media(max-width:540px){{body{{font-size:.85rem}}th,td{{padding:.3em}}th{{white-space:nowrap}}}}
@media print{{thead{{position:static;color:black;background:white}}tr{{break-inside:avoid}}}}
</style>
<h1>{distro} 재점검 비교</h1><p>진단기 {versions} · 관리자 진단 67개</p>
<p>{note} 두 시점 중 한 번이라도 조회에 실패한 항목은 별도로 셉니다.</p>
<ul>{summary}</ul>
<table><thead><tr><th>코드</th><th>이전</th><th>이후</th><th>분류</th></tr></thead>
<tbody>{''.join(row for _, row in sorted(rows))}</tbody></table></html>
"""


def main():
    parser = argparse.ArgumentParser(description="같은 대상의 Rocky 또는 Ubuntu 진단 두 건을 오프라인으로 비교합니다.")
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("html")
    args = parser.parse_args()
    try:
        report = render(read_report(args.before), read_report(args.after))
    except (OSError, ValueError):
        parser.exit(1, "입력 오류 · 비공개 일반 파일, 동일 배포판 관리자 진단, 67개 항목과 집계를 확인하세요.\n")
    try:
        fd = os.open(args.html, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(report)
    except OSError:
        parser.exit(1, "저장 실패 · 새 출력 경로와 저장 공간을 확인하고 미완성 파일은 폐기하세요.\n")


if __name__ == "__main__":
    main()
