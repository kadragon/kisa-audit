# KISA Audit

Local, read-only configuration checks organized by KISA domain and operating system.
Each platform has its own entry point and validation scope. Run only the entry point for the target OS.

| Domain | Platform | Entry point | Validation |
| --- | --- | --- | --- |
| Unix | Rocky Linux 10 | [kisa_rocky.py](unix/rocky/kisa_rocky.py) | v1.1 on Rocky Linux 10.3, v1.2 offline fixtures on Python 3.12 |

The [KISA 2026 guide](https://www.kisa.or.kr/2060204/form?postSeq=22) lists 67 Unix controls on pages 8–171. The script checks the OS before collecting data. Other platforms have no implementation yet. Place future checkers in their own domain/platform directory and verify them against that platform's guide.

## Run from Windows PowerShell

Use an authorized SSH alias. Run from the checkout root. Verify the host key before sending the script. The following creates a private temporary directory on the server and checks the transferred file before requesting sudo.

```powershell
$server = 'SSH_ALIAS'
$script = (Resolve-Path 'unix/rocky/kisa_rocky.py').Path
$remote = ssh $server 'mktemp -d ~/kisa-2026.XXXXXXXX'
if ($LASTEXITCODE -ne 0 -or $remote -notmatch '^/[a-zA-Z0-9_./-]+/kisa-2026\.[a-zA-Z0-9]+$') { throw 'Check SSH session' }
scp $script "${server}:$remote/kisa_rocky.py"
if ($LASTEXITCODE -ne 0) { throw 'Transfer failed' }
$hash = (Get-FileHash -LiteralPath $script).Hash.ToLower()
ssh -t $server "cd '$remote' && echo '$hash  kisa_rocky.py' | sha256sum -c - && umask 077 && sudo /usr/bin/python3 -I kisa_rocky.py > result.tsv && tail -1 result.tsv"
if ($LASTEXITCODE -ne 0) { throw 'Audit incomplete' }
ssh $server "cat '$remote/result.tsv'"
```

## Run locally on Rocky Linux

```bash
cd unix/rocky
(umask 077 && out=$(mktemp ./kisa-2026.XXXXXXXX.tsv) && sudo /usr/bin/python3 -I kisa_rocky.py > "$out" && echo "$out" && tail -1 "$out")
```

Only the administrator run can inspect protected settings. Check for a successful exit, the `root=True` header, all 67 rows and a final count. Treat partial output as incomplete. Keep reports, host details, credentials and private keys outside version control.

## Interpretation

The UTF-8 report contains two comment lines, a tab-separated header, one row per control and a summary. Fields are code, severity, guide page, title, result and evidence. Compare reports by code and version. Results are preliminary.

Version 1.2 omits the hostname from the first comment. New evidence uses counts and selected policy values. It excludes account names, candidate paths, addresses, package names, banner text and log contents. Keep the TSV private. It still describes the host's security posture.

- **양호** — meets the tested conditions within the stated scope.
- **취약** — a condition differs from the selected baseline. Check impact and vendor exceptions before making changes.
- **수동 확인** — additional evidence, an approval record or elevated access is needed.
- **해당 없음** — no matching host service or configuration file was observed. Confirm alternate implementations and containers.

### Rocky Linux 10 scope and exceptions

- U-01 checks the default SSH configuration and single IPv4 sources in standard firewalld SSH rules. Check complex Match conditions, other listeners and network policy separately.
- U-02 separates login.defs creation defaults from observed shadow minimum and maximum ages for unlocked login candidates. Missing age fields, a minimum below one day, a maximum outside 1–90 days or reversed bounds fail the age check. Missing shadow records need review. The report shows direct password lines in system-auth and password-auth in order, including control flags, quality settings and history depth. It reads pwquality.conf.d, pwquality.conf and pwhistory.conf and shows explicit module overrides. A question mark indicates an unresolved value. Check custom configuration, includes, control flow, defaults and the active password-change path separately. U-03 recognizes the local authselect profile with standard PAM chains. No password attempts are made.
- U-06 checks the wheel gate for su and delegation from su-l. Review group membership separately.
- Filesystem checks cover /etc, /usr/lib/systemd/system, /usr/bin, /usr/sbin, /var/log and /dev. Traversal skips directory symlinks and detected nested mount points. Only U-26 uses /dev. Home checks use login-capable local accounts.
- U-37 checks command modes against 0750, configuration against 0640 and executable periodic scripts against 0755. Investigate queued jobs separately. Removing execute bits from scripts can break scheduled work.
- U-62 reads the default SSH Banner only from regular UTF-8 files up to 64 KiB under /etc, without following symlinks. With active sshd, an unset, missing or blank banner fails. Korean and English warning terms are hints. Review wording, Match overrides and other services. A post-login MOTD cannot satisfy this check. U-63 accepts permissions contained in 0640, including 0440, as a documented interpretation.
- U-67 counts non-root owners and permission bits outside 0644 independently for regular files under /var/log. Either violation fails, including special bits. A file can contribute to both counts. Empty or incomplete scans without observed violations require review. Check distribution-managed accounting logs against tmpfiles and logrotate before changing access.
- Service detection uses standard host units and process names. Confirm non-standard installations, inactive socket configurations, containers, external authentication and organizational policy independently.

### Manual evidence in v1.2

These 15 controls stay manual even when a count is zero. Subcategories can overlap. Compare the observations with approvals and paths outside the scan.

| Controls | Local observations | Confirm separately |
| --- | --- | --- |
| U-07, U-08, U-09, U-11 | UID bands, missing descriptions, explicit and primary administrative memberships, locally unresolved members, empty groups, empty or unlisted shells | Account purpose, service identities, group ownership and approved access |
| U-12, U-14, U-30 | Static TMOUT and readonly declarations, empty or current PATH components, variable references, numeric umask bits and login.defs. U-30 reports direct `pam_umask.so` session declarations separately for system-auth, password-auth and postlogin. Unreadable stacks show a lookup failure. | A zero count means no direct declaration in that stack. Check includes, conditional branches, overrides and the effective login umask separately. No shell startup files run. |
| U-15, U-17 | Missing local UID and GID references, startup file ownership and group or other write bits | External identities and authorized startup changes |
| U-23, U-25, U-33 | SUID and SGID overlap with write access, world-writable executables and root-owned files, hidden directories and executable or writable entries | Package defaults and approved exceptions |
| U-28 | Active zone targets, services, ports, rich accepts without explicit sources and runtime differences from permanent settings | Rule order, source ranges, alternate filters and approved exposure |
| U-64 | Cache-only DNF security update status, recognized package and kernel counts, advisory rows by severity | Cache freshness, unrecognized formats, vendor notices and installation history |
| U-66 | Active log units, selector hints in rsyslog.conf, storage and retention directives in journald.conf, rotation interval and count in logrotate.conf | Drop-ins, routing, actual collection and retention policy |

## Regression checks

Run on Linux without sudo from the repository root. Fixtures do not require a live target.

```bash
python3 -I -B -m unittest discover -s tests
```
