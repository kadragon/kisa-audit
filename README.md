# KISA Audit

Local, read-only configuration checks organized by KISA domain and operating system.
Each platform has its own entry point and validation scope. Run only the entry point for the target OS.

| Domain | Platform | Entry point | Verified |
| --- | --- | --- | --- |
| Unix | Rocky Linux 10 | [kisa_rocky.py](unix/rocky/kisa_rocky.py) | Rocky Linux 10.3, Python 3.12 |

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

- **양호** — meets the tested conditions within the stated scope.
- **취약** — a condition differs from the selected baseline. Check impact and vendor exceptions before making changes.
- **수동 확인** — additional evidence, an approval record or elevated access is needed.
- **해당 없음** — no matching host service or configuration file was observed. Confirm alternate implementations and containers.

### Rocky Linux 10 scope and exceptions

- U-01 checks the default SSH configuration and single IPv4 sources in standard firewalld SSH rules. Check complex Match conditions, other listeners and network policy separately.
- U-02 checks password age and history module presence. Validate composition and actual history settings separately. U-03 recognizes the local authselect profile with standard PAM chains. No password attempts are made.
- U-06 checks the wheel gate for su and delegation from su-l. Review group membership separately.
- Filesystem checks cover /etc, /usr/lib/systemd/system, /usr/bin, /usr/sbin, /var/log and /dev. Traversal skips directory symlinks and detected nested mount points. U-15, U-17, U-23, U-25 and U-33 still require review. Home checks use login-capable local accounts.
- U-37 checks command modes against 0750, configuration against 0640 and executable periodic scripts against 0755. Investigate queued jobs separately. Removing execute bits from scripts can break scheduled work.
- U-62 distinguishes the SSH pre-authentication banner from a post-login MOTD. Review actual wording and other services. U-63 accepts permissions contained in 0640, including 0440, as a documented interpretation.
- U-64 uses cached DNF metadata. Verify vendor advisories and patch history. U-67 compares individual permission bits with 0644. Check distribution-managed accounting logs against tmpfiles and logrotate before changing access.
- Service detection uses standard host units and process names. Confirm non-standard installations, inactive socket configurations, containers, external authentication and organizational policy independently.

## Regression checks

Run on Linux without sudo from the repository root. Fixtures do not require a live target.

```bash
python3 -I -m unittest discover -s tests
```
