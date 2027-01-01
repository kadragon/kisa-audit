# Ubuntu 24.04 LTS 진단

[진단기](kisa_ubuntu.py) 한 파일로 [KISA 2026 유닉스](https://www.kisa.or.kr/2060204/form?postSeq=22) U-01~67을 점검한다. `ID=ubuntu`, `VERSION_ID=24.04`인 호스트에서만 실행한다. 설정 변경, 패키지 색인 갱신, 인증 시도와 조치 기능은 없다. 호스트에 보이는 프로세스에는 컨테이너의 프로세스가 섞일 수 있다. 컨테이너 내부 구성은 별도로 점검한다.

## 실행과 결과 보관

검토한 파일을 신뢰하는 디렉터리에 두고 그곳에서 실행한다. 시스템 Python 3과 표준 라이브러리를 사용한다. 일반 사용자로 실행하면 shadow 등 일부 근거를 읽지 못한다. 다음 예시는 접근을 제한한 새 디렉터리에 관리자 진단을 저장한다.

```bash
umask 077
report_dir=$(mktemp -d "$HOME/kisa-ubuntu.XXXXXXXX") &&
  sudo /usr/bin/python3 -I -B kisa_ubuntu.py > "$report_dir/before.tsv" &&
  tail -n 1 "$report_dir/before.tsv"
```

종료 코드 0, 첫 줄의 `Ubuntu 24.04`와 `root=True`, 여섯 열의 U-01~67과 마지막 집계 합계를 확인한다. 실패하거나 중단되면 불완전한 파일을 폐기한다. 근거에는 계정명·호스트명·주소·후보 경로·패키지명·로그 내용·배너 원문을 싣지 않는다. 그래도 판정과 건수는 민감하다. TSV와 HTML은 외부에 공유하거나 저장소에 넣지 않는다.

재점검할 때는 같은 대상의 새 파일을 `after.tsv`로 보관한다. 별도 [비교 도구](../rocky/compare.py)를 검토한 뒤 비공개 디렉터리에서 `python3 -I -B /path/to/compare.py before.tsv after.tsv comparison.html`로 비교한다. 두 보고서 모두 관리자 진단이어야 한다. 다른 배포판과 섞을 수 없다.

## 판정과 확인할 사항

[공통 결과 형식](../../README.md#rocky-linux와-ubuntu-결과-읽기)과 코드·중요도·쪽수는 Rocky와 같다. **조회 실패**는 권한과 명령 실행을 확인하고 재점검한다. **범위 제한**은 확인하지 못한 설정을 직접 검토한다. **승인 필요**는 계정·서비스·접근 허용 목록과 승인 기록을 대조한다. 명백한 위반이 함께 있으면 취약 판정을 유지한다.

| 항목 | 자동 확인 범위와 남은 검토 |
| --- | --- |
| U-01·62 | [소켓 활성화](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)를 고려해 ssh.service 실행과 ssh.socket 수신을 확인한다. [sshd -G](https://manpages.ubuntu.com/manpages/noble/man8/sshd.8.html)의 기본 설정에서 root 직접 접근을 막지 않거나 Banner가 없거나 비어 있으면 활성 SSH에 대해 각각 취약으로 본다. /etc 아래 64KiB 이내 일반 파일만 읽는다. Match, 유닛별 인자, 실제 수신 주소, 문구와 동적 MOTD는 별도 검토한다. |
| U-02~13·30 | 로컬 계정과 shadow 사용일, sudo·root·adm 그룹, su의 pam_wheel 그룹 제한과 su-l 위임을 확인한다. common-password·passwd에서 품질·이력을, common-auth·common-account에서 faillock을, common-session 계열에서 umask를 살핀다. 명시된 기본 deny가 1~10을 벗어나고 모듈 재정의가 없으면 취약이다. 점프·포함 순서와 외부 인증은 수동 확인한다. |
| U-14~33·63 | 전역 셸과 [pam_env](https://manpages.ubuntu.com/manpages/noble/man8/pam_env.8.html)가 읽는 /etc/environment의 PATH, 로그인 후보의 홈, /etc·/usr/lib/systemd/system·/usr/bin·/usr/sbin·/var/log·/dev를 항목별로 탐색한다. shadow의 root:shadow 0640과 rsyslog 본파일과 /etc/rsyslog.d/*.conf의 root:root 0644는 각각 0400·0640 기준을 초과해 배포판 예외 승인이 필요하다. sudoers는 0440을 포함해 0640 이내로 본다. |
| U-28 | [UFW](https://ubuntu.com/server/docs/how-to/security/firewalls/)의 저장 설정과 [nftables](https://documentation.ubuntu.com/security/security-features/network/firewall/nftables/) 입력 체인의 기본 차단 수를 구분한다. 실제 허용 주소·포트와 다른 필터는 확인하지 않는다. [AppArmor](https://ubuntu.com/server/docs/how-to/security/apparmor/) 커널 활성 표시는 참고용이다. 개별 프로필 강제 여부는 따로 확인한다. |
| U-34~61 | systemd 활성 유닛과 프로세스명을 함께 확인한다. 전용 유닛, 공용 inetd와 프로세스 단서를 구분한다. 목록을 읽지 못하면 미사용으로 확정하지 않는다. |
| U-37 | 명령 0750, 설정 0640, cron.hourly부터 cron.yearly까지 주기 스크립트 0755 이내를 확인한다. root:crontab 2755 명령과 일부 root:root 0644 설정은 수동 검토한다. 특수 비트를 임의로 제거하면 예약 관리가 중단될 수 있다. /var/spool/cron 아래 crontabs·[atjobs·atspool](https://manpages.ubuntu.com/manpages/noble/man1/at.1.html)은 대기 항목만 세고 내용은 읽지 않는다. |
| U-64 | dpkg 설치 상태와 로컬 APT 색인을 쓰는 `apt list --upgradable`에서 갱신 후보와 -security 표시를 센다. 영구 캐시 파일 생성을 끈다. 색인 시점, 보류·단계적 배포, 다른 저장소나 후속 버전에 포함된 보안 수정, 실제 설치 이력을 대조한다. |
| U-65 | [시각 동기화](https://ubuntu.com/server/docs/explanation/networking/about-time-synchronisation/)는 timesyncd 실행과 이번 부팅의 동기화 성공 표식을 확인한다. 표식만으로 현재 오차나 최근 성공 시각을 보장할 수 없다. chrony·ntp 계열은 수동 확인한다. |
| U-66·67 | rsyslog 본파일과 50-default.conf, journald 드롭인, syslog·auth.log·kern.log·cron.log 순환 규칙을 확인한다. 로그는 root 소유 0644 이내가 기준이다. 표준 이름의 syslog:adm 0640 이내 로그와 root:utmp의 wtmp·lastlog 0664, btmp 0660은 예외 후보로 남긴다. v1.4.1부터 `/var/log/nginx` 바로 아래의 숨김 파일이 아닌 일반 파일 중 `*.log`, `*.log.N`, `*.log.N.gz`(N은 숫자)는 `www-data:adm` 소유에 0640 이내일 때만 수동 확인한다. 이 nginx 규칙은 일반 로그 기준보다 우선한다. 소유자가 root를 포함해 `www-data` 외의 계정이거나 그룹이 `adm`이 아니면 취약이다. 허용 범위 밖의 권한과 심볼릭 링크·하드 링크도 취약이다. ACL, 실제 수집·보존과 그룹 접근을 검토한다. |

배포판 예외 후보만 있으면 **수동 확인**이다. 별도 위반은 **취약**으로 남긴다. 운영체제 기본값만으로 예외를 승인하지 않는다. [검증 기록](../../docs/verification.md#ubuntu-2404-lts-읽기-전용-진단)에서 실기와 모의 검사의 범위를 확인한다.
