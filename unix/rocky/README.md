# Rocky Linux 10 점검과 조치

[진단 절차](../../README.md)로 기준 상태를 확인한 뒤 [판정 범위](../../docs/KISA-2026.md)와 대조한다. 조치 도구는 배포판 기본 구성 중 아래 조건만 다룬다. 운영에서 사용하기 전에 같은 버전의 격리된 복제 환경에서 정상 동작과 복구를 검증한다. 진단 v1.4.0과 조치별 검증 범위는 [Rocky 10.3 격리 VM 기록](../../docs/verification.md)에서 확인한다.

## 한 번에 한 기능만 실행하기

관리자만 쓸 수 있는 경로에 검토한 [harden.py](hardening/harden.py)를 놓고 그 디렉터리에서 실행한다. Rocky 10의 기본 Python과 해당 서비스의 관리 명령이 필요하다. 원격 접속, 패키지 설치, 암호 입력, 셸 코드나 설정 스크립트 실행 기능은 없다. 별도 콘솔을 확보하고 자동 배포·설정 관리·정기 순환과 겹치지 않는 작업 시간을 잡는다.

```bash
sudo /usr/bin/python3 -I -B harden.py ssh --admin "$ADMIN" --address "$SOURCE_IP"
sudo /usr/bin/python3 -I -B harden.py auditd
sudo /usr/bin/python3 -I -B harden.py pam
sudo /usr/bin/python3 -I -B harden.py permissions
sudo /usr/bin/python3 -I -B harden.py login-banner
sudo /usr/bin/python3 -I -B harden.py log-retention
```

각 줄은 **변경 예고**다. 선택한 명령에만 `--apply`를 붙인다. SSH는 아래 사전 검증 후 `--access-checked`도 필요하다. 예고 단계에서는 서비스 상태와 지원 조건을 읽는다. 실제 후보 생성·전달 시험은 적용 단계에서만 수행한다. 주소와 계정은 로컬 인자로만 전달하고 셸 기록이나 프로세스 인자 수집 정책을 먼저 확인한다. 키나 암호를 인자로 넘기지 않는다.

변경하면 `/var/lib/kisa-hardening/<식별자>/backup.json`에 기존 설정과 신설 여부, 적용 후 지문을 남긴다. 디렉터리는 0700, 파일은 0600이다. 권한만 조정하는 바이너리와 로그는 내용 없이 파일 식별 정보와 권한만 남긴다. SSH 관리 주소는 적용 대상의 전용 설정에만 쓴다. 설정 백업은 외부에 반출하지 않는다. 링크·공유 inode·비표준 확장 속성·소유권 충돌이 있으면 중단한다.

적용 후 검증에 실패하면 같은 백업으로 복구를 시도한다. 수동 복구는 출력된 식별자를 `BACKUP_ID`로 지정해 **적용의 역순**으로 진행한다. 재실행 시 바뀔 설정이 없으면 백업을 추가하지 않는다. 설치 도중 끊겼을 가능성에 대비해 SSH와 감사 설정은 다시 읽는다. 로그 보관을 재적용하면 journald 재시작과 전달 시험을 반복하며 필요할 때만 rsyslog를 재시작한다.

```bash
sudo /usr/bin/python3 -I -B harden.py restore "$BACKUP_ID"
sudo /usr/bin/python3 -I -B harden.py restore "$BACKUP_ID" --apply
```

복구가 끝나도 서비스 상태와 실제 접속·기록 경로를 다시 확인한다. 별도 수정, 로그 교체, 강제 종료, 디스크 오류가 있으면 [복구 안내](../../docs/troubleshooting.md)를 따른다. 기존 로그·저널·시험 표식과 이미 발생한 로그인 실패 횟수는 지우지 않는다.

## SSH 접속을 유지하는 순서

1. 기존 세션을 열어 두고 별도 콘솔에서 복구 권한을 확인한다. 관리자 계정의 셸, 계정 잠금·만료 여부, sudo 권한을 확인한다. 서버에서 관찰한 **단일 출발지**를 사용한다. NAT나 중계 서버 뒤에서는 여러 사용자가 같은 주소를 쓸 수 있다.
2. 승인된 시험용 공개키의 지문을 대조한다. 관리자가 기존 `authorized_keys`를 보존하면서 임시 키 한 줄만 구분해 추가하고 홈·SSH 디렉터리·키 파일의 소유권과 SELinux 문맥을 확인한다. 개인키는 클라이언트에만 둔다.
3. `firewall-cmd --get-active-zones`로 실제 영역을 확인한다. 출발지 한 개와 SSH 서비스만 지정한 rich rule을 작성한다. IPv4는 /32, IPv6는 /128을 쓴다. `firewall-cmd --zone="$ZONE" --add-rich-rule="$RULE" --timeout=600`으로 먼저 시험한다. 포트가 다르면 해당 포트를 직접 검토한다. 기존 허용 규칙과 상위 방화벽도 대조한다.
4. 새 터미널에서 `ssh -o ControlMaster=no -o ControlPath=none -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o IdentitiesOnly=yes "$SSH_ALIAS"`로 재접속하고 `sudo -v`로 권한을 확인한다. 장기 허용이 승인됐다면 같은 규칙을 `--permanent --add-rich-rule="$RULE"`로 별도 등록한다. 임시 규칙 만료 뒤에도 런타임에 같은 허용이 남도록 콘솔에서 한시 규칙을 제거하고 시간 제한 없는 규칙을 등록한다. `--query-rich-rule="$RULE"`을 런타임과 영구 설정에서 각각 확인한다. 전체 런타임을 영구 복사하지 않는다.
5. `sudo /usr/bin/python3 -I -B harden.py ssh --admin "$ADMIN" --address "$SOURCE_IP" --access-checked --apply`를 실행한다. root 직접 접속은 전역에서 막고, 해당 주소에서 오는 **모든 계정**에는 공개키를 요구한다. 다른 출발지의 인증 정책은 유지한다. 계정 인자는 검증용이다. 이 조치로 접속 가능 주소를 제한하지는 않는다.
6. 기존 세션을 닫기 전에 운영용 공개키로 새 연결과 sudo를 다시 확인한다. 실패하면 즉시 SSH 백업을 복구한다. 시험용으로 추가한 키와 임시 규칙만 철회하고 운영용 연결을 다시 확인한다. 도구는 키와 방화벽을 변경하지 않는다.

## 기능별 판단과 재검증

| 기능 | 이유와 주요 위험 | 적용 후 확인과 복구 |
| --- | --- | --- |
| `ssh` | 직접 관리자 접근을 차단한다. Include 순서나 복합 인증을 잘못 바꾸면 관리 접속이 끊긴다. | 후보와 설치본에서 `sshd -t`와 `sshd -T -C`로 root·관리자와 요청·비교 출발지의 네 조합을 대조하고 reload한다. 실패 시 원본 복구 후 같은 조합을 확인한다. |
| `auditd` | 사용자·그룹, PAM, SSH, sudo, firewalld, 감사 설정과 시각 변경을 추적한다. 이벤트 증가와 디스크 사용량을 점검한다. | x86_64에서 64MiB·10개 이상, `rules.d/70-kisa.rules`와 현재 커널 규칙을 확인한다. `audit-rules.service`의 부팅 로드를 확인하고 기존 규칙 전체를 다시 읽지 않는다. 복구 시 추가분만 제거한다. |
| `pam` | 반복 시도와 암호 재사용을 줄인다. root도 잠길 수 있다. | `authselect check`와 `authselect current -r`에서 local·with-faillock·with-pwhistory를 확인한다. 900초 안에 5회 실패 시 600초 잠금, 9자 이상 영문 대소문자·숫자·기타 각 1개 이상, 이력 10개를 기준으로 강한 값은 유지한다. 기존 암호와 만료일을 바꾸지 않는다. 복구 후 두 PAM 스택과 기존 프로필을 대조한다. |
| `permissions` | 설정 변조와 임의 예약을 막는다. crontab의 특수 비트 제거로 일반 사용자가 예약을 관리하지 못할 수 있다. | rsyslog.conf·cron 설정 0640 이하, crontab 0750 이하를 확인한다. 주기별 실행 파일은 실행 비트를 유지하고 0755 이내로 제한한다. 다음 실행 결과를 확인하고 장애 시 기존 모드를 복구한다. |
| `login-banner` | 인증 전 접근 제한을 고지한다. 기존 기관 문구가 있으면 중단한다. 회계 로그 열람 제한에 유의한다. | `/etc/issue.net`과 `/etc/issue`를 표준 경고문으로 교체한다. 새 SSH와 콘솔에서 확인한다. 존재하는 wtmp·lastlog는 0644, btmp는 0640 이내다. 복구 후 원문과 모드를 확인한다. |
| `log-retention` | 사고 조사에 필요한 장기 기록을 확보한다. 디스크 압박과 전환 직후 전송 중단 위험이 있다. | messages·secure·cron만 매주 53회, 압축·한 회 지연, 새 파일 0600으로 설정한다. 메일 등은 기존 정책을 따른다. 영구 저널 2G와 파일별 전달을 확인한다. 복구 후 저널과 rsyslog를 다시 확인한다. |

### v1.4.1에서 확인하는 기본 구성

- 감사 규칙에서 `/etc/firewalld`만 예외로 둔다. 디렉터리가 없고 RPM과 systemd에서 firewalld 설치·로드 흔적이 없을 때만 감시 제외를 알린다. 다른 서비스의 참조만 남아 `firewalld.service`가 `not-found`로 표시돼도 중단한다. 이후 설치하면 기존 규칙과 새 경로를 다시 검토한다. 다른 방화벽 설정은 감시하지 않는다.
- 경고문은 파일이 없거나 비어 있거나 Rocky 10.3 기본 문안 또는 도구의 표준 문안일 때만 처리한다. `/etc/issue.d`에서는 기본 `cockpit.issue` 링크와 로컬 호스트만 알리는 생성 파일의 조합만 허용한다. 둘 다 그대로 두므로 콘솔에 웹 관리 안내가 함께 표시된다. 다른 문구·주소·조각은 담당자와 검토한다.
- 기본 rsyslog 순환 규칙에서는 기존 HUP 형식과 Rocky 10.3의 정확한 한 줄짜리 reload 형식만 허용한다. 기존 재열기 명령을 두 블록에 보존한다. 조치 도구는 `logrotate -d`로 검사하며 순환이나 스크립트 실행은 하지 않는다.

작업 후 [같은 버전의 진단기](kisa_rocky.py)로 67개 항목을 재검사한다. 보관 횟수와 용량은 운영 제안값이다. 법정 보존기간이나 실제 보존 일수로 해석하지 않는다.
