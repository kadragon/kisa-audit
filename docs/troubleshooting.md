# 조치가 중단됐을 때

먼저 [공통 복구 절차](../unix/rocky/README.md)를 따른다. 실패한 명령의 출력이나 설정 원문은 수집하지 않는다. 마지막 백업 식별자, 기능, 실패 단계, 재검증 결과만 보호된 작업 기록에 남긴다. `Rollback incomplete`가 표시되면 다음 기능을 실행하지 않는다. 콘솔에서 백업과 현재 상태를 비교하고 변경된 파일만 역순으로 복구한 뒤 소유권·모드와 `restorecon` 적용 결과를 확인한다. 신규 파일은 이후 수정 여부를 확인한 뒤 해당 조치가 만든 것만 제거한다.

## SSH 설정은 바뀌었지만 root 로그인이 허용될 때

먼저 읽힌 Include의 값 때문에 뒤의 선언이 무시될 수 있다. [OpenSSH 설정 지침](https://man.openbsd.org/sshd_config)에 따라 전역 선언과 조건별 선언을 구분한다. 도구는 전역 차단을 맨 앞에 두고 주소 조건은 마지막에 별도 파일로 포함한다. 이미 관리 중인 주소 교체, 다른 Match, 사용자·그룹 접근 목록, 복합 인증, 별도 실행 인자는 수동 검토한다.

1. 기존 세션을 유지하고 별도 콘솔을 확보한다. `systemctl cat sshd`에서 실제 설정 경로와 실행 옵션을 확인한다. 승인된 사본에서 Include가 읽히는 순서와 각 Match의 적용 범위를 따라간다.
2. `sshd -t -f "$CANDIDATE"`가 성공한 뒤 `sshd -T -f "$CANDIDATE" -C "user=$ACCOUNT,addr=$SOURCE,host=$SOURCE"`로 root와 관리자에 대해 관리 출발지와 비교 출발지를 각각 확인한다. 실제 주소나 전체 설정을 기록하지 않는다.
3. 네 경우 모두 root 직접 접속이 차단되고 관리 출발지에서만 인증 방식이 publickey로 제한되는지, 원래의 다른 정책이 유지되는지 확인한다. 다르면 원본을 유지한다. 일치할 때만 설치본을 다시 검사하고 `systemctl reload sshd` 후 새 연결을 검증한다. 접속에 실패하면 콘솔에서 백업을 복구한다.

## 감사 규칙이 반영되지 않을 때

`auditctl -s`의 enabled가 2이면 변경을 중단한다. 불변 상태 해제나 재부팅을 자동으로 시도하지 않는다. `systemctl cat audit-rules.service`와 활성화 상태, `/etc/audit/rules.d/*.rules`의 순서, `auditctl -l`의 현재 규칙을 대조한다. 기존 삭제·제외 규칙이나 중복 감시 경로가 있으면 검토한다. 전체 규칙을 지우거나 일괄 재적용하지 않는다.

기본 경로가 없거나 다른 아키텍처이면 관리 대상의 실제 경로와 지원 시스템 호출을 파악한다. 기존 정책 담당자와 추가 규칙만 검토하고 `auditctl --signal reload` 후 데몬의 재구성 성공과 디스크 여유를 확인한다. 다음 승인된 부팅 후 영구 규칙과 커널 목록을 다시 대조한다. 복구 시 도구가 신규로 추가한 규칙만 제거하고 기존 규칙 수와 내용을 확인한다.

## PAM·예약 작업·배너를 자동으로 바꿀 수 없을 때

- [authselect 프로필](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/configuring_authentication_and_authorization_in_rhel/configuring-user-authentication-using-authselect)이 외부 인증이나 사용자 정의 구성이라면 강제 전환하지 않는다. `authselect check`와 `authselect current -r`로 프로필·기능을 확인하고 두 스택의 모듈 순서, 인자와 설정 파일의 중복을 대조한다. root 별도 잠금 시간, 품질 드롭인, [암호 이력](https://man7.org/linux/man-pages/man5/pwhistory.conf.5.html)은 더 엄격한 값을 보존한다. 원래 프로필을 복구한 뒤 계정 잠금 상태를 별도 확인한다. 기존 암호·사용 기간·실패 기록을 일괄 초기화하지 않는다.
- `/var/spool/cron`과 `/etc/cron.d`, crontab·anacrontab, cron.allow·deny, 그룹 위임을 검토한다. 비root 작업, 다른 사용자로 전환하는 스크립트, at 대기 작업은 담당자와 실행 주체와 다음 실행 시각을 확인한다. 필요하면 승인된 서비스 타이머로 이관하고 결과를 대조한 뒤 권한을 조정한다. 실행 파일을 0640으로 바꾸지 않는다.
- 기존 기관 배너, `issue.d` 조각, 다른 콘솔 제공자가 있으면 법무·운영 승인 문안을 확인한다. SSH 인증 전과 콘솔 로그인 전 출력을 따로 확인하고 호스트명·버전 치환 문자는 제외한다.
- `systemd-tmpfiles --cat-config`와 `/etc/logrotate.d`에서 wtmp·btmp·lastlog를 만드는 주체를 찾는다. 배포판 파일 직접 수정은 피한다. tmpfiles는 필요한 원본 규칙 전체를 `/etc/tmpfiles.d`의 같은 이름에 보존하고 해당 행의 모드만 제한한다. logrotate는 기존 블록의 create 모드만 조정하고 소유자와 그룹은 유지한다. 디버그 검사 후 다음 정상 생성 시 `stat`으로 재확인한다. 없는 회계 파일을 새로 만들지 않는다.

## 저널에는 기록되지만 텍스트 로그에 도착하지 않을 때

복수 블록, 사용자 정의 순환 스크립트, 충돌하는 드롭인 또는 기존 저널 사용량이 2G 이상이면 자동 전환을 보류한다. 기존 저널과 순환본을 보존하고 증가량·파일시스템 여유·외부 보존 상태를 먼저 확인한다.

1. `/etc/logrotate.d/rsyslog`에서 세 대상만 분리한다. 동일 경로가 다른 블록에 남지 않도록 하고 메일·기타 로그는 기존 주기와 재열기 절차를 유지한다. 새 블록에 weekly, rotate 53, compress, delaycompress, create 0600 root root와 검토한 재열기 절차를 넣는다. `logrotate -d /etc/logrotate.conf`로 확인한다. 운영 로그 순환을 강제하지 않는다.
2. [journald 설정](https://www.freedesktop.org/software/systemd/man/260/journald.conf.d.html)의 `[Journal]` 아래 Storage=persistent와 SystemMaxUse=2G가 최종값인지 확인한다. 허가된 시간에 journald를 재시작하고 `journalctl --flush`를 수행한다. 기존 파일이나 imjournal 상태 파일을 지우지 않는다.
3. `logger`로 user.notice·authpriv.notice·cron.notice에 각각 서로 다른 무작위 표식을 보낸다. `journalctl --sync` 후 디스크의 system.journal과 messages·secure·cron에서 해당 표식의 유무만 확인한다. 저널에도 없으면 디스크·권한·저장소 설정을 조사하고 복구한다.
4. 전환 직후 imjournal 전달이 멎으면 디스크에는 남고 파일에는 도착하지 않을 수 있다. `rsyslogd -N1`과 서비스 상태를 확인한 뒤 rsyslog를 한 번 재시작한다. 반드시 **새 표식 세 개**로 양쪽을 재검증한다. 계속 실패하면 설정을 복구하고 큐·선택자·SELinux 거부·대상 파일 권한과 [기록 공백](KISA-2026.md)을 조사한다. 복구 후에도 새로 생성된 저널은 보존하므로 Storage=auto의 실제 저장 위치가 이전과 달라질 수 있다.
