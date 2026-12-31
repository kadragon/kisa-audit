# macOS 데스크톱 보안 점검

> **이 macOS 진단기는 KISA 공식 도구가 아니며, 8개 점검 항목은 프로젝트 자체 기준입니다.**

일반 사용자가 자기 Mac에서 보안 설정 8개를 읽어 본다. 설정을 바꾸거나 관리자 권한을 요청하지 않는다. 외부 서버에 접속하거나 포트를 탐색하지 않으며 결과는 표준 출력으로만 보낸다.

## KISA 자료와 점검 범위

과거 KISA ‘내PC 돌보미’ 이용자 중에는 맥 사용자도 있었다. [2021년 이용 통계 보도](https://inews24.com/view/1391925)와 [보호나라의 2023년 서비스 안내](https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000131&menuNo=205056&nttId=71076&pageIndex=1)를 참고할 수 있다. 이 자료만으로는 현재 맥 지원 여부나 공식 판정 기준을 확인할 수 없다. [과거 맥 점검 목록을 정리한 위키](https://op.skill.or.kr/wiki/wiki/pc-kisa)는 배경 자료로만 참고했다.

아래는 **프로젝트 자체 기준**이다. [KISA 주요정보통신기반시설 가이드](https://www.kisa.or.kr/2060204/form?postSeq=22)의 유닉스 서버 항목과 구분한다. 과거 목록의 번호나 중요도를 쓰지 않으며 KISA 기준 준수 여부를 판정하지 않는다.

## 실행과 보관

Python 3.9 이상이 있는 Mac에서 저장소 최상위로 이동한다. 아래 예시는 Apple 개발자 도구의 Python을 사용한다. 일반 사용자로 다음 명령을 실행하면 전체 결과가 화면에 나온다.

```bash
/usr/bin/python3 -I -B pc/macos/kisa_macos.py
```

파일이 필요할 때만 아래처럼 본인 홈에 비공개 파일을 만든다. 화면에는 집계만 표시한다.

```bash
(umask 077 && out=$(/usr/bin/mktemp "$HOME/macos-audit.XXXXXXXX") &&
  /usr/bin/python3 -I -B pc/macos/kisa_macos.py > "$out" &&
  /usr/bin/awk '/^# [{]/' "$out")
```

종료 코드가 0이고 마지막 집계 합계가 8인지 확인한다. 0은 점검을 끝냈다는 뜻이다. 중간에 끊긴 파일은 폐기한다. 사용자명, 기기명, 주소, 경로, 명령 출력 원문과 오류 메시지는 기록하지 않는다. 판정만으로도 기기 상태를 알 수 있으므로 결과 파일은 저장소나 PR에 올리지 않는다. 공유할 때는 집계만 전달한다.

## 판정 읽기

UTF-8 TSV에 주석 두 줄, 열 이름, 항목 8줄, 집계 한 줄이 차례로 나온다. 열 순서는 코드·중요도·쪽·항목·판정·근거다. 중요도와 쪽은 `-`로 표시한다. 라우터로 쓰지 않는 일반 데스크톱을 가정한다.

| 코드 | 점검 항목 | 양호 | 조회 명령 |
| --- | --- | --- | --- |
| MACOS-01 | 응용 프로그램 방화벽 | 켜짐 또는 필수 연결 외 모두 차단 | `socketfilterfw --getglobalstate` |
| MACOS-02 | 방화벽 은폐 모드 | 방화벽과 은폐 모드 모두 켜짐 | `socketfilterfw --getstealthmode` |
| MACOS-03 | Gatekeeper 앱 평가 | 켜짐 | `spctl --status` |
| MACOS-04 | 시스템 무결성 보호(SIP) | 켜짐 | `csrutil status` |
| MACOS-05 | 시스템 볼륨 인증 | 켜짐 | `csrutil authenticated-root status` |
| MACOS-06 | FileVault | 켜짐 | `fdesetup status` |
| MACOS-07 | IPv4 패킷 전달 | 꺼짐 | `sysctl -n net.inet.ip.forwarding` |
| MACOS-08 | IPv6 패킷 전달 | 꺼짐 | `sysctl -n net.inet6.ip6.forwarding` |

- **취약**은 확인한 값이 표의 기준과 반대일 때 표시한다. 인터넷 공유 등으로 패킷 전달이 필요할 수 있으니 변경 전에 용도와 승인 내역을 확인한다.
- **수동 확인**은 명령이 없거나 권한이 부족할 때, 조회가 5초를 넘기거나 오류·경고가 나올 때 표시한다. 응답 형식이 달라지거나 상태가 모호해도 마찬가지다. SIP 설정을 일부만 바꿨거나 FileVault가 암호화 중인 경우가 여기에 해당한다. 방화벽이 꺼져 있거나 상태를 모르면 은폐 모드도 수동으로 확인한다.
- **양호**는 조회한 설정에만 적용한다. 방화벽의 앱별 예외, 실제 볼륨 무결성, 복구 키 보관 여부까지 검증하지 않는다. 화면 잠금, 원격 접속과 공유 권한, 최신 보안 업데이트 적용 여부도 별도로 확인한다.

기능별 의미는 Apple의 [방화벽 설정](https://support.apple.com/ko-kr/guide/mac-help/mh11783/mac), [Gatekeeper](https://support.apple.com/ko-kr/guide/security/sec5599b66df/web), [SIP](https://support.apple.com/ko-kr/guide/security/secb7ea06b49/web), [서명된 시스템 볼륨](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web), [FileVault](https://support.apple.com/ko-kr/guide/mac-help/-mh11785/mac) 설명을 참고한다.

## 오프라인 검사

저장소 최상위에서 실행한다. macOS와 Linux 모두에서 모의 응답만 사용하며 실제 보안 설정은 조회하지 않는다.

```bash
python3 -I -B -m unittest discover -s tests -p test_macos.py
```

## 화면 잠금과 자동 업데이트 검토 기록

2026-12-31 기준 아래 두 설정은 일반 사용자용 수동 확인 항목이다. [VulnCheck의 PC 대응표와 NIST mSCP](../../docs/references.md)는 비교 자료로 사용했다. 자체 8개 판정과 TSV 집계는 그대로 유지한다.

| 설정 | 네트워크를 끊은 상태에서 현재 사용자로 확인할 내용 | 판단 한계 |
| --- | --- | --- |
| 화면 잠금 | 시스템 설정의 잠금 화면에서 화면 보호기 시작과 화면 꺼짐까지의 시간, 이후 암호를 요구하기까지의 시간을 따로 확인한다. 실제 대기 후 복귀할 때 인증을 요구하는지 대조한다. | 화면이 꺼지는 시간만으로 인증 여부를 알 수 없다. 관리 프로파일과 사용자 설정의 적용 결과를 대조한다. |
| 자동 업데이트 | 일반의 소프트웨어 업데이트에서 자동 다운로드, macOS 설치, 보안 대응·시스템 파일 설치 설정을 따로 확인한다. 조회가 안 되면 미확인으로 둔다. | 설치 이력과 승인된 기준 빌드를 별도로 대조해야 최신 패치 적용 여부를 알 수 있다. 진단기는 업데이트 검색을 실행하지 않는다. |

Apple의 macOS 27 안내에서 [암호 요구 지연](https://support.apple.com/ko-kr/guide/mac-help/mchlp2270/27/mac/27)과 [업데이트 옵션](https://support.apple.com/ko-kr/guide/mac-help/mchla7037245/27/mac/27)을 확인했다. 이번 검증 환경은 Linux다. macOS 27과 이전 버전 모두 실기·관리 프로파일 우선순위·일반 사용자 조회값을 검증하지 못했다. 버전별로 설정 화면과 실제 동작이 일치하는 모의 입력을 확보하기 전까지 저장된 키의 값이나 부재로 자동 판정하지 않는다.
