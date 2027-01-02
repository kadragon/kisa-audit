# KISA 보안 점검

> **이 저장소의 진단기, 조치 도구와 문서는 모두 개인이 만든 비공식 자료다.** KISA(한국인터넷진흥원)와 관련이 없고 KISA의 승인이나 검증을 받지 않았다. 판정은 가이드를 해석한 1차 점검 결과이며 공식 평가를 대신하지 않는다. macOS 진단기의 8개 항목은 KISA 가이드에 없는 프로젝트 자체 기준이다.

**English summary.** Read-only security checkers for Rocky Linux 10, Ubuntu 24.04 LTS and Windows 10/11, based on the 2026 KISA (Korea Internet & Security Agency) vulnerability assessment guide, plus a macOS checker that uses this project's own criteria. A separate opt-in hardening tool covers Rocky Linux only. The whole project is unofficial and is not affiliated with or endorsed by KISA. Documentation and output are in Korean. The code is available under the [MIT License](LICENSE).

서버는 [KISA 2026년 가이드](https://www.kisa.or.kr/2060204/form?postSeq=22) 8~171쪽의 유닉스 67개 항목을 기준으로 점검한다. **진단은 읽기 전용**이다. Rocky Linux 조치는 운영자가 별도 도구에서 한 가지씩 선택한다. 진단 결과를 자동으로 조치에 넘기지 않는다.

| 분야와 환경 | 진단 | 조치 | 검증 범위 |
| --- | --- | --- | --- |
| 유닉스 · Rocky Linux 10 | [kisa_rocky.py](unix/rocky/kisa_rocky.py) | [운영 절차](unix/rocky/README.md) | Rocky 10.3 격리 VM에서 진단 v1.4.0의 67개 항목을 확인했다. [조치별 검증 결과](docs/verification.md) |
| 유닉스 · Ubuntu 24.04 LTS | [kisa_ubuntu.py](unix/ubuntu/kisa_ubuntu.py) | 없음 | [사용법과 배포판 예외](unix/ubuntu/README.md) · [실기와 모의 검사](docs/verification.md#ubuntu-2404-lts-읽기-전용-진단) |
| PC · macOS | [kisa_macos.py](pc/macos/kisa_macos.py) | 없음 | [자체 기준 8개와 사용법](pc/macos/README.md) |
| PC · Windows 10/11 | [kisa_windows.ps1](pc/windows/kisa_windows.ps1) | 없음 | [KISA PC 18개와 사용법](pc/windows/README.md) · Windows 11 실기 및 10/11 모의 검사 |

진단기는 수집 전에 운영체제를 확인한다. 다음 개선을 시작할 때 [참고 저장소 8곳과 유닉스 67개 비교 근거](docs/references.md)를 먼저 읽는다.

### Rocky Linux 검토 자료

- [Rocky 10.3 격리 VM 회귀 검사 실행과 배포 전 확인 사항](docs/verification.md)
- [항목별 근거와 수동 검증](docs/KISA-2026.md)
- [중단 원인과 복구 절차](docs/troubleshooting.md)

## macOS에서 진단하기

저장소 최상위에서 일반 사용자로 실행한다. 다음 명령은 파일을 남기지 않고 집계만 표시한다.

```bash
(set -o pipefail && /usr/bin/python3 -I -B pc/macos/kisa_macos.py | /usr/bin/awk '/^# [{]/')
```

종료 코드가 0이고 집계 합계가 8인지 확인한다. [항목별 판정과 결과 보관 방법](pc/macos/README.md)을 참고한다.

## Ubuntu 24.04 LTS에서 진단하기

[진단기 한 파일](unix/ubuntu/kisa_ubuntu.py)만 배포할 수 있다. 저장소 최상위에서 결과를 저장하지 않고 집계만 보려면 Bash에서 다음 명령을 실행한다.

```bash
(set -o pipefail && sudo /usr/bin/python3 -I -B unix/ubuntu/kisa_ubuntu.py | awk '/^# [{]/')
```

종료 코드 0과 집계 합계 67을 확인한다. [결과 보관과 판정 기준](unix/ubuntu/README.md)에 SSH 소켓, PAM, UFW, APT와 배포판 기본 권한의 확인 범위를 정리했다.

## Rocky Linux에서 진단하기

관리자만 보호된 설정까지 확인할 수 있다. 신뢰하는 디렉터리에서 실행하고 결과는 접근을 제한한 저장소에만 보관한다. 아래 예시는 현재 계정의 홈에 임시 파일을 만든다.

```bash
cd unix/rocky
(umask 077 && out=$(mktemp ~/kisa-2026.XXXXXXXX.tsv) && sudo /usr/bin/python3 -I -B kisa_rocky.py > "$out" && tail -1 "$out")
```

## Windows PowerShell에서 Rocky Linux 진단하기

승인받은 SSH 별칭과 호스트 키를 먼저 확인한다. 저장소 최상위에서 아래 순서로 실행하면 대상 계정의 비공개 임시 디렉터리에 **Rocky Linux 진단기만** 복사된다. 전송본의 해시를 확인한 뒤 관리자 권한을 요청한다. 결과는 대상의 보호된 경로에서 검토하고 보존 정책에 따라 정리한다.

```powershell
$server = 'SSH_ALIAS'
$script = (Resolve-Path 'unix/rocky/kisa_rocky.py').Path
$remote = ssh $server 'mktemp -d ~/kisa-2026.XXXXXXXX'
if ($LASTEXITCODE -ne 0 -or $remote -notmatch '^/[a-zA-Z0-9_./-]+/kisa-2026\.[a-zA-Z0-9]+$') { throw 'SSH 연결 확인 필요' }
scp $script "${server}:$remote/kisa_rocky.py"
if ($LASTEXITCODE -ne 0) { throw '전송 실패' }
$hash = (Get-FileHash -LiteralPath $script).Hash.ToLower()
ssh -t $server "cd '$remote' && echo '$hash  kisa_rocky.py' | sha256sum -c - && umask 077 && sudo /usr/bin/python3 -I -B kisa_rocky.py > result.tsv && tail -1 result.tsv"
if ($LASTEXITCODE -ne 0) { throw '진단 미완료' }
```

## Rocky Linux와 Ubuntu 결과 읽기

종료 코드 0, 첫 줄의 `root=True`, 67개 항목과 마지막 집계를 모두 확인한다. 중간에 끊긴 결과는 폐기한다. UTF-8 TSV는 주석 두 줄, 열 이름, 항목별 한 줄, 집계 순서다. 여섯 열에는 코드·중요도·가이드 쪽수·항목명·판정·근거를 담는다. 같은 코드와 버전을 기준으로 전후를 비교한다.

| 판정 | 해석 |
| --- | --- |
| 양호 | 검사한 범위에서 기준을 충족했다. |
| 취약 | 기준에서 벗어났다. 변경 전에 업무 영향과 배포판 예외를 확인한다. |
| 수동 확인 | 추가 근거, 승인 기록 또는 관리자 권한이 필요하다. |
| 해당 없음 | 대상 서비스나 설정이 관찰되지 않았다. 대체 구현과 컨테이너를 별도로 확인한다. |

v1.2부터 첫 주석에 서버명을 넣지 않는다. 추가 근거는 건수와 제한된 정책값만 제시하며 계정명·후보 경로·주소·패키지명·배너 원문·로그 본문을 싣지 않는다. v1.3은 U-66에 드롭인과 로그별 설정을 추가했다. TSV 자체로 보안 상태를 유추할 수 있다. 보고서·서버 정보·로그·백업·인증 정보는 저장소나 PR에 남기지 않는다.

진단 v1.4.0부터 근거 앞의 **조회 실패**는 재조회, **범위 제한**은 미포함 경로나 실제 적용 상태 확인, **승인 필요**는 업무 용도와 승인 기록 대조를 뜻한다. 일부 조회에 실패해도 위반을 확인했다면 취약으로 남긴다.

## Rocky Linux와 Ubuntu 재점검 비교

같은 대상에서 보관한 관리자 진단 두 건을 **이전, 이후** 순서로 지정한다. 대상과 시점은 운영자가 별도로 확인한다. Linux에서 신뢰하는 비공개 디렉터리를 사용한다.

```bash
python3 -I -B unix/rocky/compare.py before.tsv after.tsv comparison.html
```

[비교 도구](unix/rocky/compare.py)는 진단과 조치를 실행하지 않는다. UTF-8 일반 파일 두 개(각 1MiB 이하, 그룹·기타 권한 없음, 링크 제외)에서 버전, `root=True`, 여섯 열, U-01~67의 중복·누락, 판정과 집계를 검사한다. HTML은 새 파일에만 0600 이내로 저장한다. 코드와 판정·분류, 버전과 집계만 담고 경로·원문 근거·기기 식별자는 옮기지 않는다. HTML도 TSV와 같은 수준으로 보호한다.

양쪽 중 한 번이라도 조회가 실패하면 별도로 분류한다. 이전 버전은 명시적인 실패 문구만 구별할 수 있다. 해당 없음 전환은 적용 범위 변동으로, 나머지 수동 전환은 별도로 센다. Rocky와 Ubuntu를 섞은 입력은 거부한다. 진단기와 보고서의 운영체제 버전이 모두 같을 때만 취약 → 양호를 개선, 양호 → 취약을 악화로 집계한다.

## Windows 10/11에서 이 PC 진단하기

점검할 사용자의 기본 Windows PowerShell 5.1에서 저장소 최상위로 이동해 실행한다. Windows Server는 제외한다. [결과 저장 방법과 항목별 확인 절차](pc/windows/README.md)를 참고한다.

```powershell
.\pc\windows\kisa_windows.ps1
```

KISA 2026년 가이드 PC 분야(553~592쪽)의 18개 항목을 점검한다. PC-01~18과 마지막 집계 합계를 확인한다.

## 오프라인 회귀 검사

Windows PowerShell 5.1에서 모의 데이터로 PC 판정과 출력 형식을 검사한다.

```powershell
powershell.exe -NoProfile -File tests/test_windows.ps1
```

Python 검사는 리눅스에서 관리자 권한 없이 저장소 최상위에서 실행한다. 별도의 서버가 필요 없다. [macOS 진단기 검사](pc/macos/README.md#오프라인-검사)는 macOS와 리눅스에서 모두 실행할 수 있다.

```bash
python3 -I -B -m unittest discover -s tests
```

## 기여하기

오류 제보와 변경 제안 방법은 [기여 안내](CONTRIBUTING.md)에 있다. 진단 결과, 호스트명, 로그와 인증 정보는 이슈나 PR에 올리지 않는다.

## 라이선스

이 프로젝트의 코드와 직접 작성한 문서에는 [MIT 라이선스](LICENSE)를 적용한다. **KISA 가이드는 적용 대상이 아니다.** 대조에 필요한 항목 코드, 항목명, 중요도와 쪽수만 인용하고 판정 기준은 직접 요약했다. 가이드의 권리는 원저작자에게 있다. 가이드 원문은 [KISA 게시물](https://www.kisa.or.kr/2060204/form?postSeq=22)에서 확인한다.
