# KISA 보안 점검

[KISA 2026년 가이드](https://www.kisa.or.kr/2060204/form?postSeq=22)의 유닉스 67개 항목(8~171쪽)과 PC 18개 항목(553~592쪽)을 기준으로 점검한다. **진단은 읽기 전용**이다. Rocky Linux 조치는 운영자가 별도 도구에서 한 가지씩 선택한다. 진단 결과를 자동으로 조치에 넘기지 않는다.

| 분야와 환경 | 진단 | 조치 | 검증 범위 |
| --- | --- | --- | --- |
| 유닉스 · Rocky Linux 10 | [kisa_rocky.py](unix/rocky/kisa_rocky.py) | [운영 절차](unix/rocky/README.md) | 진단 v1.1은 Rocky 10.3에서 확인했다. v1.2 이후 변경과 조치는 Python 3.12 모의 환경에서 검사했다. |
| PC · Windows 10/11 | [kisa_windows.ps1](pc/windows/kisa_windows.ps1) | [실행과 수동 확인](pc/windows/README.md) | Windows 11에서 실행하고 Windows 10/11 모의 환경에서 검사했다. |

진단기는 수집 전에 운영체제를 확인한다. 다른 플랫폼은 아직 지원하지 않는다. 새 플랫폼을 추가할 때는 분야와 운영체제별 디렉터리를 구분하고 해당 가이드를 기준으로 검증한다.

- [항목별 근거와 수동 검증](docs/KISA-2026.md)
- [중단 원인과 복구 절차](docs/troubleshooting.md)

## Windows 10/11에서 이 PC 진단하기

점검할 사용자의 기본 Windows PowerShell 5.1에서 저장소 최상위로 이동해 실행한다. Windows Server는 제외한다. [결과 저장 방법과 항목별 확인 절차](pc/windows/README.md)를 참고한다.

```powershell
.\pc\windows\kisa_windows.ps1
```

## Rocky Linux에서 진단하기

관리자만 보호된 설정까지 확인할 수 있다. 신뢰하는 디렉터리에서 실행하고 결과는 접근을 제한한 저장소에만 보관한다. 아래 예시는 현재 계정의 홈에 임시 파일을 만든다.

```bash
cd unix/rocky
(umask 077 && out=$(mktemp ~/kisa-2026.XXXXXXXX.tsv) && sudo /usr/bin/python3 -I -B kisa_rocky.py > "$out" && tail -1 "$out")
```

## Windows PowerShell에서 SSH로 Rocky Linux 진단하기

승인받은 SSH 별칭과 호스트 키를 먼저 확인한다. 저장소 최상위에서 아래 순서로 실행하면 대상 계정의 비공개 임시 디렉터리로 **진단기만** 전송한다. 전송본의 해시를 확인한 뒤 관리자 권한을 요청한다. 결과는 대상의 보호된 경로에서 검토하고 보존 정책에 따라 정리한다.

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

## 결과 읽기

종료 코드 0과 마지막 집계를 확인한다. Rocky Linux는 첫 줄의 `root=True`와 67개 항목을, Windows는 PC-01부터 PC-18까지 18개 항목을 확인한다. 중간에 끊긴 결과는 폐기한다. UTF-8 TSV는 주석 두 줄, 열 이름, 항목별 한 줄, 집계 순서다. 여섯 열에는 코드·중요도·가이드 쪽수·항목명·판정·근거를 담는다. 같은 코드와 버전을 기준으로 전후를 비교한다.

| 판정 | 해석 |
| --- | --- |
| 양호 | 검사한 범위에서 기준을 충족했다. |
| 취약 | 기준에서 벗어났다. 변경 전에 업무 영향과 배포판 예외를 확인한다. |
| 수동 확인 | 추가 근거, 승인 기록 또는 관리자 권한이 필요하다. |
| 해당 없음 | 대상 서비스나 설정이 관찰되지 않았다. 대체 구현과 컨테이너를 별도로 확인한다. |

v1.2부터 첫 주석에 서버명을 넣지 않는다. 추가 근거는 건수와 제한된 정책값만 제시하며 계정명·후보 경로·주소·패키지명·배너 원문·로그 본문을 싣지 않는다. v1.3은 U-66에 드롭인과 로그별 설정을 추가했다. TSV 자체로 보안 상태를 유추할 수 있다. 보고서·서버 정보·로그·백업·인증 정보는 저장소나 PR에 남기지 않는다.

## 오프라인 회귀 검사

Windows PowerShell 5.1에서 모의 데이터로 PC 판정과 출력 형식을 검사한다.

```powershell
powershell.exe -NoProfile -File tests/test_windows.ps1
```

리눅스에서 관리자 권한 없이 저장소 최상위에서 실행한다. 별도의 서버가 필요 없다.

```bash
python3 -I -B -m unittest discover -s tests
```
