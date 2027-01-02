# 기여 안내

> **English.** Issues and pull requests are welcome in Korean or English. Run the offline tests below before opening a pull request. Never post audit reports, hostnames, IP addresses, account names, logs or credentials. Reproduce problems with made-up values instead.

## 올리면 안 되는 정보

이 저장소는 공개돼 있다. 이슈, PR, 커밋, 화면 캡처와 첨부 파일에 다음 정보를 넣지 않는다.

- 진단 결과 TSV와 비교 HTML의 전체 또는 일부. 판정과 건수만으로도 보안 상태가 드러난다.
- 호스트명, IP 주소, 계정명, 기관명과 내부 경로
- 로그, 설정 파일 원문, 조치 도구의 백업
- 암호, 키, 토큰과 같은 인증 정보

실수로 올렸다면 글을 지우는 데 그치지 말고 노출된 인증 정보를 바로 교체한다. 공개된 내용은 삭제해도 사본이 남을 수 있다.

## 잘못된 판정 제보하기

[이슈](https://github.com/kadragon/kisa-audit/issues)에 다음 내용을 적는다.

1. 진단기 이름과 버전. 버전은 소스의 `VERSION`에 있고, Windows는 첫 출력 문구의 `v` 뒤 숫자다.
2. 운영체제 이름과 버전
3. 항목 코드 하나(예: U-12)와 나온 판정, 기대한 판정
4. 그렇게 판단한 근거. KISA 가이드의 쪽수나 배포판 공식 문서 링크를 적고 가이드 본문은 옮기지 않는다.
5. 문제를 재현하는 최소한의 설정. 실제 값 대신 지어낸 값을 쓴다. 주소는 `192.0.2.1`, 계정은 `user1`처럼 적는다.

실제 값을 빼면 설명할 수 없는 문제는 항목 코드와 증상만 적는다.

## 오프라인 검사

모의 입력만 사용하므로 점검할 서버가 필요 없다. 저장소 최상위에서 관리자 권한 없이 실행한다.

| 환경 | 명령 | 범위 |
| --- | --- | --- |
| Linux | `python3 -I -B -m unittest discover -s tests` | Python 검사 전체 |
| macOS | `python3 -I -B -m unittest discover -s tests -p test_macos.py` | macOS 진단기 |
| Windows PowerShell 5.1 | `powershell.exe -NoProfile -File tests/test_windows.ps1` | Windows 진단기 |

PR을 열면 GitHub Actions가 Linux와 Windows 검사를 실행한다. 격리된 VM이 필요한 [Rocky 회귀 검사](docs/verification.md#v150-격리-회귀-검사-실행)는 조치 도구를 바꿀 때만 따로 실행한다.

## 변경 제안하기

- PR 하나에는 한 가지 변경만 담는다. 판정을 바꾸면 그 경우를 재현하는 모의 검사를 함께 추가한다.
- 진단기는 읽기 전용으로 유지한다. 설정 변경, 외부 접속과 식별 정보 출력을 추가하지 않는다.
- KISA 가이드의 문장을 코드나 문서에 옮기지 않는다. 항목 코드, 항목명과 쪽수로 가리킨다.
- 제출한 변경에는 이 저장소의 [MIT 라이선스](LICENSE)를 적용한다.
