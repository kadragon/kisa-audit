# Windows PowerShell 5.1. Keep the UTF-8 BOM for the Korean checklist.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Get-PCBuild {
    if ($PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or
        [Environment]::Is64BitOperatingSystem -ne [Environment]::Is64BitProcess) {
        throw 'Use native Windows PowerShell 5.1'
    }
    $os = Get-CimInstance Win32_OperatingSystem -Property ProductType,Version
    $version = [version]$os.Version
    if ($os.ProductType -ne 1 -or $version.ToString(2) -ne '10.0' -or $version.Build -lt 10240) {
        throw 'Windows 10/11 PC only'
    }
    $version.Build
}

# Read a single value without expanding strings or loading adjacent credentials.
function Read-Setting($Hive, $Path, $Name, $Kind = 'DWord', [switch]$RequireKey) {
    $key = $Hive.OpenSubKey($Path)
    if ($null -eq $key) {
        if ($RequireKey) { throw 'Missing key' }
        return
    }
    try {
        if ($key.GetValueNames() -notcontains $Name) { return }
        if ($key.GetValueKind($Name).ToString() -ne $Kind) { throw 'Unexpected type' }
        $value = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        if ($null -eq $value) { throw 'Read failed' }
        $value
    } finally {
        $key.Dispose()
    }
}

function Read-AccountPolicy {
    $lines = & ([Environment]::SystemDirectory + '\net.exe') accounts 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Account policy unavailable' }
    $lines
}

function Read-SaverSetting($Name) {
    $user = [Microsoft.Win32.Registry]::CurrentUser
    $policy = 'Software\Policies\Microsoft\Windows\Control Panel\Desktop'
    $value = Read-Setting $user $policy $Name String
    if ($null -ne $value) { return $value }
    Read-Setting $user 'Control Panel\Desktop' $Name String
}

function Test-ScreenSaver {
    $values = @{}
    $failed = $false
    foreach ($name in 'ScreenSaveActive', 'ScreenSaverIsSecure', 'ScreenSaveTimeOut') {
        try { $values[$name] = Read-SaverSetting $name }
        catch { $failed = $true }
    }
    $active = $values.ScreenSaveActive
    $secure = $values.ScreenSaverIsSecure
    $time = $values.ScreenSaveTimeOut
    $prefix = if ($failed) { '조회 실패 · 일부 화면보호기 설정 미확인 · ' } else { '' }
    if ($active -eq '0' -or $secure -eq '0') {
        return '취약', "${prefix}화면보호기 또는 재시작 암호 보호 해제"
    }
    if ($time -cmatch '\A[0-9]{1,6}\z') {
        if ([int]$time -eq 0 -or [int]$time -gt 600) {
            return '취약', "${prefix}대기 시간 0초 또는 600초 초과"
        }
        if ($failed) { throw 'Incomplete screen saver policy' }
        $saver = Read-SaverSetting SCRNSAVE.EXE
        if ($active -eq '1' -and $secure -eq '1' -and $saver -match '\.scr\z') {
            return '양호', "현재 사용자 화면보호기 지정, 대기 ${time}초, 암호 보호 설정"
        }
    }
    if ($failed) { throw 'Incomplete screen saver policy' }
    '수동 확인', '화면보호기 지정·활성화, 대기 시간과 암호 보호 확인'
}

function Get-PCResult($Number) {
    $machine = [Microsoft.Win32.Registry]::LocalMachine
    $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    switch ($Number) {
        1 {
            foreach ($line in $accounts) {
                if ($line -match '^\s*(?:Maximum password age \(days\)|최대 암호 사용 기간\s*\(일\))\s*:\s*([0-9]{1,5}|Unlimited|제한 없음)\s*$') {
                    $age = $Matches[1]
                    if ($age -match '^[0-9]+$' -and [int]$age -in 1..90) {
                        $users = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True AND Disabled=False' -Property PasswordExpires)
                        $exceptions = @($users | Where-Object { $_.PasswordExpires -ne $true }).Count
                        if ($users.Count -eq 0 -or $exceptions -gt 0) {
                            return '수동 확인', "로컬 최대 ${age}일, 활성 로컬 계정 $($users.Count)개 중 만료 예외·미확인 ${exceptions}개"
                        }
                        return '양호', "로컬 최대 암호 사용 기간 ${age}일, 활성 로컬 계정 만료 예외 없음"
                    }
                    return '취약', '로컬 최대 암호 사용 기간 제한 없음 또는 90일 초과'
                }
            }
            return '수동 확인', '로컬 최대 암호 사용 기간 1~90일 여부 확인'
        }
        2 {
            foreach ($line in $accounts) {
                if ($line -match '^\s*(?:Minimum password length|최소 암호 길이)\s*:\s*([0-9]{1,3})\s*$') {
                    $length = [int]$Matches[1]
                    if ($length -lt 8) { return '취약', "로컬 최소 암호 길이 ${length}자" }
                    return '수동 확인', "최소 길이 ${length}자, 복잡성 정책과 기관 기준 확인"
                }
            }
            return '수동 확인', '최소 길이와 복잡성 정책 확인'
        }
        3 {
            $allow = Read-Setting $machine "$nt\Setup\RecoveryConsole" SecurityLevel
            if ($allow -eq 0) { return '양호', '복구 콘솔 자동 관리 로그온 금지' }
            if ($allow -eq 1) { return '취약', '복구 콘솔 자동 관리 로그온 허용' }
            return '수동 확인', '복구 콘솔 자동 관리 로그온 정책과 적용 여부 확인'
        }
        4 {
            $shares = @(Get-CimInstance Win32_Share -Property Type -Filter 'Type=0 OR Type=2147483648')
            $auto = Read-Setting $machine 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' AutoShareWks
            if ($shares.Count -eq 0 -and $auto -eq 0) { return '양호', '디스크 공유 없음, 기본 공유 재생성 차단' }
            return '수동 확인', "디스크 공유 $($shares.Count)개, 기본 공유·재생성 차단·필요성·권한·암호 보호 확인"
        }
        5 {
            $filter = "State='Running' AND (Name='RemoteRegistry' OR Name='Spooler' OR Name='upnphost' OR Name='simptcp')"
            $running = @(Get-CimInstance Win32_Service -Property State -Filter $filter)
            return '수동 확인', "예시 서비스 4종 중 $($running.Count)개 실행, 전체 서비스 필요성과 시작 유형 확인"
        }
        6 { return '수동 확인', '메신저 실행·설치 여부와 기관 승인 목록 대조' }
        7 {
            $volumes = @(Get-CimInstance Win32_Volume -Filter 'DriveType=3' -Property FileSystem)
            $total = $volumes.Count
            $ntfs = @($volumes | Where-Object { $_.FileSystem -eq 'NTFS' }).Count
            $fat = @($volumes | Where-Object { $_.FileSystem -eq 'FAT32' }).Count
            if ($total -gt 0 -and $ntfs -eq $total) { return '양호', "고정 볼륨 $total 개 모두 NTFS" }
            if ($total -gt 0 -and $fat -eq $total) { return '취약', "고정 볼륨 $total 개 모두 FAT32" }
            return '수동 확인', "고정 볼륨 $total 개 중 NTFS $ntfs 개, FAT32 $fat 개, 시스템 파티션과 나머지 볼륨 확인"
        }
        8 { return '수동 확인', '시스템 구성의 부팅 목록과 실제 설치 OS 수 대조' }
        9 {
            $clear = Read-Setting $machine 'SOFTWARE\Policies\Microsoft\Edge' ClearCachedImagesAndFilesOnExit
            if ($clear -eq 1) { return '수동 확인', 'Edge 종료 시 캐시 삭제 정책 설정, 사용 브라우저별 적용 확인' }
            return '수동 확인', '사용 브라우저별 종료 시 임시 인터넷 파일 삭제 설정 확인'
        }
        10 {
            $fixes = @(Get-CimInstance Win32_QuickFixEngineering -Property HotFixID)
            return '수동 확인', "조회된 핫픽스 $($fixes.Count)건, 최신 패치·자동 업데이트와 내부 관리 이력 대조"
        }
        11 { return '수동 확인', "Windows 빌드 $build, 에디션별 지원·최신 빌드와 관리 절차 대조" }
        12 {
            $auto = Read-Setting $machine "$nt\Winlogon" AutoAdminLogon String -RequireKey
            if ($null -eq $auto) { return '양호', '자동 로그인 값 미설정' }
            if ($auto -ceq '0') { return '양호', '자동 로그인 해제' }
            if ($auto -ceq '1') { return '취약', '자동 로그인 설정' }
            return '수동 확인', '자동 로그인 값 확인 필요'
        }
        13 {
            $age = $defender.AntivirusSignatureAge
            if ($defender.AntivirusEnabled -eq $true -and $age -is [uint32] -and $age -lt 65535) {
                return '수동 확인', "Defender 서명 경과 ${age}일, 최신 버전과 업데이트 이력 대조"
            }
            return '수동 확인', '사용 백신 설치 여부와 최신 업데이트 확인'
        }
        14 {
            if ($defender.AntivirusEnabled -eq $true -and $defender.RealTimeProtectionEnabled -eq $true) {
                return '양호', 'Defender 백신 및 실시간 보호 활성화'
            }
            return '수동 확인', 'Defender 및 타사 백신의 실시간 보호 상태 확인'
        }
        15 {
            if (Test-WindowsFirewall) {
                return '양호', 'Windows 방화벽 서비스 실행 및 도메인·개인·공용 프로필 모두 사용'
            }
            return '수동 확인', 'Windows 방화벽 프로필과 대체 방화벽 사용 여부 확인'
        }
        16 { return Test-ScreenSaver }
        17 {
            $mask = Read-Setting $machine 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun
            if ($mask -eq 255) { return '수동 확인', '모든 드라이브 자동 실행 차단 정책 설정, 내부 관리 절차 이행 확인' }
            return '수동 확인', '자동 실행 차단 정책·제어판 설정과 내부 관리 절차 이행 확인'
        }
        18 {
            $path = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            $offer = $request = $null
            $failed = $false
            try { $offer = Read-Setting $machine $path fAllowUnsolicited } catch { $failed = $true }
            try { $request = Read-Setting $machine $path fAllowToGetHelp } catch { $failed = $true }
            if ($offer -eq 1 -or $request -eq 1) {
                if ($failed) { return '취약', '조회 실패 · 원격 지원 한쪽 허용 확인, 나머지 정책 미확인' }
                return '취약', '원격 지원 제공 또는 요청 허용 정책 설정'
            }
            if ($failed) { throw 'Incomplete remote assistance policy' }
            if ($offer -eq 0 -and $request -eq 0) { return '양호', '원격 지원 제공 및 요청 금지 정책 설정' }
            return '수동 확인', '원격 지원 제공 및 요청 금지 정책 확인'
        }
    }
}

function Test-WindowsFirewall {
    $enabled = @(Get-NetFirewallProfile -PolicyStore ActiveStore |
        Where-Object { [string]$_.Enabled -eq 'True' } |
        ForEach-Object { $_.Name })
    'Domain' -in $enabled -and 'Private' -in $enabled -and 'Public' -in $enabled -and
        (Get-Service MpsSvc).Status -eq 'Running'
}

function Get-PCReport {
    $build = Get-PCBuild
    try { $accounts = @(Read-AccountPolicy) } catch { $accounts = @() }
    try {
        $defender = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus -Property AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge
    } catch { $defender = $null }

    $items = @(
        '상 555 비밀번호의 주기적 변경'
        '상 557 비밀번호 관리정책 설정'
        '중 559 복구 콘솔에서 자동 로그온을 금지하도록 설정'
        '상 561 공유 폴더 제거'
        '상 566 항목의 불필요한 서비스 제거'
        '상 570 비인가 상용 메신저 사용 금지'
        '중 571 파일 시스템이 NTFS 포맷으로 설정'
        '중 573 대상 시스템이 Windows 서버를 제외한 다른 OS로 멀티 부팅이 가능하지 않도록 설정'
        '하 575 브라우저 종료 시 임시 인터넷 파일 폴더의 내용을 삭제하도록 설정'
        '상 577 주기적 보안 패치 및 벤더 권고사항 적용'
        '상 579 지원이 종료되지 않은 Windows OS Build 적용'
        '중 580 Windows 자동 로그인 점검'
        '상 582 바이러스 백신 프로그램 설치 및 주기적 업데이트'
        '상 584 바이러스 백신 프로그램에서 제공하는 실시간 감시 기능 활성화'
        '상 585 OS에서 제공하는 침입차단 기능 활성화'
        '상 587 화면보호기 대기 시간 설정 및 재시작 시 암호 보호 설정'
        '상 589 CD, DVD, USB 메모리 등과 같은 미디어의 자동 실행 방지 등 이동식 미디어에 대한 보안대책 수립'
        '중 591 원격 지원을 금지하도록 정책이 설정'
    )
    $counts = [ordered]@{ '양호' = 0; '취약' = 0; '수동 확인' = 0 }
    "# KISA 2026 PC v1.1 · Windows · $([DateTimeOffset]::Now.ToString('o'))"
    '# 로컬 PC · 현재 사용자 설정 한정 · 타사 제품·관리 절차 별도 확인'
    "코드`t중요도`t쪽`t항목`t판정`t근거"
    for ($i = 1; $i -le $items.Count; $i++) {
        $level, $page, $title = $items[$i-1] -split ' ', 3
        try {
            if (($i -in 1,2 -and !$accounts.Count) -or ($i -in 13,14 -and $null -eq $defender)) {
                throw 'Shared data unavailable'
            }
            $status, $detail = Get-PCResult $i
            if ($status -eq '수동 확인') {
                $reason = if ($i -in 4,5,6,17) { '승인 필요' } else { '범위 제한' }
                $detail = "$reason · $detail"
            }
        } catch {
            $status, $detail = '수동 확인', '조회 실패 · 조회 권한과 정책 형식 확인'
        }
        if (!$counts.Contains($status) -or $detail -isnot [string] -or $detail -match "[`r`n`t]") {
            throw 'Invalid report row'
        }
        $counts[$status]++
        ('PC-{0:D2}' -f $i), $level, $page, $title, $status, $detail -join "`t"
    }
    $summary = foreach ($key in $counts.Keys) { if ($counts[$key]) { "'$key': $($counts[$key])" } }
    "# {$($summary -join ', ')}"
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Get-PCReport
    } catch {
        [Console]::Error.WriteLine('점검 중단. Windows 10/11 PC, 기본 Windows PowerShell 5.1 및 조회 권한을 확인하세요.')
        exit 1
    }
}
