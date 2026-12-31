# Offline fixtures only. Do not inspect the runner's security settings.
. "$PSScriptRoot\..\pc\windows\kisa_windows.ps1"

function Assert-Equal($Actual, $Expected, $Label) {
    if ($Actual -cne $Expected) { throw "Failed: $Label" }
}

$os = @{ProductType=1; Version='10.0.19045'}
$filesystems = @('NTFS', 'NTFS')
$defense = @{AntivirusEnabled=$true; RealTimeProtectionEnabled=$true; AntivirusSignatureAge=[uint32]0}
$accounts = 'Maximum password age (days): 90', 'Minimum password length: 8'
$fake = "PrivateUser`tC:\PrivateFile`nPrivateHost"
$policy = @{SecurityLevel=0; AutoShareWks=0; fAllowUnsolicited=0; fAllowToGetHelp=0}
$policy.ClearCachedImagesAndFilesOnExit = 1
$policy.NoDriveTypeAutoRun = 255
$desktop = @{ScreenSaveActive='1'; ScreenSaverIsSecure='1'; ScreenSaveTimeOut='600'; 'SCRNSAVE.EXE'="$fake.scr"}
$shares = @()
$localUsers = @(@{PasswordExpires=$true})
$profiles = @()
$firewallStatus = 'Running'
$denied = $false
$sharedDenied = $false
$deniedKey = ''

function Get-CimInstance($ClassName, $Property, $Filter, $Namespace) {
    if ($ClassName -ne 'Win32_OperatingSystem') { $script:collected = $true }
    switch ($ClassName) {
        Win32_OperatingSystem { [pscustomobject]$os }
        Win32_UserAccount {
            if ($Filter -ne 'LocalAccount=True AND Disabled=False') { throw 'Expected enabled local accounts' }
            $localUsers
        }
        Win32_Volume {
            Assert-Equal $Filter 'DriveType=3' 'fixed volumes'
            foreach ($fs in $filesystems) { [pscustomobject]@{FileSystem=$fs; Name=$fake} }
        }
        Win32_Share {
            Assert-Equal $Filter 'Type=0 OR Type=2147483648' 'disk shares including administrative shares'
            $shares
        }
        Win32_Service {
            if ($denied) { throw $fake }
            [pscustomobject]@{State='Running'; Name=$fake}
        }
        Win32_QuickFixEngineering { [pscustomobject]@{HotFixID=$fake} }
        MSFT_MpComputerStatus { if ($sharedDenied) { throw $fake }; [pscustomobject]$defense }
        default { throw "Unexpected class" }
    }
}
function Read-Setting($Hive, $Path, $Name, $Kind, [switch]$RequireKey) {
    if ($denied -or $Name -eq $deniedKey) { throw $fake }
    if ($Name -eq 'AutoAdminLogon') {
        Assert-Equal $Path 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Winlogon key'
        Assert-Equal $Kind 'String' 'AutoAdminLogon type'
        Assert-Equal $RequireKey.IsPresent $true 'require Winlogon key'
    }
    if ($Path -eq 'Control Panel\Desktop') { return $desktop[$Name] }
    $script:policy[$Name]
}
function Read-AccountPolicy {
    $script:collected = $true
    if ($sharedDenied) { throw $fake }
    $accounts
}
function Get-NetFirewallProfile($PolicyStore) {
    Assert-Equal $PolicyStore 'ActiveStore' 'effective firewall profiles'
    $profiles
}
function Get-Service($Name) {
    Assert-Equal $Name 'MpsSvc' 'firewall service'
    @{Status=$firewallStatus}
}

function Assert-Result($Number, $Expected) {
    $result = Get-PCResult $Number
    Assert-Equal $result[0] $Expected "PC-$Number"
}
function Assert-Rejected {
    $script:collected = $false
    $rejected = $false
    try { $null = Get-PCBuild } catch { $rejected = $true }
    Assert-Equal $rejected $true 'platform rejected'

    # Record output as it arrives, even if the pipeline later throws.
    $emitted = $false
    $reason = ''
    try { Get-PCReport | ForEach-Object { $emitted = $true } }
    catch { $reason = $_.Exception.Message }
    Assert-Equal $reason 'Windows 10/11 PC only' 'report rejected'
    Assert-Equal $script:collected $false 'no collection before rejection'
    Assert-Equal $emitted $false 'no partial report'
}

Assert-Equal (Get-PCBuild) 19045 'Windows 10'
$os.ProductType = 3
Assert-Rejected
$os.ProductType = 1
$os.Version = '6.3.9600'
Assert-Rejected
$os.Version = '10.0.22631'
Assert-Equal (Get-PCBuild) 22631 'Windows 11'

$report = @(Get-PCReport)
Assert-Equal $report.Count 22 'line count'
Assert-Equal ($report[0] -like '# KISA 2026 PC *') $true 'version'
Assert-Equal ($report[1] -like '# *') $true 'scope'
Assert-Equal $report[2] "코드`t중요도`t쪽`t항목`t판정`t근거" 'columns'
$pages = 555,557,559,561,566,570,571,573,575,577,579,580,582,584,585,587,589,591
$levels = '상상중상상상중중하상상중상상상상상중'
$ok = 1,3,4,7,12,14,16,18
$evidence = @{
    2 = '최소 길이 8자'
    5 = '예시 서비스 4종 중 1개 실행'
    9 = 'Edge 종료 시 캐시 삭제 정책 설정'
    10 = '조회된 핫픽스 1건'
    11 = 'Windows 빌드 22631'
    13 = 'Defender 서명 경과 0일'
    17 = '모든 드라이브 자동 실행 차단 정책 설정'
}
for ($i = 1; $i -le 18; $i++) {
    $fields = $report[$i+2] -split "`t"
    Assert-Equal $fields.Count 6 'field count'
    Assert-Equal $fields[0] ('PC-{0:D2}' -f $i) 'code order'
    Assert-Equal $fields[1] $levels[$i-1] 'level'
    Assert-Equal $fields[2] $pages[$i-1] 'page'
    $expected = if ($i -in $ok) { '양호' } else { '수동 확인' }
    Assert-Equal $fields[4] $expected $fields[0]
    Assert-Equal ([bool]($fields[3] -and $fields[5])) $true 'title and evidence'
    if ($evidence.ContainsKey($i)) {
        Assert-Equal ($fields[5].Contains($evidence[$i])) $true "$($fields[0]) evidence"
    }
}
Assert-Equal $report[-1] "# {'양호': 8, '수동 확인': 10}" 'totals'
Assert-Equal (($report -join '') -match 'Private') $false 'sensitive output'

Assert-Equal (($report[8] -split "`t")[5] -like '승인 필요 · *') $true 'PC-06 approval'
Assert-Equal (($report[10] -split "`t")[5] -like '범위 제한 · *') $true 'PC-08 scope'
$sharedDenied = $true
$partial = @(Get-PCReport)
foreach ($number in 1,2,13,14) {
    $fields = $partial[$number + 2] -split "`t"
    Assert-Equal $fields[4] '수동 확인' 'shared failure verdict'
    Assert-Equal ($fields[5] -like '조회 실패 · *') $true 'shared failure reason'
}
Assert-Equal (($partial -join '') -match 'Private') $false 'shared failure privacy'
$sharedDenied = $false

$localUsers += @{PasswordExpires=$false; Name=$fake}
Assert-Result 1 '수동 확인'
$localUsers = @(@{PasswordExpires=$null})
Assert-Result 1 '수동 확인'
$localUsers = @()
Assert-Result 1 '수동 확인'
$accounts = '최대 암호 사용 기간(일): 91', '최소 암호 길이: 7'
Assert-Result 1 '취약'
Assert-Result 2 '취약'
$mixed = @(Get-PCReport)
Assert-Equal $mixed[-1] "# {'양호': 7, '취약': 2, '수동 확인': 9}" 'mixed totals'
$accounts = 'Maximum password age (days): Unlimited'
Assert-Result 1 '취약'
$accounts = $fake
Assert-Result 1 '수동 확인'
$policy.SecurityLevel = 1
Assert-Result 3 '취약'
$shares = @($fake)
Assert-Result 4 '수동 확인'
$filesystems = @('FAT32')
Assert-Result 7 '취약'
$filesystems += 'NTFS'
Assert-Result 7 '수동 확인'
$filesystems = @()
Assert-Result 7 '수동 확인'
$policy.AutoAdminLogon = '1'
Assert-Result 12 '취약'
$policy.AutoAdminLogon = '0'
Assert-Result 12 '양호'
$policy.AutoAdminLogon = $fake
Assert-Result 12 '수동 확인'
$profiles = @(@{Name='Domain'; Enabled='True'}, @{Name='Private'; Enabled='True'}, @{Name='Public'; Enabled='True'})
Assert-Result 15 '양호'
$firewallStatus = 'Stopped'
Assert-Result 15 '수동 확인'
$firewallStatus = 'Running'
$profiles[0].Enabled = 'False'
Assert-Result 15 '수동 확인'
$profiles[0].Enabled = 'NotConfigured'
Assert-Result 15 '수동 확인'
$desktop.ScreenSaveTimeOut = '601'
Assert-Result 16 '취약'
$policy.ScreenSaveTimeOut = '60'
Assert-Result 16 '양호'
$policy.ScreenSaverIsSecure = '0'
Assert-Result 16 '취약'
$policy.ScreenSaverIsSecure = $null
$policy.ScreenSaveTimeOut = $fake
Assert-Result 16 '수동 확인'
$policy.fAllowUnsolicited = 1
Assert-Result 18 '취약'
$policy.fAllowUnsolicited = $null
Assert-Result 18 '수동 확인'

foreach ($key in 'fAllowUnsolicited', 'fAllowToGetHelp', 'ScreenSaveActive', 'ScreenSaveTimeOut') {
    $policy.fAllowUnsolicited = $policy.fAllowToGetHelp = 1
    $policy.ScreenSaverIsSecure = '0'
    $deniedKey = $key
    $number = if ($key -like 'Screen*') { 16 } else { 18 }
    $partial = @(Get-PCReport)
    $fields = $partial[$number + 2] -split "`t"
    Assert-Equal $fields[4] '취약' 'partial failure preserves violation'
    Assert-Equal ($fields[5] -like '조회 실패 · *') $true 'partial failure reason'
    Assert-Equal (($partial -join '') -match 'Private') $false 'partial failure privacy'
}
$deniedKey = ''
$defense.RealTimeProtectionEnabled = $false
$denied = $true
$report = @(Get-PCReport)
Assert-Equal $report[-1] "# {'수동 확인': 18}" 'missing evidence and access denied'
Assert-Equal (($report[7] -split "`t")[5] -like '조회 실패 · *') $true 'PC-05 service query denied'
Assert-Equal (($report -join '') -match 'Private') $false 'exception privacy'
'Windows PC fixtures passed'
