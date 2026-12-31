param(
    [ValidateSet('Remote', 'Local')]
    [string]$Mode = 'Remote',
    [string]$HostUrl = 'https://20-10.store'
)

$ErrorActionPreference = 'Stop'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Get-AppSourceTag {
    param([string]$Type, [string]$Msg)
    $uType = $Type.ToUpperInvariant()
    $uMsg = $Msg.ToUpperInvariant()
    if ($uMsg -match 'FAKELAG' -or $uType -like 'PROD_*') {
        if ($uMsg -match '\(([^)]+)\)') {
            return "[SP:$($Matches[1])]"
        }
        return '[SP/FAKELAG]'
    }
    return '[EVEREST TECH]'
}

function Write-AlertLine {
    param([string]$Time, [string]$Type, [string]$Ip, [string]$Hwid, [string]$Msg, [bool]$Beep = $true)
    $isCrack = $Type -match 'CRACK|TAMPER|BANNED|DENY|GATE_BYPASS|FAKE|REPLAY'
    $appTag = Get-AppSourceTag -Type $Type -Msg $Msg
    $hwidTag = ''
    if ($Hwid) {
        $shortHw = $Hwid.Substring(0, [Math]::Min(16, $Hwid.Length))
        $hwidTag = " | HWID=$shortHw..."
    }
    if ($isCrack) {
        if ($Beep) { [console]::Beep(950, 280) }
        Write-Host ("[{0}] {1} [CHAN/CRACK] {2} | IP={3}{4} | {5}" -f $Time, $appTag, $Type, $Ip, $hwidTag, $Msg) -ForegroundColor Red
    } elseif ($appTag -eq '[EVEREST TECH]') {
        Write-Host ("[{0}] {1} {2} | IP={3}{4} | {5}" -f $Time, $appTag, $Type, $Ip, $hwidTag, $Msg) -ForegroundColor Cyan
    } else {
        Write-Host ("[{0}] {1} {2} | IP={3}{4} | {5}" -f $Time, $appTag, $Type, $Ip, $hwidTag, $Msg) -ForegroundColor DarkGray
    }
}

function Get-LogEntryValues {
    param($Item)
    $tp = ''
    if ($Item.type) { $tp = [string]$Item.type } elseif ($Item.action) { $tp = [string]$Item.action }
    $ms = ''
    if ($Item.message) { $ms = [string]$Item.message } elseif ($Item.details) { $ms = [string]$Item.details }
    $hw = ''
    if ($Item.hwid) { $hw = [string]$Item.hwid }
    $ip = ''
    if ($Item.ip) { $ip = [string]$Item.ip }
    $tm = ''
    if ($Item.time) { $tm = [string]$Item.time }
    return @{ Time = $tm; Type = $tp; Ip = $ip; Hwid = $hw; Msg = $ms }
}

function Clean-ApiToken {
    param([string]$Raw)
    if (-not $Raw) { return '' }
    return ($Raw -replace '[^A-Za-z0-9_\-]', '').Trim()
}

if ($Mode -eq 'Remote') {
    $base = $HostUrl.TrimEnd('/')
    $apiUrl = "$base/api_approve.php"
    $keyCachePath = Join-Path $env:LOCALAPPDATA 'phucvn_admin_monitor.dpapi'

    Write-Host "=== PHUCVN 24/7 HOST MONITOR ($base) ===" -ForegroundColor Cyan

    $apiKey = ''
    if (Test-Path $keyCachePath) {
        try {
            $enc = Get-Content $keyCachePath -Raw -Encoding UTF8
            if ($enc) {
                $secSaved = ConvertTo-SecureString ($enc.Trim())
                $ptrSaved = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secSaved)
                $apiKey = Clean-ApiToken ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($ptrSaved))
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptrSaved)
            }
        } catch {
            $apiKey = ''
        }
    }

    if (-not $apiKey) {
        try {
            $clip = Clean-ApiToken ([string](Get-Clipboard -Raw))
            if ($clip -match '^(ADM|SLK)_[0-9a-fA-F]{20,}$') {
                $apiKey = $clip
                Write-Host "Da tu dong nhan API Key tu Clipboard ($($apiKey.Substring(0, 10))...)." -ForegroundColor Green
            }
        } catch {}
    }

    if (-not $apiKey) {
        Write-Host "Cach lay API Key Admin (chi can nhap 1 lan, may se tu nho cho cac lan sau):" -ForegroundColor Yellow
        Write-Host "  1. Vao $base/admin.php -> tab 'Quan Ly Tai Khoan' -> bam 'Copy Master Key' (ADM_...)" -ForegroundColor Gray
        $rawInput = Read-Host "Dan Admin API Key (ADM_... hoac SLK_...) roi bam Enter"
        $apiKey = Clean-ApiToken $rawInput
    } else {
        Write-Host "Dang dung Admin API Key ($($apiKey.Substring(0, [Math]::Min(10, $apiKey.Length)))...) | Xoa file $keyCachePath neu muon doi key." -ForegroundColor DarkGray
    }

    if (-not $apiKey -or $apiKey.Length -lt 16) {
        Write-Host "[LOI] API Key khong hop le hoac dang trong." -ForegroundColor Red
        exit 1
    }

    $headers = @{ 'X-Api-Key' = $apiKey }
    try {
        $probe = Invoke-RestMethod -Uri $apiUrl -Method Post -Headers $headers -ContentType 'application/json; charset=utf-8' -Body (@{ action = 'live_logs'; limit = 200 } | ConvertTo-Json) -UseBasicParsing
    } catch {
        Write-Host "[LOI] Ket noi toi $apiUrl that bai: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Kiem tra xem ban da upload file serverkey/api_approve.php moi nhat len Hostinger chua, va key co dung ADM_/SLK_ quyen Admin khong." -ForegroundColor Yellow
        if (Test-Path $keyCachePath) { Remove-Item -Force $keyCachePath }
        exit 1
    }

    if (-not $probe.ok) {
        Write-Host "[LOI] Host tu choi ($($probe.code)): $($probe.error)" -ForegroundColor Red
        if (Test-Path $keyCachePath) { Remove-Item -Force $keyCachePath }
        exit 1
    }

    try {
        $secToSave = ConvertTo-SecureString $apiKey -AsPlainText -Force
        (ConvertFrom-SecureString $secToSave) | Set-Content -Path $keyCachePath -Encoding UTF8 -Force
    } catch {}

    Write-Host "Ket noi thanh cong! Server Time: $($probe.server_time) | Active Bans: $($probe.active_bans)" -ForegroundColor Green
    Write-Host "Dang loc hien thi [EVEREST TECH] + moi canh bao CRACK/DUMP/FAKE/DYLIB (an nhip PROD_AUTH_OK cua FakeLag). Ctrl+C de thoat.`n" -ForegroundColor DarkCyan

    $initialSource = $probe.everest_logs
    if (-not $initialSource) { $initialSource = $probe.logs }
    $initialList = @($initialSource) | Where-Object {
        $tp0 = if ($_.type) { [string]$_.type } else { [string]$_.action }
        ($tp0 -ne 'PROD_AUTH_OK' -and $tp0 -ne 'PROD_HEARTBEAT_OK')
    } | Select-Object -First 20
    [array]::Reverse($initialList)
    foreach ($it in $initialList) {
        $v = Get-LogEntryValues -Item $it
        Write-AlertLine -Time $v.Time -Type $v.Type -Ip $v.Ip -Hwid $v.Hwid -Msg $v.Msg -Beep $false
    }

    $lastSig = ''
    if ($probe.logs.Count -gt 0) {
        $top = $probe.logs[0]
        $lastSig = "$($top.id)|$($top.time)|$($top.type)|$($top.action)|$($top.ip)"
    }

    while ($true) {
        Start-Sleep -Seconds 5
        try {
            $res = Invoke-RestMethod -Uri $apiUrl -Method Post -Headers $headers -ContentType 'application/json; charset=utf-8' -Body (@{ action = 'live_logs'; limit = 200 } | ConvertTo-Json) -UseBasicParsing
            if (-not $res.ok -or -not $res.logs) { continue }
            $fresh = @()
            foreach ($it in $res.logs) {
                $sig = "$($it.id)|$($it.time)|$($it.type)|$($it.action)|$($it.ip)"
                if ($sig -eq $lastSig) { break }
                $fresh += $it
            }
            if ($fresh.Count -gt 0) {
                $top = $res.logs[0]
                $lastSig = "$($top.id)|$($top.type)|$($top.action)|$($top.ip)"
                [array]::Reverse($fresh)
                foreach ($it in $fresh) {
                    $v = Get-LogEntryValues -Item $it
                    if ($v.Type -eq 'PROD_AUTH_OK' -or $v.Type -eq 'PROD_HEARTBEAT_OK') { continue }
                    Write-AlertLine -Time $v.Time -Type $v.Type -Ip $v.Ip -Hwid $v.Hwid -Msg $v.Msg -Beep $true
                }
            }
        } catch {
            Write-Host "[WARN] Mat ket noi tam thoi toi host, dang thu lai..." -ForegroundColor Yellow
        }
    }
}

$root = Split-Path -Parent $PSScriptRoot
$candidates = @(
    (Join-Path $root 'phucvn_data\logs.json'),
    (Join-Path $root 'serverkey\data\logs.json')
)
$logFile = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $logFile) { $logFile = Join-Path $root 'serverkey\data\logs.json' }

Write-Host "=== PHUCVN 24/7 LOCAL MONITOR ===" -ForegroundColor Cyan
Write-Host "Dang theo doi: $logFile`n" -ForegroundColor Gray
$seenCount = 0
while ($true) {
    Start-Sleep -Seconds 3
    if (-not (Test-Path $logFile)) { continue }
    try {
        $items = @(Get-Content $logFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        if ($items.Count -lt $seenCount) { $seenCount = 0 }
        if ($items.Count -gt $seenCount) {
            $newItems = $items[$seenCount..($items.Count - 1)]
            $seenCount = $items.Count
            foreach ($item in $newItems) {
                $v = Get-LogEntryValues -Item $item
                if ($v.Type -eq 'PROD_AUTH_OK' -or $v.Type -eq 'PROD_HEARTBEAT_OK') { continue }
                Write-AlertLine -Time $v.Time -Type $v.Type -Ip $v.Ip -Hwid $v.Hwid -Msg $v.Msg -Beep $true
            }
        }
    } catch {}
}
