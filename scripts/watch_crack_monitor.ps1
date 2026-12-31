param(
    [ValidateSet('Remote', 'Local')]
    [string]$Mode = 'Remote',
    [string]$HostUrl = 'https://20-10.store'
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try { & chcp.com 65001 > $null } catch {}
[Console]::OutputEncoding = $utf8NoBom
[Console]::InputEncoding = $utf8NoBom
$OutputEncoding = $utf8NoBom

$script:UseAsciiFallback = $false
try {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class WinConsoleFontFix {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CONSOLE_FONT_INFOEX {
        public uint cbSize;
        public uint nFont;
        public short dwFontSizeX;
        public short dwFontSizeY;
        public int FontFamily;
        public int FontWeight;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string FaceName;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleOutputCP(uint wCodePageID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetCurrentConsoleFontEx(IntPtr hConsoleOutput, bool bMaximumWindow, ref CONSOLE_FONT_INFOEX lpConsoleCurrentFontEx);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetCurrentConsoleFontEx(IntPtr hConsoleOutput, bool bMaximumWindow, ref CONSOLE_FONT_INFOEX lpConsoleCurrentFontEx);

    public static bool EnsureTrueTypeConsolas() {
        SetConsoleOutputCP(65001);
        IntPtr h = GetStdHandle(-11);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;

        CONSOLE_FONT_INFOEX info = new CONSOLE_FONT_INFOEX();
        info.cbSize = (uint)Marshal.SizeOf(typeof(CONSOLE_FONT_INFOEX));
        if (!GetCurrentConsoleFontEx(h, false, ref info)) return false;

        string cur = (info.FaceName ?? "").Trim();
        if (cur.IndexOf("Consolas", StringComparison.OrdinalIgnoreCase) >= 0 ||
            cur.IndexOf("Cascadia", StringComparison.OrdinalIgnoreCase) >= 0 ||
            cur.IndexOf("Lucida", StringComparison.OrdinalIgnoreCase) >= 0) {
            return true;
        }

        info.nFont = 0;
        info.dwFontSizeX = 0;
        info.dwFontSizeY = info.dwFontSizeY > 0 ? info.dwFontSizeY : (short)16;
        info.FontFamily = 54;
        info.FontWeight = 400;
        info.FaceName = "Consolas";
        if (!SetCurrentConsoleFontEx(h, false, ref info)) return false;

        CONSOLE_FONT_INFOEX verify = new CONSOLE_FONT_INFOEX();
        verify.cbSize = (uint)Marshal.SizeOf(typeof(CONSOLE_FONT_INFOEX));
        if (!GetCurrentConsoleFontEx(h, false, ref verify)) return false;
        string nowFace = (verify.FaceName ?? "").Trim();
        return nowFace.IndexOf("Consolas", StringComparison.OrdinalIgnoreCase) >= 0 ||
               nowFace.IndexOf("Cascadia", StringComparison.OrdinalIgnoreCase) >= 0 ||
               nowFace.IndexOf("Lucida", StringComparison.OrdinalIgnoreCase) >= 0;
    }
}
"@ -ErrorAction Stop
    if (-not [WinConsoleFontFix]::EnsureTrueTypeConsolas()) {
        $script:UseAsciiFallback = $true
    }
} catch {
    $script:UseAsciiFallback = $false
}

function Format-DisplayVietnamese {
    param([string]$Text)
    if (-not $Text -or -not $script:UseAsciiFallback) { return $Text }
    $norm = $Text.Replace([char]0x0110, 'D').Replace([char]0x0111, 'd').Normalize([System.Text.NormalizationForm]::FormD)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $norm.ToCharArray()) {
        if ([System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch) -ne [System.Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$sb.Append($ch)
        }
    }
    return $sb.ToString().Normalize([System.Text.NormalizationForm]::FormC)
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$script:AppleModelMap = @{
    'iPhone10,1' = 'iPhone 8'; 'iPhone10,4' = 'iPhone 8'
    'iPhone10,2' = 'iPhone 8 Plus'; 'iPhone10,5' = 'iPhone 8 Plus'
    'iPhone10,3' = 'iPhone X'; 'iPhone10,6' = 'iPhone X'
    'iPhone11,2' = 'iPhone XS'; 'iPhone11,4' = 'iPhone XS Max'; 'iPhone11,6' = 'iPhone XS Max'; 'iPhone11,8' = 'iPhone XR'
    'iPhone12,1' = 'iPhone 11'; 'iPhone12,3' = 'iPhone 11 Pro'; 'iPhone12,5' = 'iPhone 11 Pro Max'; 'iPhone12,8' = 'iPhone SE 2'
    'iPhone13,1' = 'iPhone 12 mini'; 'iPhone13,2' = 'iPhone 12'; 'iPhone13,3' = 'iPhone 12 Pro'; 'iPhone13,4' = 'iPhone 12 Pro Max'
    'iPhone14,2' = 'iPhone 13 Pro'; 'iPhone14,3' = 'iPhone 13 Pro Max'; 'iPhone14,4' = 'iPhone 13 mini'; 'iPhone14,5' = 'iPhone 13'; 'iPhone14,6' = 'iPhone SE 3'
    'iPhone14,7' = 'iPhone 14'; 'iPhone14,8' = 'iPhone 14 Plus'; 'iPhone15,2' = 'iPhone 14 Pro'; 'iPhone15,3' = 'iPhone 14 Pro Max'
    'iPhone15,4' = 'iPhone 15'; 'iPhone15,5' = 'iPhone 15 Plus'; 'iPhone16,1' = 'iPhone 15 Pro'; 'iPhone16,2' = 'iPhone 15 Pro Max'
    'iPhone17,1' = 'iPhone 16 Pro'; 'iPhone17,2' = 'iPhone 16 Pro Max'; 'iPhone17,3' = 'iPhone 16'; 'iPhone17,4' = 'iPhone 16 Plus'; 'iPhone17,5' = 'iPhone 16e'
}

function Format-DeviceSummary {
    param([string]$Model, [string]$Ios)
    $parts = @()
    if ($Model) {
        $friendly = $script:AppleModelMap[$Model]
        if ($friendly) {
            $parts += "$friendly ($Model)"
        } else {
            $parts += $Model
        }
    }
    if ($Ios) {
        $parts += "iOS $Ios"
    }
    return ($parts -join ' - ')
}

function Invoke-Utf8JsonPost {
    param(
        [string]$Uri,
        [hashtable]$Headers,
        [hashtable]$BodyObj
    )
    $jsonBody = $BodyObj | ConvertTo-Json -Compress
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($jsonBody)
    $wc = New-Object System.Net.WebClient
    try {
        $wc.Encoding = [System.Text.Encoding]::UTF8
        $wc.Headers['Content-Type'] = 'application/json; charset=utf-8'
        $wc.Headers['Accept'] = 'application/json'
        if ($Headers) {
            foreach ($k in $Headers.Keys) {
                $wc.Headers[$k] = [string]$Headers[$k]
            }
        }
        $respBytes = $wc.UploadData($Uri, 'POST', $bodyBytes)
        $utf8Text = [System.Text.Encoding]::UTF8.GetString($respBytes)
        return ($utf8Text | ConvertFrom-Json)
    } finally {
        $wc.Dispose()
    }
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
    param([hashtable]$Entry, [bool]$Beep = $true)
    $Time = [string]$Entry.Time
    $Type = [string]$Entry.Type
    $Ip   = [string]$Entry.Ip
    $Hwid = [string]$Entry.Hwid
    $Key  = Format-DisplayVietnamese ([string]$Entry.Key)
    $Dev  = Format-DisplayVietnamese (Format-DeviceSummary -Model ([string]$Entry.Model) -Ios ([string]$Entry.Ios))
    $Msg  = Format-DisplayVietnamese ([string]$Entry.Msg)

    $uType = $Type.ToUpperInvariant()
    $crackTypes = @('CRACK_DETECTED', 'TAMPER_DETECTED', 'DEVICE_AUTO_BANNED', 'KEY_AUTO_BANNED', 'HASH_DENY', 'UNRECOGNIZED_BUILD')
    $isCrack = ($crackTypes -contains $uType)
    $isBypass = ($uType -eq 'SECURITY_BYPASS_APPROVED')
    $isWarn = (-not $isCrack) -and (-not $isBypass) -and ($uType -match 'DENY|FAIL|MISMATCH|EXPIRED|REVOKED|LIMIT|BLOCK|SHARE|REPLAY|GATE_BYPASS|RATE_LIMIT')
    $appTag = Get-AppSourceTag -Type $Type -Msg $Msg

    $meta = @()
    if ($Key)  { $meta += "Key=$Key" }
    if ($Dev)  { $meta += "May=$Dev" }
    if ($Ip)   { $meta += "IP=$Ip" }
    if ($Hwid) { $meta += "HWID=$Hwid" }
    $metaStr = $meta -join ' | '

    if ($isCrack) {
        if ($Beep) { [console]::Beep(950, 280) }
        Write-Host ("[{0}] {1} [APP-CRACK/BAN] {2} | {3} | {4}" -f $Time, $appTag, $Type, $metaStr, $Msg) -ForegroundColor Red
    } elseif ($isBypass) {
        Write-Host ("[{0}] {1} [BYPASS OK] {2} | {3} | {4}" -f $Time, $appTag, $Type, $metaStr, $Msg) -ForegroundColor DarkCyan
    } elseif ($isWarn) {
        Write-Host ("[{0}] {1} [WARN] {2} | {3} | {4}" -f $Time, $appTag, $Type, $metaStr, $Msg) -ForegroundColor Yellow
    } elseif ($appTag -eq '[EVEREST TECH]') {
        Write-Host ("[{0}] {1} {2} | {3} | {4}" -f $Time, $appTag, $Type, $metaStr, $Msg) -ForegroundColor Cyan
    } else {
        Write-Host ("[{0}] {1} {2} | {3} | {4}" -f $Time, $appTag, $Type, $metaStr, $Msg) -ForegroundColor DarkGray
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

    $ky = ''
    if ($Item.full_key) { $ky = [string]$Item.full_key }
    elseif ($Item.username) { $ky = [string]$Item.username }
    elseif ($Item.key) { $ky = [string]$Item.key }

    $md = ''
    if ($Item.device_model) { $md = [string]$Item.device_model }
    elseif ($ms -match '\bmodel=([^\s|]+)') { $md = $Matches[1] }

    $ios = ''
    if ($Item.ios_version) { $ios = [string]$Item.ios_version }
    elseif ($ms -match '\bios=([^\s|]+)') { $ios = $Matches[1] }

    return @{ Time = $tm; Type = $tp; Ip = $ip; Hwid = $hw; Key = $ky; Model = $md; Ios = $ios; Msg = $ms }
}

function Wait-MonitorIntervalOrF12 {
    param([int]$Seconds = 5)
    $steps = [Math]::Max(1, $Seconds * 10)
    for ($i = 0; $i -lt $steps; $i++) {
        Start-Sleep -Milliseconds 100
        try {
            if (-not [Console]::IsInputRedirected) {
                while ([Console]::KeyAvailable) {
                    $k = [Console]::ReadKey($true)
                    if ($k.Key -eq [System.ConsoleKey]::F12) {
                        Write-Host "`n[F12] Da tat giam sat." -ForegroundColor Yellow
                        return $true
                    }
                }
            }
        } catch {}
    }
    return $false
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
        $probe = Invoke-Utf8JsonPost -Uri $apiUrl -Headers $headers -BodyObj @{ action = 'live_logs'; limit = 200 }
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

    try { [Console]::TreatControlCAsInput = $true } catch {}
    Write-Host "Ket noi thanh cong! Server Time: $($probe.server_time) | Active Bans: $($probe.active_bans)" -ForegroundColor Green
    Write-Host "Hien thi: Key + Thiet bi iOS + Full HWID + IP | Nhan F12 de tat - Ctrl+C de sao chep an toan.`n" -ForegroundColor DarkCyan

    $seenIds = New-Object 'System.Collections.Generic.HashSet[string]'
    $getLogSig = {
        param($it)
        return "$($it.id)|$($it.ts)|$($it.time)|$($it.type)|$($it.action)|$($it.ip)"
    }
    $sortNewestFirst = {
        param($arr)
        return @($arr | Sort-Object -Property @{ Expression = { if ($_.ts) { [int64]$_.ts } else { 0 } }; Descending = $true }, @{ Expression = { [string]$_.time }; Descending = $true })
    }

    foreach ($it in @($probe.logs)) {
        [void]$seenIds.Add((& $getLogSig $it))
    }

    $initialSource = $probe.everest_logs
    if (-not $initialSource) { $initialSource = $probe.logs }
    foreach ($it in @($initialSource)) {
        [void]$seenIds.Add((& $getLogSig $it))
    }

    $sortedInitial = & $sortNewestFirst (@($initialSource) | Where-Object {
        $tp0 = if ($_.type) { [string]$_.type } else { [string]$_.action }
        ($tp0 -ne 'PROD_AUTH_OK' -and $tp0 -ne 'PROD_HEARTBEAT_OK')
    })
    $initialList = @($sortedInitial | Select-Object -First 15)
    [array]::Reverse($initialList)
    foreach ($it in $initialList) {
        $v = Get-LogEntryValues -Item $it
        Write-AlertLine -Entry $v -Beep $false
    }
    Write-Host "---------------- HET LICH SU CU | DANG CHO SU KIEN MOI TU $($probe.server_time) ----------------" -ForegroundColor DarkGreen

    while ($true) {
        if (Wait-MonitorIntervalOrF12 -Seconds 5) { exit 0 }
        try {
            $res = Invoke-Utf8JsonPost -Uri $apiUrl -Headers $headers -BodyObj @{ action = 'live_logs'; limit = 200 }
            if (-not $res.ok) { continue }
            $combined = @()
            if ($res.everest_logs) { $combined += @($res.everest_logs) }
            if ($res.logs) { $combined += @($res.logs) }
            $fresh = @()
            foreach ($it in $combined) {
                $sig = & $getLogSig $it
                if ($seenIds.Add($sig)) {
                    $fresh += $it
                }
            }
            if ($fresh.Count -gt 0) {
                $freshOrdered = @($fresh | Sort-Object -Property @{ Expression = { if ($_.ts) { [int64]$_.ts } else { 0 } }; Descending = $false }, @{ Expression = { [string]$_.time }; Descending = $false })
                foreach ($it in $freshOrdered) {
                    $v = Get-LogEntryValues -Item $it
                    if ($v.Type -eq 'PROD_AUTH_OK' -or $v.Type -eq 'PROD_HEARTBEAT_OK') { continue }
                    Write-AlertLine -Entry $v -Beep $true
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

try { [Console]::TreatControlCAsInput = $true } catch {}
Write-Host "=== PHUCVN 24/7 LOCAL MONITOR === (Nhan F12 de tat - Ctrl+C de sao chep an toan)" -ForegroundColor Cyan
Write-Host "Dang theo doi: $logFile`n" -ForegroundColor Gray
$seenCount = 0
while ($true) {
    if (Wait-MonitorIntervalOrF12 -Seconds 3) { exit 0 }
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
                Write-AlertLine -Entry $v -Beep $true
            }
        }
    } catch {}
}
