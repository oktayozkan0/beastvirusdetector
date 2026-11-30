<#
.SYNOPSIS
    FLiNG trainer kiliginda dagitilan infostealer icin tarayici (v1, loader asamasi).

    Zincir: Fling-Standalone*.zip -> ACCA imzali ABRStandaloneExecutable.exe
            -> yanindaki SAHTE borlndmm.dll (DLL sideloading)

    Kontroller:
      1. Diskte borlndmm.dll: bilinen hash, imzasiz, >10 MB, 64-bit + sahte C++Builder 6 surum bilgisi
      2. borlndmm.dll ile ayni klasorde ACCA software imzali exe
      3. Bilinen dagitim/kalicilik dosya isimleri
      4. Run anahtarlari ve zamanlanmis gorevler
      4b. Defender kurcalama: exclusion'lar, policy anahtarlari, IFEO debugger,
          gercek zamanli koruma / Kurcalama Korumasi durumu
          (exclusion listesini gormek icin yonetici olarak calistirin)
      5. borlndmm.dll yuklemis calisan process'ler
      6. (yara64.exe varsa) ayni klasordeki .yar kurallariyla tarama

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Scan-FlingStealer.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Scan-FlingStealer.ps1 -Path D:\Oyunlar,E:\Indirilenler
#>
param(
    [string[]]$Path = @($env:USERPROFILE, $env:ProgramData, $env:TEMP, 'C:\Users\Public')
)

$KnownBad = @{
    '2420F89B6C802928FFADD4B5B462F3BC4DDA4B779794787D3493B3FA1F9C7A42' = 'Sahte borlndmm.dll (loader)'
}
$KnownHostSize = 3567528
$KnownHost = @{
    '2D7398C86E5A8509A8B12A0475AD181DAA1232F3E2804FD88B04EA79EF915B86' = 'ACCA ABRStandaloneExecutable.exe (sideload tasiyicisi)'
}
$NamePatterns = @(
    '^MicrosoftEdgeSecurity\.exe$',
    '^Fling-Standalone[\d\.]+\.(exe|zip)$',
    '^KB\.\d+\.\d+\.\d+\.exe$'
)
$CmdRegex = 'borlndmm|ABRStandalone|MicrosoftEdgeSecurity|Fling-Standalone|\\KB\.\d+\.\d+\.\d+\.exe'

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([string]$Level, [string]$What, [string]$Where) {
    $findings.Add([pscustomobject]@{ Seviye = $Level; Bulgu = $What; Konum = $Where })
}

function Get-FakeDllReasons([IO.FileInfo]$f) {
    $reasons = @()
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
    if (-not $sig -or $sig.Status -ne 'Valid') { $reasons += 'imzasiz' }
    if ($f.Length -gt 10MB) { $reasons += ('boyut {0:N0} MB' -f ($f.Length / 1MB)) }
    try {
        $fs = [IO.File]::OpenRead($f.FullName)
        try {
            $buf = New-Object byte[] 1024
            [void]$fs.Read($buf, 0, 1024)
        } finally { $fs.Close() }
        # PE makine tipi: e_lfanew (0x3C) + 4
        $peOff = [BitConverter]::ToInt32($buf, 0x3C)
        $is64 = $false
        if ($peOff -gt 0 -and $peOff + 6 -le $buf.Length) {
            $is64 = ([BitConverter]::ToUInt16($buf, $peOff + 4) -eq 0x8664)
        }
        # C++Builder 6 (2002) sadece 32-bit uretir; 64-bit + C++Builder 6 surum bilgisi = sahte
        $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName)
        if ($is64 -and ($vi.ProductName -match 'C\+\+Builder 6' -or $vi.OriginalFilename -ieq 'BORLNMM.DLL')) {
            $reasons += '64-bit ama C++Builder 6 surum bilgisi (sahte)'
        }
    } catch { }
    return ,$reasons
}

# --- 1-3: Dosya sistemi ---------------------------------------------------
foreach ($root in $Path) {
    if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
    Write-Host "Taraniyor: $root" -ForegroundColor Cyan

    Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $f = $_

        if ($f.Name -ieq 'borlndmm.dll') {
            $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            if ($h -and $KnownBad.ContainsKey($h)) {
                Add-Finding 'KESIN' $KnownBad[$h] $f.FullName
            } else {
                $r = Get-FakeDllReasons $f
                if ($r.Count -ge 2)     { Add-Finding 'YUKSEK' ('Supheli borlndmm.dll: ' + ($r -join ', ')) $f.FullName }
                elseif ($r.Count -eq 1) { Add-Finding 'DUSUK'  ('borlndmm.dll: ' + ($r -join ', ')) $f.FullName }
            }
            Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $s = Get-AuthenticodeSignature -LiteralPath $_.FullName -ErrorAction SilentlyContinue
                if ($s -and $s.SignerCertificate -and $s.SignerCertificate.Subject -match 'ACCA software') {
                    Add-Finding 'YUKSEK' 'ACCA imzali exe + borlndmm.dll ayni klasorde (sideload deseni)' $_.FullName
                }
            }
            return
        }

        if ($f.Extension -match '^\.(exe|zip)$') {
            foreach ($p in $NamePatterns) {
                if ($f.Name -match $p) { Add-Finding 'ORTA' "Bilinen dagitim/kalicilik ismi: $($f.Name)" $f.FullName; break }
            }
            if ($f.Length -eq $KnownHostSize) {
                $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                if ($h -and $KnownHost.ContainsKey($h)) { Add-Finding 'ORTA' $KnownHost[$h] $f.FullName }
            }
        }
    }
}

# --- 4: Kalicilik ---------------------------------------------------------
Write-Host 'Kalicilik noktalari kontrol ediliyor...' -ForegroundColor Cyan
$runKeys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($k in $runKeys) {
    $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        $v = [string]$p.Value
        if ($v -match $CmdRegex) { Add-Finding 'YUKSEK' "Run anahtari: $($p.Name) = $v" $k }
    }
}
Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $t = $_
    foreach ($a in $t.Actions) {
        $cmd = "$($a.Execute) $($a.Arguments)"
        if ($cmd -match $CmdRegex) { Add-Finding 'YUKSEK' "Zamanlanmis gorev: $cmd" ($t.TaskPath + $t.TaskName) }
    }
}

# --- 4b: Defender kurcalama -----------------------------------------------
Write-Host 'Defender durumu kontrol ediliyor...' -ForegroundColor Cyan
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Baska bir antivirus kuruluysa Defender'in kapali olmasi normaldir
$otherAv = @()
try {
    $otherAv = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
        Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' } |
        ForEach-Object { $_.displayName })
} catch { }
$offLevel = 'YUKSEK'
if ($otherAv.Count -gt 0) { $offLevel = 'BILGI' }

# Policy anahtarlari: Defender'i kapatan degerler
$policyChecks = @(
    @{ Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender';
       Names = 'DisableAntiSpyware', 'DisableAntiVirus' },
    @{ Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';
       Names = 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection',
               'DisableIOAVProtection', 'DisableScanOnRealtimeEnable' },
    @{ Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet';
       Names = 'SpynetReporting', 'SubmitSamplesConsent' }
)
foreach ($pc in $policyChecks) {
    $props = Get-ItemProperty -LiteralPath $pc.Key -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($n in $pc.Names) {
        $v = $props.$n
        if ($null -eq $v) { continue }
        # Spynet degerlerinde 0 = kapali, digerlerinde 1 = kapali
        $bad = if ($pc.Key -like '*Spynet') { [int]$v -eq 0 } else { [int]$v -eq 1 }
        if ($bad) { Add-Finding 'YUKSEK' "Defender policy ile kapatilmis: $n = $v" $pc.Key }
    }
}

# Policy uzerinden eklenmis exclusion'lar (yonetici gerektirmez)
foreach ($sub in 'Paths', 'Processes', 'Extensions') {
    $k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\$sub"
    $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        Add-Finding 'ORTA' "Policy exclusion ($sub): $($p.Name)" $k
    }
}

# IFEO: Windows Guvenligi process'lerine sahte "debugger" baglanmis mi
$ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
$ifeoTargets = 'MsMpEng.exe', 'MpCmdRun.exe', 'NisSrv.exe', 'SecHealthUI.exe', 'SecurityHealthService.exe',
               'SecurityHealthSystray.exe', 'smartscreen.exe', 'MRT.exe', 'Taskmgr.exe', 'regedit.exe'
foreach ($exe in $ifeoTargets) {
    $k = Join-Path $ifeoRoot $exe
    $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if ($props -and $props.Debugger) {
        Add-Finding 'KESIN' "IFEO debugger ile engellenmis: $exe -> $($props.Debugger)" $k
    }
}

# Canli durum
try {
    $st = Get-MpComputerStatus -ErrorAction Stop
    if (-not $st.AntivirusEnabled)          { Add-Finding $offLevel 'Defender antivirus kapali' 'Get-MpComputerStatus' }
    if (-not $st.RealTimeProtectionEnabled) { Add-Finding $offLevel 'Gercek zamanli koruma kapali' 'Get-MpComputerStatus' }
    if (-not $st.BehaviorMonitorEnabled)    { Add-Finding $offLevel 'Davranis izleme kapali' 'Get-MpComputerStatus' }
    if ($st.PSObject.Properties['IsTamperProtected'] -and -not $st.IsTamperProtected) {
        Add-Finding 'DUSUK' 'Kurcalama Korumasi (Tamper Protection) kapali - acmaniz onerilir' 'Windows Guvenligi'
    }
} catch {
    Add-Finding $offLevel ('Defender durumu okunamadi (servis kapali/bozuk olabilir): ' + $_.Exception.Message) 'Get-MpComputerStatus'
}

# Yerel exclusion'lar (yonetici gerekir)
if ($isAdmin) {
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        foreach ($x in @($mp.ExclusionPath)) {
            if (-not $x) { continue }
            # Surucu kokunun tamamini haric tutmak neredeyse her zaman zararlidir
            if ($x -match '^[A-Za-z]:\\?$') { Add-Finding 'KESIN' "Tum surucu Defender'dan haric tutulmus: $x" 'ExclusionPath' }
            elseif ($x -match '\\(AppData|Temp|ProgramData|Users\\Public)(\\|$)') { Add-Finding 'YUKSEK' "Supheli klasor exclusion'i: $x" 'ExclusionPath' }
            else { Add-Finding 'BILGI' "Klasor exclusion'i (siz eklemediyseniz inceleyin): $x" 'ExclusionPath' }
        }
        foreach ($x in @($mp.ExclusionProcess)) {
            if ($x) { Add-Finding 'ORTA' "Process exclusion'i: $x" 'ExclusionProcess' }
        }
        foreach ($x in @($mp.ExclusionExtension)) {
            if ($x -and $x -match '^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr)$') {
                Add-Finding 'YUKSEK' "Calistirilabilir uzanti haric tutulmus: $x" 'ExclusionExtension'
            }
        }
    } catch { }
} else {
    Write-Host "  (Yonetici degilsiniz: Defender exclusion listesi atlandi)" -ForegroundColor DarkGray
}

# --- 5: Calisan process'ler -----------------------------------------------
Write-Host "Calisan process'ler kontrol ediliyor..." -ForegroundColor Cyan
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $proc = $_
    try {
        foreach ($m in $proc.Modules) {
            if ($m.ModuleName -ieq 'borlndmm.dll' -and (Test-Path -LiteralPath $m.FileName)) {
                $len = (Get-Item -LiteralPath $m.FileName -Force).Length
                if ($len -gt 10MB) {
                    Add-Finding 'KESIN' ("Bellekte sahte borlndmm.dll: {0} (PID {1})" -f $proc.ProcessName, $proc.Id) $m.FileName
                }
            }
        }
    } catch { }
}

# --- 6: YARA (opsiyonel) --------------------------------------------------
$yara = Get-Command yara64.exe, yara.exe -ErrorAction SilentlyContinue | Select-Object -First 1
$rule = Join-Path $PSScriptRoot 'fling_sideload_stealer.yar'
if ($yara -and (Test-Path -LiteralPath $rule)) {
    Write-Host "YARA ile taraniyor ($($yara.Source))..." -ForegroundColor Cyan
    foreach ($root in $Path) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $out = & $yara.Source -r -w $rule $root 2>$null
        foreach ($line in $out) {
            $parts = $line -split ' ', 2
            if ($parts.Count -eq 2) { Add-Finding 'KESIN' "YARA: $($parts[0])" $parts[1] }
        }
    }
} else {
    Write-Host 'yara64.exe bulunamadi, YARA adimi atlandi.' -ForegroundColor DarkGray
}

# --- Sonuc ----------------------------------------------------------------
Write-Host ''
if ($findings.Count -eq 0) {
    Write-Host 'Temiz: bu virusle ilgili bir iz bulunamadi.' -ForegroundColor Green
    exit 0
}
$findings | Sort-Object Konum, Bulgu -Unique | Format-Table -AutoSize -Wrap
if ($findings | Where-Object { $_.Seviye -in 'KESIN', 'YUKSEK' }) {
    Write-Host 'UYARI: Enfeksiyon belirtisi bulundu!' -ForegroundColor Red
    exit 2
}
if ($findings | Where-Object { $_.Seviye -eq 'ORTA' }) {
    Write-Host 'Dikkat: incelenmesi gereken bulgular var.' -ForegroundColor Yellow
    exit 1
}
Write-Host 'Enfeksiyon izi yok; yukaridakiler sadece bilgi/oneri.' -ForegroundColor Green
exit 0
