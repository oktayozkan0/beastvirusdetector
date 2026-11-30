<#
.SYNOPSIS
    Enfekte sistemde kalicilik mekanizmasini ve IOC'leri toplar. SALT OKUNUR: hicbir seyi degistirmez.

    Toplananlar:
      - Supheli process'ler: komut satiri, baslama zamani, parent process
      - Bu process'lerin ag baglantilari ve DNS cache (C2 adayi alan adlari)
      - Zamanlanmis gorevler (gizli/SD'si silinmis olanlar dahil), servisler, WMI abonelikleri
      - Run/RunOnce/Policies, Winlogon, IFEO, Startup klasorleri (.lnk hedefleriyle)
      - Defender durumu ve exclusion'lar
      - Enfeksiyon zamanindan sonra olusturulan dosyalar

    Yonetici olarak calistirin. Cikti ekrana ve C:\Users\Public\fling_forensics.txt dosyasina yazilir.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Collect-FlingForensics.ps1
#>
param(
    [string]$Out = (Join-Path $env:PUBLIC 'fling_forensics.txt'),
    [int]$MaxFiles = 60
)

$ErrorActionPreference = 'SilentlyContinue'
$rx = 'EdgeUpdate|borlndmm|MicrosoftEdgeSecurity|Fling-Standalone|ABRStandalone'
$lines = New-Object System.Collections.Generic.List[string]
function Write-Line([string]$s) { $lines.Add($s); Write-Host $s }
function Write-Section([string]$s) { Write-Line ''; Write-Line "=== $s ===" }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Line "Tarih: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Yonetici: $isAdmin"
if (-not $isAdmin) { Write-Line 'UYARI: Yonetici degilsiniz; gorev dosyalari ve exclusion listesi eksik kalabilir.' }

# --- Process'ler ----------------------------------------------------------
Write-Section 'Supheli process''ler'
$procs = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -match $rx -or $_.CommandLine -match $rx })
foreach ($p in $procs) {
    $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)"
    $pname = if ($parent) { $parent.Name } else { '(sonlanmis)' }
    Write-Line ("PID {0} | basladi {1:yyyy-MM-dd HH:mm:ss} | parent {2} {3}" -f $p.ProcessId, $p.CreationDate, $p.ParentProcessId, $pname)
    Write-Line ("   cmd: {0}" -f $p.CommandLine)
}
if ($procs.Count -eq 0) { Write-Line '(yok)' }

# Enfeksiyon zamani: en erken supheli process ya da EdgeUpdate klasoru
$times = @()
$times += $procs | ForEach-Object { $_.CreationDate }
$edge = Get-Item -LiteralPath 'C:\ProgramData\EdgeUpdate' -Force
if ($edge) { $times += $edge.CreationTime }
$t0 = ($times | Where-Object { $_ } | Sort-Object | Select-Object -First 1)
if ($t0) { Write-Line "Tahmini enfeksiyon zamani: $($t0.ToString('yyyy-MM-dd HH:mm:ss'))" }

# --- Ag -------------------------------------------------------------------
Write-Section 'Supheli process''lerin TCP baglantilari'
foreach ($p in $procs) {
    Get-NetTCPConnection -OwningProcess $p.ProcessId | ForEach-Object {
        Write-Line ("PID {0}: {1}:{2} -> {3}:{4} [{5}]" -f $p.ProcessId, $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.State)
    }
}

Write-Section 'DNS cache (Microsoft/Windows alan adlari elendi)'
$noise = '(^|\.)(microsoft|windows|windowsupdate|msn|live|bing|office|office365|msftconnecttest|msedge|azureedge|akamai\w*|digicert|virtualbox|oracle|github|githubusercontent|gstatic|google|googleapis)\.(com|net|org)$|\.local$|^localhost$|in-addr\.arpa$'
$dns = Get-DnsClientCache | Select-Object -ExpandProperty Entry -Unique | Sort-Object
$dns | Where-Object { $_ -notmatch $noise } | ForEach-Object { Write-Line $_ }
Write-Line ("(toplam {0} kayit, {1} tanesi elendi)" -f @($dns).Count, @($dns | Where-Object { $_ -match $noise }).Count)

# --- Zamanlanmis gorevler -------------------------------------------------
Write-Section 'Zamanlanmis gorevler'
Get-ScheduledTask | ForEach-Object {
    $t = $_
    foreach ($a in $t.Actions) {
        $c = "$($a.Execute) $($a.Arguments) $($a.ClassId)"
        if ($c -match $rx) { Write-Line ("Eslesen gorev: {0}{1} -> {2}" -f $t.TaskPath, $t.TaskName, $c.Trim()) }
    }
}
# SD degeri silinmis gorevler Get-ScheduledTask/schtasks'ta gorunmez
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse | ForEach-Object {
    if ($_.GetValue('Id') -and -not $_.GetValue('SD')) { Write-Line "GIZLI gorev (SD yok): $($_.Name)" }
}
Get-ChildItem 'C:\Windows\System32\Tasks' -Recurse -File -Force | ForEach-Object {
    $f = $_
    if (Select-String -LiteralPath $f.FullName -Pattern $rx -Quiet) { Write-Line "Gorev dosyasi eslesti: $($f.FullName)" }
    elseif ($t0 -and $f.CreationTime -ge $t0.AddMinutes(-2)) { Write-Line ("Enfeksiyondan sonra olusan gorev: {0} ({1:HH:mm:ss})" -f $f.FullName, $f.CreationTime) }
}

# --- Servisler ------------------------------------------------------------
Write-Section 'Servisler'
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match $rx -or $_.PathName -match '\\ProgramData\\|\\AppData\\|\\Temp\\|\\Users\\Public\\' } |
    ForEach-Object { Write-Line ("{0} [{1}/{2}] -> {3}" -f $_.Name, $_.StartMode, $_.State, $_.PathName) }

# --- Kayit defteri --------------------------------------------------------
Write-Section 'Run / RunOnce / Policies / Winlogon'
$keys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($k in $keys) {
    $props = Get-ItemProperty -LiteralPath $k
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        Write-Line ("{0} | {1} = {2}" -f $k, $p.Name, $p.Value)
    }
}
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Write-Line "Winlogon Shell = $($wl.Shell)"
Write-Line "Winlogon Userinit = $($wl.Userinit)"

Write-Section 'IFEO debugger kayitlari'
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
    $d = $_.GetValue('Debugger')
    if ($d) { Write-Line ("{0} -> {1}" -f $_.PSChildName, $d) }
}

Write-Section 'Startup klasorleri'
$sh = New-Object -ComObject WScript.Shell
foreach ($dir in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
    Get-ChildItem -LiteralPath $dir -Force | ForEach-Object {
        $target = ''
        if ($_.Extension -eq '.lnk') { $l = $sh.CreateShortcut($_.FullName); $target = " -> $($l.TargetPath) $($l.Arguments)" }
        Write-Line ("{0}{1}" -f $_.FullName, $target)
    }
}

Write-Section 'WMI abonelikleri'
foreach ($cls in '__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding') {
    Get-CimInstance -Namespace root\subscription -ClassName $cls | ForEach-Object {
        $desc = if ($_.CommandLineTemplate) { $_.CommandLineTemplate } elseif ($_.Query) { $_.Query } else { "$($_.Filter) -> $($_.Consumer)" }
        Write-Line ("{0}: {1} | {2}" -f $cls, $_.Name, $desc)
    }
}

# --- Defender -------------------------------------------------------------
Write-Section 'Defender'
$st = Get-MpComputerStatus
if ($st) {
    Write-Line ("AV={0} RealTime={1} Behavior={2} Tamper={3}" -f $st.AntivirusEnabled, $st.RealTimeProtectionEnabled, $st.BehaviorMonitorEnabled, $st.IsTamperProtected)
} else { Write-Line 'Get-MpComputerStatus calismadi (Defender servisi kapali/bozuk olabilir)' }
$mp = Get-MpPreference
if ($mp) {
    Write-Line ("ExclusionPath: {0}" -f ($mp.ExclusionPath -join '; '))
    Write-Line ("ExclusionProcess: {0}" -f ($mp.ExclusionProcess -join '; '))
    Write-Line ("ExclusionExtension: {0}" -f ($mp.ExclusionExtension -join '; '))
}
Get-ChildItem 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Recurse | ForEach-Object {
    $key = $_
    foreach ($n in $key.GetValueNames()) { Write-Line ("Policy {0} | {1} = {2}" -f $key.Name, $n, $key.GetValue($n)) }
}

# --- Yeni dosyalar --------------------------------------------------------
Write-Section "Enfeksiyondan sonra olusan dosyalar (ilk $MaxFiles)"
if ($t0) {
    $since = $t0.AddMinutes(-2)
    $roots = @($env:ProgramData, $env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, $env:PUBLIC, (Join-Path $env:USERPROFILE 'Desktop'))
    $skip = '\\Microsoft\\Windows\\|\\Microsoft\\Edge\\|\\Packages\\|\\Windows Defender\\|\\INetCache\\|\\WebCache\\|fling_forensics'
    $new = foreach ($r in $roots) {
        Get-ChildItem -LiteralPath $r -Recurse -File -Force | Where-Object { $_.CreationTime -ge $since -and $_.FullName -notmatch $skip }
    }
    $new | Sort-Object CreationTime | Select-Object -First $MaxFiles | ForEach-Object {
        Write-Line ("{0:HH:mm:ss} {1,10:N0} {2}" -f $_.CreationTime, $_.Length, $_.FullName)
    }
    Write-Line ("(toplam {0} dosya)" -f @($new).Count)
} else { Write-Line 'Enfeksiyon zamani bulunamadi, atlandi.' }

$lines | Out-File -FilePath $Out -Encoding utf8
Write-Host ''
Write-Host "Kaydedildi: $Out" -ForegroundColor Green
