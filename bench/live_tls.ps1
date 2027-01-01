# live_tls.ps1 - start the DPI exe for live capture, generate HTTP/HTTPS traffic, then stop it with Ctrl+C.
# usage: powershell -File live_tls.ps1 -ExeArgs "-i 5 -j 1" -Seconds 6 -Tag tlsA -TlsTraffic
# NOTE: keep ASCII-only (Windows PowerShell 5.1 reads .ps1 as ANSI).
param(
    [string]$Exe = 'C:\Users\26524\Desktop\GDW-DPI\out\tls\main.exe',
    [string]$ExeArgs = '-i 6',
    [string]$Filter = '',
    [int]$Seconds = 5,
    [string]$Tag = 'tls_live',
    [string]$Dir = '',
    [switch]$TlsTraffic
)

$d = $Dir
if ($d -eq '') { $d = Join-Path (Split-Path -Parent $Exe) '.' }
if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$log = Join-Path $d "$Tag.log"
if (Test-Path $log) { Remove-Item -Force $log }

$full = $ExeArgs
if ($Filter -ne '') { $full = '{0} -f "{1}"' -f $ExeArgs, $Filter }   # quote the BPF filter here, not on the command line
$cmdArgs = '/c', ('""{0}" {1} > "{2}" 2>&1"' -f $Exe, $full, $log)
$p = Start-Process -FilePath cmd.exe -ArgumentList $cmdArgs -WindowStyle Hidden -PassThru
Start-Sleep -Milliseconds 1500
$aliveBefore = -not $p.HasExited

$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    try { Invoke-WebRequest -Uri 'http://127.0.0.1:3080/' -UseBasicParsing -TimeoutSec 2 | Out-Null } catch {}
    ping -n 1 127.0.0.1 | Out-Null
    if ($TlsTraffic) {
        # bounded HTTPS requests: full TLS handshake with SNI/ALPN, each capped by -TimeoutSec
        foreach ($u in @('https://www.cloudflare.com/', 'https://example.com/')) {
            try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 4 | Out-Null } catch {}
        }
    }
}

Add-Type -Namespace W -Name K -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool FreeConsole();
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool AttachConsole(uint pid);
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr h, bool add);
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool GenerateConsoleCtrlEvent(uint e, uint pg);
'@

[W.K]::FreeConsole() | Out-Null
$att = [W.K]::AttachConsole([uint32]$p.Id)
[W.K]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) | Out-Null
$gen = [W.K]::GenerateConsoleCtrlEvent(0, 0)
Start-Sleep -Milliseconds 2500
$p.Refresh()

$res = Join-Path $d "$Tag.txt"
$out = @()
$out += "===== $Tag  args=$full"
$out += "alive before ctrl+c: $aliveBefore   attached=$att gen=$gen exited=$($p.HasExited)"
if ($p.HasExited) { $out += "exitcode=$($p.ExitCode)" }
$out += "--- log ---"
if (Test-Path $log) { $out += (Get-Content $log -Encoding UTF8) } else { $out += '(no log)' }
# stdout is detached from the console above (FreeConsole), so persist to a file instead of Write-Host
Set-Content -Path $res -Value $out -Encoding UTF8
