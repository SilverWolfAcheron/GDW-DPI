# live_run.ps1 - start main_new.exe (live capture), generate traffic, then stop it with Ctrl+C.
# usage: powershell -File live_run.ps1 -ExeArgs "-i 6 -j 1" -Seconds 3 -Tag lv1
param([string]$ExeArgs = '-i 6', [int]$Seconds = 3, [string]$Tag = 'lv')

$d   = 'C:\Users\26524\Desktop\GDW-DPI\bench'
$log = Join-Path $d "$Tag.log"
$res = Join-Path $d "$Tag.txt"
if (Test-Path $log) { Remove-Item -Force $log }

$cmdArgs = '/c', ('""{0}\main_new.exe" {1} > "{2}" 2>&1"' -f $d, $ExeArgs, $log)
$p = Start-Process -FilePath cmd.exe -ArgumentList $cmdArgs -WindowStyle Hidden -PassThru
Start-Sleep -Milliseconds 1500
$aliveBefore = -not $p.HasExited

$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    try { Invoke-WebRequest -Uri 'http://127.0.0.1:3080/' -UseBasicParsing -TimeoutSec 2 | Out-Null } catch {}
    ping -n 1 127.0.0.1 | Out-Null
    ping -n 1 192.168.3.1 | Out-Null
    try { Resolve-DnsName example.com -QuickTimeout -ErrorAction SilentlyContinue | Out-Null } catch {}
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

$lines = @()
$lines += "args=$ExeArgs"
$lines += "alive before ctrl+c: $aliveBefore"
$lines += "attached=$att gen=$gen exited=$($p.HasExited)"
if ($p.HasExited) { $lines += "exitcode=$($p.ExitCode)" }
$lines += "--- log ---"
if (Test-Path $log) { $lines += (Get-Content $log) } else { $lines += '(no log)' }
Set-Content -Path $res -Value $lines -Encoding UTF8
