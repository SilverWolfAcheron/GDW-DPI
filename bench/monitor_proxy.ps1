<#
  monitor_proxy.ps1 - monitor the egress traffic that local proxy ports (default 1080/1081)
  carry on the loopback device, and summarize it with the GDW-DPI engine.

  Why loopback: a local HTTP/SOCKS proxy is reached over 127.0.0.1, so every client
  session passes through the loopback adapter. There the CONNECT request and the
  end-to-end TLS handshake are still in clear text, so we can see SNI, JA4 / JA3
  (ClientHello) and JA4S / JA3S (ServerHello) plus the HTTP JA4H header fingerprint
  and the per-tunnel byte counts.

  Usage:
    .\bench\monitor_proxy.ps1                        # 3000 packets on 1080/1081
    .\bench\monitor_proxy.ps1 -Packets 8000 -Traffic # also fire some curl traffic
    .\bench\monitor_proxy.ps1 -NicDevice "\Device\NPF_{...}"   # also sample the real NIC
#>
param(
    [int[]]$Ports = @(1080, 1081),
    [int]$Packets = 3000,
    [int]$Snap = 1536,
    [string]$OutDir = "out\live",
    [string]$Exe = ".\x64\Release\GDW-DPI.exe",
    [string]$FlowView = ".\out\profile\flowview.exe",
    [string]$LoopDevice = "\Device\NPF_Loopback",
    [string]$NicDevice = "",
    [switch]$Traffic,
    [switch]$NoFlow
)

$ErrorActionPreference = "Continue"
$root = (Get-Location).Path
if (-not [System.IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path $root $OutDir }
if (-not [System.IO.Path]::IsPathRooted($Exe) -and (Test-Path $Exe)) { $Exe = (Resolve-Path $Exe).Path }
if (-not [System.IO.Path]::IsPathRooted($FlowView) -and (Test-Path $FlowView)) { $FlowView = (Resolve-Path $FlowView).Path }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$bpf = ($Ports | ForEach-Object { "tcp port $_" }) -join " or "

Write-Host ("[1/4] who is listening on {0}" -f ($Ports -join ","))
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $Ports -contains $_.LocalPort } |
    ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        "      {0}:{1}  pid={2}  {3}" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess, $p.ProcessName
    }

$fpFile = Join-Path $OutDir ("proxy_fp_" + $stamp + ".txt")
Write-Host "[2/4] fingerprint capture -> $fpFile"
$job = Start-Job -ScriptBlock {
    param($exe, $dev, $bpf, $snap, $pkts, $out)
    & $exe -i $dev -f $bpf -s $snap -n $pkts -q -R 2>&1 | Out-File $out -Encoding utf8
} -ArgumentList $Exe, $LoopDevice, $bpf, $Snap, $Packets, $fpFile

if ($Traffic) {
    Start-Sleep -Seconds 2
    Write-Host "[3/4] generating proxy traffic with curl"
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"; $env:NO_PROXY = ""
    $curl = "C:\Windows\System32\curl.exe"
    $https = @("https://www.bing.com/", "https://www.cloudflare.com/cdn-cgi/trace",
               "https://www.wikipedia.org/", "https://httpbin.org/get")
    foreach ($port in $Ports) {
        foreach ($u in $https) {
            if ($port -eq 1080) {
                $code = & $curl --socks5-hostname ("127.0.0.1:" + $port) --noproxy '*' -sS -o NUL -w "%{http_code}" --max-time 12 $u 2>$null
            } else {
                $code = & $curl -x ("http://127.0.0.1:" + $port) --noproxy '*' -sS -o NUL -w "%{http_code}" --max-time 12 $u 2>$null
            }
            "      {0,-45} via {1} -> {2}" -f $u, $port, $code
        }
    }
    $ErrorActionPreference = $prevEap
}

Wait-Job $job | Out-Null
$jobOut = Receive-Job $job
Remove-Job $job
if ($jobOut) { Write-Host ($jobOut -join "`n") }

$flowFile = ""
if (-not $NoFlow -and (Test-Path $FlowView)) {
    $flowFile = Join-Path $OutDir ("proxy_flows_" + $stamp + ".txt")
    Write-Host "[4/4] 5-tuple flow table -> $flowFile"
    & $FlowView -i $LoopDevice -f $bpf -s $Snap -n $Packets --bidir --sort bytes:desc --limit 30 2>&1 |
        Out-File $flowFile -Encoding utf8
}

if ($NicDevice -ne "") {
    $nicFile = Join-Path $OutDir ("proxy_nic_" + $stamp + ".txt")
    Write-Host "[4/4] real NIC sample -> $nicFile"
    & $Exe -i $NicDevice -f "tcp port 80 or tcp port 443" -s $Snap -n $Packets -q -l 6 2>&1 |
        Out-File $nicFile -Encoding utf8
    "      nic sample: $nicFile"
}

Write-Host ""
Write-Host "done. files:"
Get-ChildItem $fpFile | ForEach-Object { "      {0}  ({1} bytes)" -f $_.FullName, $_.Length }
if ($flowFile -ne "") { Get-ChildItem $flowFile | ForEach-Object { "      {0}  ({1} bytes)" -f $_.FullName, $_.Length } }


