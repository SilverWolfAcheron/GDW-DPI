# JA4H end-to-end verification against the official FoxIO JA4 test corpus.
# Compares the multiset of JA4H / JA4H_ro fingerprints produced by the DPI
# with the expected values in the official *.json files.
#
#   powershell -ExecutionPolicy Bypass -File bench\verify_ja4h.ps1 [-Exe <path>]
#
param(
    [string]$Exe = (Join-Path $PSScriptRoot '..\out\ja4h\main.exe'),
    [string]$Ref = (Join-Path $PSScriptRoot 'ref')
)

$cases = @(
    @{ pcap = 'http1.pcapng';                json = 'http1.pcapng.json' },
    @{ pcap = 'http1-with-cookies.pcapng';   json = 'http1-with-cookies.pcapng.json' },
    @{ pcap = 'http-empty-useragent.pcap';   json = 'http-empty-useragent.pcap.json' },
    @{ pcap = 'https-connect.pcap';          json = 'https-connect.pcap.json' },
    @{ pcap = 'socks-https-example.pcap';    json = 'socks-https-example.pcap.json' },
    # HTTP/2 needs HPACK (incl. Huffman) decoding, which this DPI intentionally does
    # not implement yet -> the official expectations are reported, not compared.
    @{ pcap = 'http2-with-cookies.pcapng';   json = 'http2-with-cookies.pcapng.json'; unsupported = $true }
)

$pass = 0
$fail = 0

foreach ($c in $cases) {
    $pcapPath = Join-Path $Ref $c.pcap
    $jsonPath = Join-Path $Ref $c.json
    if (-not (Test-Path $pcapPath)) { Write-Host ("SKIP  {0} (missing pcap)" -f $c.pcap); continue }

    $lines = & $Exe -r $pcapPath -q -R -l 1000 2>&1 | ForEach-Object { $_.ToString() }

    $ours = @{}
    $oursRo = @{}
    $oursRequests = 0
    $cur = $null
    $inJa4h = $false
    foreach ($line in $lines) {
        if ($line -match 'Top JA4H') { $inJa4h = $true; continue }
        if (-not $inJa4h) { continue }
        if ($line -match '^\s+(\d+)\s+(\S+)\s+([A-Z]+)\s+ver=') {
            $cur = $Matches[2]
            $n = [int]$Matches[1]
            $oursRequests += $n
            if ($ours.ContainsKey($cur)) { $ours[$cur] = $ours[$cur] + $n } else { $ours[$cur] = $n }
            continue
        }
        if ($line -match '^\s+\S*_ro=(\S.*?)\s*$') {
            if ($cur) { $oursRo[$cur] = $Matches[1] }
        }
    }

    $off = @{}
    $offRo = @{}
    $offRequests = 0
    if (Test-Path $jsonPath) {
        $j = Get-Content $jsonPath -Raw | ConvertFrom-Json
        foreach ($r in $j) {
            $v = $r.JA4H
            if (-not $v) { continue }
            $offRequests++
            if ($off.ContainsKey($v)) { $off[$v] = $off[$v] + 1 } else { $off[$v] = 1 }
            if ($r.JA4H_ro) { $offRo[$v] = $r.JA4H_ro }
        }
    }

    if ($c.unsupported) {
        $note = ''
        if ($oursRequests -ne 0) { $note = ' (unexpected: this DPI produced fingerprints)' }
        Write-Host ("N/A   {0,-28} not supported yet: got {1} requests, official has {2}{3}" -f $c.pcap, $oursRequests, $offRequests, $note)
        continue
    }

    $problems = New-Object System.Collections.ArrayList
    if ($offRequests -ne $oursRequests) {
        [void]$problems.Add(("request count: got {0}, want {1}" -f $oursRequests, $offRequests))
    }
    foreach ($k in $off.Keys) {
        $g = 0; if ($ours.ContainsKey($k)) { $g = $ours[$k] }
        if ($g -ne $off[$k]) { [void]$problems.Add(("JA4H {0}: got {1}, want {2}" -f $k, $g, $off[$k])) }
    }
    foreach ($k in $ours.Keys) {
        if (-not $off.ContainsKey($k)) { [void]$problems.Add(("JA4H {0}: unexpected ({1} requests)" -f $k, $ours[$k])) }
    }
    foreach ($k in $offRo.Keys) {
        $want = $offRo[$k]
        $got = ''
        if ($oursRo.ContainsKey($k)) { $got = $oursRo[$k] }
        if ($got -ne $want) { [void]$problems.Add(("JA4H_ro for {0}: got '{1}', want '{2}'" -f $k, $got, $want)) }
    }

    if ($problems.Count -eq 0) {
        $pass++
        Write-Host ("PASS  {0,-28} {1,3} requests, {2} fingerprints" -f $c.pcap, $oursRequests, $ours.Count)
    } else {
        $fail++
        Write-Host ("FAIL  {0}" -f $c.pcap)
        foreach ($p in $problems) { Write-Host ("        {0}" -f $p) }
    }
}

Write-Host ""
Write-Host ("JA4H verify: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
