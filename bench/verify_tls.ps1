param([string]$Exe = 'x64\Release\GDW-DPI.exe')
# TLS end-to-end check: replay official FoxIO test pcaps, compare JA4/JA4S against the
# values in the official JSON, and cross-check every JA3/JA3S digest with openssl md5.
# NOTE: keep this file ASCII-only; Windows PowerShell 5.1 reads .ps1 as ANSI and Chinese literals break parsing.
$ErrorActionPreference = 'Stop'
$openssl = 'C:\Program Files\Git\usr\bin\openssl.exe'

function Get-Section([string[]]$lines, [string]$marker) {
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -like "*$marker*") {
            $end = [Math]::Min($i + 6, $lines.Count - 1)
            return $lines[($i + 1)..$end]
        }
    }
    return @()
}

$checks = @(
    @{ File = 'tls12.pcap';                Expect = @('t13d1715h2_5b57614c22b0_3d5424432f57', 't13d1715h2_5b234860e130_014157ec0da2', 't13d1715h2_1301,1303,1302,c02b,c02f,cca9,cca8,c02c,c030,c00a,c009,c013,c014,009c,009d,002f,0035_0000,0017,ff01,000a,000b,0023,0010,0005,0022,0033,002b,000d,002d,001c,0015_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201') },
    @{ File = 'tls-alpn-h2.pcap';          Expect = @('t12d4605h2_85626a9a5f7f_aaf95bb78ec9', 't1204h2_cca9_1428ce7b4018', 't12d4605h2_644f5d117d98_094daec7ec8d') },
    @{ File = 'tls-non-ascii-alpn.pcapng'; Expect = @('t13d151699_8daaf6152771_e5627efa2ab1', 't130200_1301_234ea6891581', 't13d151699_acb858a92679_8fc3c02244b2') },
    @{ File = 'sigalg-grease.pcapng';      Expect = @('t13d1517h2_8daaf6152771_cb7bf5808d99', 't130200_1302_234ea6891581', 't13d1517h2_acb858a92679_88bf22a3e888') }
)

$fail = 0
foreach ($c in $checks) {
    $out = & $Exe -r "bench\ref\$($c.File)" -q -R 2>&1 | ForEach-Object { $_.ToString() }
    $text = $out -join "`n"
    foreach ($e in $c.Expect) {
        if ($text -like "*$e*") { Write-Host "  PASS  $($c.File)  $e" }
        else { Write-Host "  FAIL  $($c.File)  $e"; $fail++ }
    }
    foreach ($marker in 'Top JA3', 'Top JA3S') {
        $sec = Get-Section $out $marker
        $digest = [regex]::Match(($sec -join "`n"), '\b[0-9a-f]{32}\b')
        $raw = [regex]::Match(($sec -join "`n"), '[0-9]{3},[0-9,\-]*')
        if ($digest.Success -and $raw.Success) {
            $tmp = [System.IO.Path]::GetTempFileName()
            try {
                [System.IO.File]::WriteAllText($tmp, $raw.Value)
                $ref = [regex]::Match((& $openssl dgst -md5 $tmp | Out-String), '[0-9a-f]{32}(?=\s*$)').Value
                if ($LASTEXITCODE -or !$ref) { throw "openssl failed for $($c.File)" }
            } finally {
                Remove-Item -LiteralPath $tmp
            }
            if ($digest.Value -eq $ref) { Write-Host "  PASS  $($c.File)  $marker digest $($digest.Value) = openssl md5 [$($raw.Value.Length) bytes]" }
            else { Write-Host "  FAIL  $($c.File)  $marker tool=$($digest.Value) openssl=$ref"; $fail++ }
        }
    }
}
Write-Host "TLS e2e verification: $fail failure(s)"
if ($fail -gt 0) { exit 1 }
