# 统一编译脚本：清掉环境里大小写重复的代理变量（否则 cl/MSBuild 报 MSB6001），
# 然后调用 vcvars64 + cl 编译。
#   powershell -File bench\build.ps1 -Src main.cpp -Exe out\tls\main.exe
param(
    [Parameter(Mandatory = $true)][string]$Src,
    [Parameter(Mandatory = $true)][string]$Exe,
    [string]$Obj = "",
    [switch]$NoOpt                     # 默认按 Release 优化（/O2）；-NoOpt 得到 /Od
)

foreach ($v in 'http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY',
               'all_proxy', 'ALL_PROXY', 'no_proxy', 'NO_PROXY') {
    Remove-Item -Path "env:$v" -ErrorAction SilentlyContinue
}

$dir = Split-Path -Parent $Exe
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
if (-not $Obj) { $Obj = [System.IO.Path]::ChangeExtension($Exe, '.obj') }

$vcvars = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat'
$opt = if ($NoOpt) { '/Od' } else { '/O2 /Oi /Ot /DNDEBUG' }
$cl = 'cl /nologo /utf-8 /EHsc /W3 /std:c++17 ' + $opt + ' /I C:\npcap-sdk\Include'
$link = '/link /LIBPATH:C:\npcap-sdk\Lib\x64 wpcap.lib Packet.lib ws2_32.lib'
$full = 'call "{0}" >nul && {1} "{2}" /Fo"{3}" {4} /out:"{5}"' -f $vcvars, $cl, $Src, $Obj, $link, $Exe

cmd /c $full
exit $LASTEXITCODE
