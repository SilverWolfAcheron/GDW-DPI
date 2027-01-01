# GDW-DPI

GDW-DPI 是面向 Windows x64 的 C++17 网络流量分析工具。它可以通过 Npcap 实时采集流量，也可以离线回放 PCAP 和 PCAPNG 文件，按源地址、目的地址、源端口、目的端口和传输层协议统计流量。

| 工具 | 用途 |
| --- | --- |
| [`main`](main.cpp) | 查看吞吐量、包数、活跃流和指纹分布。支持按连接分派到多个工作线程。 |
| [`flowview`](profile/flowview.cpp) | 查询单条流或双向会话，按字段筛选、排序并输出表格、CSV、TSV 或 JSON。 |

两个工具都能从 TLS 握手提取客户端 JA3、JA4 和服务端 JA3S、JA4S 指纹，也能从明文 HTTP/1.x 请求头提取 JA4H。TLS 分析只使用可见的握手信息，不解密 HTTPS 正文。当前可识别 HTTP/2 连接前言，尚未实现 HPACK 请求头解码。

## 构建

安装 Visual Studio 的 C++ 桌面开发工具、CMake 3.20 或更高版本、Ninja 和 [Npcap 运行库及 SDK](https://npcap.com/#download)。下例假设 SDK 解压到 `C:\npcap-sdk`，该目录下有 `Include\pcap.h`、`Lib\x64\wpcap.lib` 和 `Lib\x64\Packet.lib`。

在 **x64 Developer PowerShell** 中进入项目根目录，运行以下命令。SDK 位于其他目录时，修改 `NPCAP_SDK_ROOT` 即可。

```powershell
cmake -S . -B out/build/release -G Ninja -DCMAKE_BUILD_TYPE=Release -DNPCAP_SDK_ROOT=C:/npcap-sdk
cmake --build out/build/release
$bin = '.\out\build\release'
& "$bin\main.exe" -k
```

`-k` 运行内置自检，完成后退出。后续示例沿用同一个 PowerShell 窗口中的 `$bin`。

也可以用 Visual Studio 打开 [GDW-DPI.slnx](GDW-DPI.slnx)，选择 `Release | x64` 生成 `x64\Release\GDW-DPI.exe`。该工程只构建主程序。需要同时生成 `flowview.exe` 时，使用上面的 CMake 命令。

## 用样本离线分析

先用 [bench/ref](bench/ref/) 中的样本查看 TLS 握手和 HTTP 请求。第一个样本包含一个 ClientHello，汇总中应能看到 SNI `contile.services.mozilla.com` 和客户端指纹。第二个样本用四个工作线程回放，应识别出一个 HTTP 请求。

```powershell
& "$bin\main.exe" -r .\bench\ref\tls12.pcap -q
& "$bin\main.exe" -r .\bench\ref\http1-with-cookies.pcapng -q -j 4
```

要把同一连接的客户端和服务端指纹放在一行，使用 `--bidir` 合并两个方向。这个样本会显示一条包含 JA4 和 JA4S 的会话。

```powershell
& "$bin\flowview.exe" -r .\bench\ref\tls-alpn-h2.pcap --bidir --only-fp --cols "proto,sni,ja4,ja4s,packets"
```

下面的命令按字节数降序选出发往 TCP 80 端口的前三条流。`--format json` 为每条流输出一行 JSON，标准输出还包含回放信息和汇总，因此在交给 `ConvertFrom-Json` 前先筛出对象行。

```powershell
& "$bin\flowview.exe" -r .\bench\ref\http1.pcapng --where "proto=tcp" --where "dport=80" --sort bytes:desc --limit 3 --cols "dstip,dport,httphost,packets,bytes" --format json |
    Where-Object { $_ -match '^\{' } |
    ConvertFrom-Json
```

## 实时采集

在有权采集流量的网络上运行以下命令，按提示选择网卡。程序使用 BPF 过滤器采集 TCP 443 端口的流量，约 30 秒后输出汇总，也可按 `Ctrl+C` 提前结束。

```powershell
& "$bin\main.exe" -f "tcp port 443" -d 30
```

已知网卡编号或设备名时可用 `-i` 直接指定。只关心五元组统计时可加 `-x -X` 关闭 TLS 和 HTTP 识别。两个程序都支持 `-h` 查看完整参数。

## 回归测试

以下脚本用仓库中的样本核对 TLS 和 HTTP 指纹。TLS 脚本还会调用 Git for Windows 自带的 `C:\Program Files\Git\usr\bin\openssl.exe` 校验 JA3 和 JA3S。

```powershell
& .\bench\verify_tls.ps1 -Exe "$bin\main.exe"
& .\bench\verify_ja4h.ps1 -Exe "$bin\main.exe"
```

HTTP/2 样本在 JA4H 测试中标记为 `N/A`，不计入通过或失败的用例。

## 许可证

仓库中的 [LICENSE](LICENSE) 收录了 [Declaude Project License 1.2](https://github.com/a764506248/declaude-license) 原文（`LicenseRef-Declaude-1.2`）。该许可限制在适用项目中使用 Claude、Claude Code 等 Anthropic 工具。

**当前尚未指定适用 DPL 的 GDW-DPI 发布版本。** 按照 DPL 条款，权利人需通过发布清单（Release Schedule）明确版本、材料范围和接受方式。仅收录许可文本不代表已授予使用权。

第三方材料保留原有许可。有关 `bench/ref/` 中的参考实现及 JA4、JA4S、JA4H 的许可说明，请参阅 [FoxIO JA4](https://github.com/FoxIO-LLC/ja4#licensing)。
