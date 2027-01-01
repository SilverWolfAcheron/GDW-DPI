
#include <pcap.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <csignal>
#include <ctime>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <chrono>

// Ctrl+C 时置 0，抓包主循环据此退出
static volatile std::sig_atomic_t g_running = 1;

static void on_sigint(int) {
    g_running = 0;
}

// ====================== 五元组识别 ======================
// 五元组 = 源IP + 源端口 + 目的IP + 目的端口 + 协议
// 从链路层开始逐层解析（以太网/VLAN → IPv4/IPv6 → TCP/UDP），
// 解析不出来就退化成"非 IP 包/无端口"，不会中断抓包。

struct FiveTuple {
    int      ip_version = 0;         // 4 / 6；0 表示不是 IP 包
    uint8_t  proto      = 0;         // IP 协议号（6=TCP 17=UDP 1=ICMP 58=ICMPv6 ...）
    char     src[64]    = "-";       // 源 IP 文本
    char     dst[64]    = "-";       // 目的 IP 文本
    uint16_t sport      = 0;         // 源端口（仅 TCP/UDP 有效）
    uint16_t dport      = 0;         // 目的端口
    bool     has_ports  = false;     // 是否取到了端口
    char     nonip[80]  = "unparsed";// 非 IP 包时说明链路层类型（ARP、STP ...）
};

// 链路层类型（pcap_datalink 的取值）
enum {
    LT_NULL   = 0,    // 回环：4 字节地址族（本机字节序）
    LT_EN10MB = 1,    // 以太网
    LT_RAW12  = 12,   // 裸 IP（BSD 上的 DLT_RAW）
    LT_RAW    = 101,  // 裸 IP（LINKTYPE_RAW）
    LT_LOOP   = 108,  // 回环：4 字节地址族（大端）
};

static inline uint16_t rd16(const u_char* p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t rd32(const u_char* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static void fmt_ip4(const u_char* a, char* out, size_t n) {
    snprintf(out, n, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
}

static void fmt_ip6(const u_char* a, char* out, size_t n) {
    if (InetNtopA(AF_INET6, (PVOID)a, out, (DWORD)n) == nullptr) {
        snprintf(out, n, "<invalid-ipv6>");
    }
}

static const char* proto_name(uint8_t p) {
    switch (p) {
    case 1:   return "ICMP";
    case 2:   return "IGMP";
    case 6:   return "TCP";
    case 17:  return "UDP";
    case 41:  return "IPv6";
    case 47:  return "GRE";
    case 50:  return "ESP";
    case 51:  return "AH";
    case 58:  return "ICMPv6";
    case 89:  return "OSPF";
    case 132: return "SCTP";
    default:  return "IP";
    }
}

static const char* ethertype_name(uint16_t et) {
    switch (et) {
    case 0x0800: return "IPv4";
    case 0x0806: return "ARP";
    case 0x0842: return "WOL";
    case 0x8035: return "RARP";
    case 0x8100: return "VLAN";
    case 0x86DD: return "IPv6";
    case 0x8847: return "MPLS";
    case 0x8863: return "PPPoE-Discovery";
    case 0x8864: return "PPPoE-Session";
    case 0x888E: return "EAPOL";
    case 0x88CC: return "LLDP";
    default:     return "?";
    }
}

// 解析 IP 层（p 指向 IP 头，len 为可读字节数）
static bool parse_ip(const u_char* p, size_t len, int version, FiveTuple& t) {
    t.ip_version = version;

    if (version == 4) {
        if (len < 20) return false;
        size_t ihl = (size_t)(p[0] & 0x0F) * 4;       // IPv4 头长以 4 字节为单位
        if (ihl < 20 || len < ihl) return false;

        t.proto = p[9];
        fmt_ip4(p + 12, t.src, sizeof t.src);          // 源 IP
        fmt_ip4(p + 16, t.dst, sizeof t.dst);          // 目的 IP

        // 分片包只有第一片带 TCP/UDP 头，其余片没有端口
        const uint16_t frag = rd16(p + 6);
        const bool first_frag = (frag & 0x1FFF) == 0;

        const u_char* l4 = p + ihl;
        const size_t l4len = len - ihl;
        if ((t.proto == 6 || t.proto == 17) && first_frag && l4len >= 4) {
            t.sport = rd16(l4);                        // 源端口
            t.dport = rd16(l4 + 2);                    // 目的端口
            t.has_ports = true;
        }
        return true;
    }

    // ---- IPv6 ----
    if (len < 40) return false;
    uint8_t nh = p[6];                                 // Next Header
    fmt_ip6(p + 8,  t.src, sizeof t.src);              // 源 IP
    fmt_ip6(p + 24, t.dst, sizeof t.dst);              // 目的 IP

    size_t off = 40;
    for (int guard = 0; guard < 8; ++guard) {          // 扩展头最多跳 8 层，防环路
        if (nh == 6 || nh == 17) {                     // TCP / UDP
            t.proto = nh;
            if (len >= off + 4) {
                t.sport = rd16(p + off);
                t.dport = rd16(p + off + 2);
                t.has_ports = true;
            }
            return true;
        }
        if (nh == 44) {                                // 分片头：没有端口
            t.proto = nh;
            return true;
        }
        if (nh == 0 || nh == 43 || nh == 60) {         // 逐跳/路由/目的选项头
            if (len < off + 2) return false;
            const size_t ext = ((size_t)p[off + 1] + 1) * 8;
            const uint8_t next = p[off];
            off += ext;
            nh = next;
            if (len < off) return false;
            continue;
        }
        t.proto = nh;                                  // 其他上层协议（ICMPv6 等）
        return true;
    }
    t.proto = nh;
    return true;
}

// 802.3 LLC/SNAP 帧（偏移 12 处是长度而不是 ethertype，如交换机 STP BPDU）
static bool parse_eth_type(const u_char* p, size_t len, uint16_t et, int depth, FiveTuple& t);

static bool parse_8023(const u_char* p, size_t len, uint16_t len_field, int depth, FiveTuple& t) {
    if (len < 3) {
        snprintf(t.nonip, sizeof t.nonip, "802.3 LLC (truncated)");
        return false;
    }
    const uint8_t dsap = p[0];
    if (dsap == 0xAA && p[1] == 0xAA) {                 // SNAP：后面才是 ethertype
        if (len < 8) {
            snprintf(t.nonip, sizeof t.nonip, "802.3 SNAP (truncated)");
            return false;
        }
        const uint16_t et = rd16(p + 6);
        if (p[3] == 0 && p[4] == 0 && p[5] == 0) {      // OUI=0 → 标准 ethertype
            return parse_eth_type(p + 8, len - 8, et, depth + 1, t);
        }
        snprintf(t.nonip, sizeof t.nonip, "802.3 SNAP OUI=%02X:%02X:%02X ethertype=0x%04X",
                 p[3], p[4], p[5], et);
        return false;
    }
    const char* name = "LLC";
    switch (dsap) {
    case 0x42: name = "STP/802.1D BPDU"; break;
    case 0xE0: name = "IPX";             break;
    case 0xF0: name = "NetBIOS";         break;
    case 0xFE: name = "OSI/CLNP";        break;
    }
    snprintf(t.nonip, sizeof t.nonip, "802.3 LLC %s (dsap=0x%02X, len=%u)",
             name, dsap, (unsigned)len_field);
    return false;
}

// 按 ethertype 派发：>=0x0600 才是 ethertype，小于等于 1500 是 802.3 长度字段
static bool parse_eth_type(const u_char* p, size_t len, uint16_t et, int depth, FiveTuple& t) {
    if (et == 0x0800) return parse_ip(p, len, 4, t);
    if (et == 0x86DD) return parse_ip(p, len, 6, t);
    if (et <= 1500 && depth < 2) return parse_8023(p, len, et, depth, t);
    snprintf(t.nonip, sizeof t.nonip, "ethertype=0x%04X (%s)", et, ethertype_name(et));
    return false;
}

// 从原始帧解析五元组；成功返回 true
static bool parse_packet(const u_char* pkt, size_t caplen, int linktype, FiveTuple& t) {
    if (linktype == LT_EN10MB) {                       // 以太网
        if (caplen < 14) return false;
        uint16_t et = rd16(pkt + 12);
        size_t off = 14;
        for (int i = 0; i < 2 && (et == 0x8100 || et == 0x88A8 || et == 0x9100); ++i) {
            if (caplen < off + 4) return false;        // 802.1Q / QinQ 标签
            et = rd16(pkt + off + 2);
            off += 4;
        }
        return parse_eth_type(pkt + off, caplen - off, et, 0, t);
    }

    if (linktype == LT_NULL || linktype == LT_LOOP) {  // 回环：4 字节地址族
        if (caplen < 4) return false;
        uint32_t fam;
        if (linktype == LT_LOOP) {
            fam = rd32(pkt);                           // 大端
        } else {
            memcpy(&fam, pkt, 4);                      // 本机字节序
        }
        // AF_INET=2；AF_INET6 在 Windows 上是 23，BSD 上常见 24/28/30
        if (fam == 2) return parse_ip(pkt + 4, caplen - 4, 4, t);
        if (fam == 23 || fam == 24 || fam == 28 || fam == 30) {
            return parse_ip(pkt + 4, caplen - 4, 6, t);
        }
        snprintf(t.nonip, sizeof t.nonip, "loopback address family=%u", fam);
        return false;
    }

    if (linktype == LT_RAW || linktype == LT_RAW12) {  // 裸 IP
        if (caplen < 1) return false;
        const int v = (pkt[0] >> 4) == 6 ? 6 : 4;
        return parse_ip(pkt, caplen, v, t);
    }

    // 其他链路类型：按版本号 nibble 猜一次
    if (caplen > 0 && (((pkt[0] >> 4) == 4) || ((pkt[0] >> 4) == 6))) {
        return parse_ip(pkt, caplen, (pkt[0] >> 4) == 6 ? 6 : 4, t);
    }
    snprintf(t.nonip, sizeof t.nonip, "unhandled link type=%d", linktype);
    return false;
}

// 五元组文本："TCP 10.0.0.5:52100 -> 93.184.216.34:443"
static std::string tuple_text(const FiveTuple& t) {
    char buf[192];
    if (t.ip_version == 0) {
        snprintf(buf, sizeof buf, "non-IP %s", t.nonip);
    } else if (t.has_ports) {
        snprintf(buf, sizeof buf, "IPv%d %s %s:%u -> %s:%u",
                 t.ip_version, proto_name(t.proto),
                 t.src, t.sport, t.dst, t.dport);
    } else {
        snprintf(buf, sizeof buf, "IPv%d %s %s -> %s (no port)",
                 t.ip_version, proto_name(t.proto), t.src, t.dst);
    }
    return std::string(buf);
}

// 五元组聚合用的流表项
struct FlowStat {
    unsigned long long packets = 0;
    unsigned long long bytes   = 0;
    double             first   = 0.0;
    double             last    = 0.0;
};

static std::string flow_key(const FiveTuple& t) {
    char buf[192];
    if (t.ip_version == 0) {
        snprintf(buf, sizeof buf, "non-IP %s", t.nonip);
    } else if (t.has_ports) {
        snprintf(buf, sizeof buf, "IPv%d %s %s:%u -> %s:%u",
                 t.ip_version, proto_name(t.proto),
                 t.src, t.sport, t.dst, t.dport);
    } else {
        snprintf(buf, sizeof buf, "IPv%d %s %s -> %s",
                 t.ip_version, proto_name(t.proto), t.src, t.dst);
    }
    return std::string(buf);
}

static const size_t kMaxFlows = 8192;   // 流表上限，避免被扫描流量撑爆内存

// ========================================================

int main(int argc, char** argv) {
    // 性能基线：处理流程与优化前的 main.cpp 完全一致，
    // 只是把"打开网卡实时抓包"换成"离线回放 pcap 文件"，以便和优化版公平对比。
    const char* file = nullptr;
    unsigned long long limit = 0;
    for (int a = 1; a < argc; ++a) {
        if (strcmp(argv[a], "-r") == 0 && a + 1 < argc) {
            file = argv[++a];
        } else if (strcmp(argv[a], "-n") == 0 && a + 1 < argc) {
            limit = _strtoui64(argv[++a], nullptr, 10);
        }
    }
    if (file == nullptr) {
        printf("usage: baseline.exe -r <pcap> [-n <count>]\n");
        return 1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(file, errbuf);
    if (handle == nullptr) {
        printf("pcap_open_offline failed: %s\n", errbuf);
        return 1;
    }

    const int linktype = pcap_datalink(handle);   // 链路层类型，决定从哪个偏移开始解析
    printf("Link type: %d\n", linktype);

    unsigned long long count = 0;      // 收到的包数
    unsigned long long bytes = 0;      // 线上字节总数（帧长度之和）
    unsigned long long non_ip = 0;     // 没识别出 IP 的包数
    struct pcap_pkthdr* header = nullptr;
    const u_char* packet = nullptr;

    std::map<std::string, FlowStat> flows;   // 五元组 → 统计
    unsigned long long flow_overflow = 0;    // 流表满后未登记的包数

    auto t0 = std::chrono::steady_clock::now();
    while (limit == 0 || count < limit) {
        int rc = pcap_next_ex(handle, &header, &packet);
        if (rc == 1) {
            ++count;
            bytes += header->len;

            // —— 识别五元组 ——
            FiveTuple t;
            const bool ok = parse_packet(packet, header->caplen, linktype, t);
            if (!ok) {
                ++non_ip;
            }

            // 打印时间戳、长度与五元组
            struct tm lt{};
            time_t ts = (time_t)header->ts.tv_sec;
#if defined(_MSC_VER)
            localtime_s(&lt, &ts);
#else
            lt = *localtime(&ts);
#endif
            printf("#%llu  %02d:%02d:%02d.%06ld  len=%u caplen=%u  %s\n",
                   count, lt.tm_hour, lt.tm_min, lt.tm_sec,
                   (long)header->ts.tv_usec, header->len, header->caplen,
                   tuple_text(t).c_str());

            // —— 按五元组累加到流表 ——
            const std::string key = flow_key(t);
            auto it = flows.find(key);
            if (it == flows.end()) {
                if (flows.size() >= kMaxFlows) {
                    ++flow_overflow;
                } else {
                    FlowStat fs;
                    fs.packets = 1;
                    fs.bytes = header->len;
                    fs.first = fs.last = (double)header->ts.tv_sec + header->ts.tv_usec / 1e6;
                    flows.emplace(key, fs);
                }
            } else {
                ++it->second.packets;
                it->second.bytes += header->len;
                it->second.last = (double)header->ts.tv_sec + header->ts.tv_usec / 1e6;
            }
        } else if (rc == 0) {
            continue;                  // 超时未收到包，回去检查退出标志
        } else {
            break;                     // -2 = 文件结束
        }
    }
    auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();

    // —— 退出前打印统计（走 stderr，便于 stdout 重定向到 NUL 时仍能看到计时） ——
    struct pcap_stat st{};
    fprintf(stderr, "\nreplay: %llu packets, %llu bytes in %.3f s = %.3f Mpps, %.0f Mbps\n",
            count, bytes, sec, sec > 0 ? count / sec / 1e6 : 0.0,
            sec > 0 ? bytes * 8.0 / sec / 1e6 : 0.0);
    fprintf(stderr, "identified flows: %llu, unparsed (non-IP/unknown) packets: %llu\n",
            (unsigned long long)flows.size(), non_ip);
    printf("Stop. captured %llu packets, %llu bytes online\n", count, bytes);
    if (flow_overflow > 0) {
        printf("flow table full (%llu), packets not registered: %llu\n",
               (unsigned long long)kMaxFlows, flow_overflow);
    }
    if (pcap_stats(handle, &st) == 0) {
        printf("driver stats: recv=%u drop=%u ifdrop=%u\n",
               st.ps_recv, st.ps_drop, st.ps_ifdrop);
    }

    // 按包数排序，打印 Top 10 五元组
    std::vector<std::pair<std::string, FlowStat>> sorted(flows.begin(), flows.end());
    std::sort(sorted.begin(), sorted.end(),
              [](const std::pair<std::string, FlowStat>& a,
                 const std::pair<std::string, FlowStat>& b) {
                  return a.second.packets > b.second.packets;
              });
    const size_t top = sorted.size() < 10 ? sorted.size() : 10;
    if (top > 0) {
        printf("\nTop %llu flows by packets:\n", (unsigned long long)top);
        for (size_t k = 0; k < top; ++k) {
            printf("  %8llu pkts  %10llu bytes  %s\n",
                   sorted[k].second.packets, sorted[k].second.bytes,
                   sorted[k].first.c_str());
        }
    }

    pcap_close(handle);
    return 0;
}
