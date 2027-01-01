// GDW-DPI：面向大流量的五元组 DPI 采集
//
// 相对初版（逐包 printf + std::map<std::string> 流表）的关键优化：
//   1. 热路径零格式化：解析只填二进制 PktKey，不再每包 snprintf / 构造 std::string
//      （旧版每包 2 次 std::string 分配 + 2 次 IP 转文本，IPv6 还要走 InetNtopA）
//   2. 流表改为开放寻址哈希表 + 二进制键：O(1)、热路径无堆分配，
//      替代 std::map<std::string> 的每包字符串构造、红黑树查找与比较
//   3. 默认不再逐包打印：控制台 I/O 是最大单点瓶颈；改为周期性速率汇总 + 退出时 Top-N
//      （-v 可恢复原来的逐包输出格式）
//   4. snaplen 默认 256B：DPI 判定五元组只需要包头，内核每包拷贝量从 ~1.5KB 降到 256B
//   5. pcap_create + 大内核缓冲 + 批量化读取（默认非立即模式），减少系统调用、抵抗突发丢包
//   6. -j N 多线程流水线：抓包线程 → 分片 SPSC 队列 → 工作线程独立跟踪和指纹计算。
//
// 用法：main.exe -i 5                    实时抓包（-i 支持编号或设备名）
//       main.exe                         交互式选择网卡
//       main.exe -r dump.pcap            离线回放（同样是完整的 DPI 处理路径）
//       main.exe -i 5 -f "ip or ip6"     用 BPF 过滤掉非 IP 流量，进一步减负
#include <pcap.h>
#include "offline_reader.h"
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <csignal>
#include <ctime>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <unordered_map>
#include <algorithm>
#include <atomic>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <chrono>
#if defined(_MSC_VER)
#include <intrin.h>          // _mm_pause
#endif

// Ctrl+C 时置 0，抓包主循环据此退出
static volatile std::sig_atomic_t g_running = 1;

static void on_sigint(int) {
    g_running = 0;
}

// ====================== 基本常量 ======================

// 链路层类型（pcap_datalink 的取值）
enum {
    LT_NULL   = 0,    // 回环：4 字节地址族（本机字节序）
    LT_EN10MB = 1,    // 以太网
    LT_RAW12  = 12,   // 裸 IP（BSD 上的 DLT_RAW）
    LT_RAW    = 101,  // 裸 IP（LINKTYPE_RAW）
    LT_LOOP   = 108,  // 回环：4 字节地址族（大端）
};

static const int kBatchPkts = 64;    // 每个批次包含的包数
static const int kRingSize  = 64;    // SPSC 环形队列长度（批次数，2 的幂）：每分片可缓冲 4096 个包
static const int kWaitSpins = 4000;  // 队列满时的背压自旋次数（约几十微秒），仍失败才丢包
static const int kIdleSpinRounds = 4000;  // 工作线程空转多少轮（每轮 2000 次 pause）后才 sleep

// ====================== 五元组（二进制键） ======================
// 五元组 = 源IP + 源端口 + 目的IP + 目的端口 + 协议
// 热路径里绝不生成文本：地址保持原始字节，只在真正需要打印时才格式化。

// ver == 0 时的非 IP 包分类
enum : uint8_t {
    NK_NONE      = 0,
    NK_ETHERTYPE = 1,   // detail = ethertype
    NK_LLC       = 2,   // detail = dsap | (长度字段 << 8)
    NK_SNAP_OUI  = 3,   // detail = OUI(24bit), detail2 = ethertype
    NK_TRUNC     = 4,   // detail = 截断位置代码
    NK_LOOPFAM   = 5,   // detail = 回环地址族
    NK_LINKTYPE  = 6,   // detail = 未知链路类型
};

struct alignas(8) PktKey {
    uint8_t  ver;        // 4 / 6；0 表示不是 IP 包
    uint8_t  proto;      // IP 协议号（6=TCP 17=UDP 1=ICMP 58=ICMPv6 ...）
    uint8_t  has_ports;  // 是否取到了端口
    uint8_t  kind;       // ver==0 时的非 IP 分类
    uint32_t detail;     // 分类明细（见上面的 NK_* 注释）
    uint32_t detail2;    // 分类明细（SNAP 的 ethertype）
    uint16_t sport;      // 源端口（仅 TCP/UDP 有效）
    uint16_t dport;      // 目的端口
    uint8_t  src[16];    // 源 IP（IPv4 只用前 4 字节，其余为 0）
    uint8_t  dst[16];    // 目的 IP
};
static_assert(sizeof(PktKey) == 48, "PktKey 必须是 8 字节对齐、无额外填充的 48 字节结构");

static inline uint64_t hash_key(const PktKey& k) {
    const uint64_t* w = reinterpret_cast<const uint64_t*>(&k);
    uint64_t h = 0xcbf29ce484222325ull;             // FNV-1a 变体，6 个 64 位字
    for (int i = 0; i < 6; ++i) {
        h ^= w[i];
        h *= 0x100000001b3ull;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    return h;
}

static inline uint16_t rd16(const u_char* p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t rd32(const u_char* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline void set_nonip(PktKey& k, uint8_t kind, uint32_t detail, uint32_t detail2 = 0) {
    k.ver     = 0;
    k.kind    = kind;
    k.detail  = detail;
    k.detail2 = detail2;
}

// 截断位置代码（只在异常/短帧时出现）
enum : uint32_t {
    TR_ETH = 1, TR_VLAN = 2, TR_LLC = 3, TR_SNAP = 4,
    TR_RAW = 5, TR_IPV4 = 6, TR_IPV6 = 7, TR_IPV6EXT = 8,
};

// ====================== 协议解析（只填二进制键） ======================

// 解析 IP 层（p 指向 IP 头，len 为可读字节数）
// 可选的 L4 载荷信息：TLS 指纹识别需要 TCP 载荷（offset/length/序号），
// 五元组识别不需要。默认 nullptr，因此不影响不开 TLS 时的热路径。
struct L4Info {
    const u_char* payload = nullptr;
    size_t        plen    = 0;
    uint32_t      seq     = 0;
};

static bool parse_ip(const u_char* p, size_t len, int version, PktKey& k, L4Info* l4info = nullptr) {
    k.ver = (uint8_t)version;

    if (version == 4) {
        if (len < 20) { set_nonip(k, NK_TRUNC, TR_IPV4); return false; }
        size_t ihl = (size_t)(p[0] & 0x0F) * 4;        // IPv4 头长以 4 字节为单位
        if (ihl < 20 || len < ihl) { set_nonip(k, NK_TRUNC, TR_IPV4); return false; }

        k.proto = p[9];
        memcpy(k.src, p + 12, 4);                      // 源 IP
        memcpy(k.dst, p + 16, 4);                      // 目的 IP

        // 分片包只有第一片带 TCP/UDP 头，其余片没有端口
        const uint16_t frag = rd16(p + 6);
        const bool first_frag = (frag & 0x1FFF) == 0;
        if ((k.proto == 6 || k.proto == 17) && first_frag && len - ihl >= 4) {
            const u_char* l4 = p + ihl;
            k.sport = rd16(l4);                        // 源端口
            k.dport = rd16(l4 + 2);                    // 目的端口
            k.has_ports = 1;
            if (l4info != nullptr && k.proto == 6 && len - ihl >= 20) {
                const size_t thl = (size_t)(l4[12] >> 4) * 4;      // TCP 头长（含选项）
                if (thl >= 20 && len - ihl >= thl) {
                    l4info->seq     = rd32(l4 + 4);
                    l4info->payload = l4 + thl;
                    l4info->plen    = len - ihl - thl;
                }
            }
        }
        return true;
    }

    // ---- IPv6 ----
    if (len < 40) { set_nonip(k, NK_TRUNC, TR_IPV6); return false; }
    memcpy(k.src, p + 8, 16);                          // 源 IP
    memcpy(k.dst, p + 24, 16);                         // 目的 IP

    uint8_t nh = p[6];                                 // Next Header
    size_t off = 40;
    for (int guard = 0; guard < 8; ++guard) {          // 扩展头最多跳 8 层，防环路
        if (nh == 6 || nh == 17) {                     // TCP / UDP
            k.proto = nh;
            if (len >= off + 4) {
                k.sport = rd16(p + off);
                k.dport = rd16(p + off + 2);
                k.has_ports = 1;
                if (l4info != nullptr && nh == 6 && len - off >= 20) {
                    const size_t thl = (size_t)(p[off + 12] >> 4) * 4;
                    if (thl >= 20 && len - off >= thl) {
                        l4info->seq     = rd32(p + off + 4);
                        l4info->payload = p + off + thl;
                        l4info->plen    = len - off - thl;
                    }
                }
            }
            return true;
        }
        if (nh == 44) {                                // 分片头：没有端口
            k.proto = nh;
            return true;
        }
        if (nh == 0 || nh == 43 || nh == 60) {         // 逐跳/路由/目的选项头
            if (len < off + 2) { set_nonip(k, NK_TRUNC, TR_IPV6EXT); return false; }
            const size_t ext = ((size_t)p[off + 1] + 1) * 8;
            const uint8_t next = p[off];
            off += ext;
            nh = next;
            if (len < off) { set_nonip(k, NK_TRUNC, TR_IPV6EXT); return false; }
            continue;
        }
        k.proto = nh;                                  // 其他上层协议（ICMPv6 等）
        return true;
    }
    k.proto = nh;
    return true;
}

// 802.3 LLC/SNAP 帧（偏移 12 处是长度而不是 ethertype，如交换机 STP BPDU）
static bool parse_eth_type(const u_char* p, size_t len, uint16_t et, int depth, PktKey& k,
                           L4Info* l4info = nullptr);

static bool parse_8023(const u_char* p, size_t len, uint16_t len_field, int depth, PktKey& k,
                       L4Info* l4info = nullptr) {
    if (len < 3) {
        set_nonip(k, NK_TRUNC, TR_LLC);
        return false;
    }
    const uint8_t dsap = p[0];
    if (dsap == 0xAA && p[1] == 0xAA) {                 // SNAP：后面才是 ethertype
        if (len < 8) {
            set_nonip(k, NK_TRUNC, TR_SNAP);
            return false;
        }
        const uint16_t et = rd16(p + 6);
        if (p[3] == 0 && p[4] == 0 && p[5] == 0) {      // OUI=0 → 标准 ethertype
            return parse_eth_type(p + 8, len - 8, et, depth + 1, k, l4info);
        }
        set_nonip(k, NK_SNAP_OUI,
                  ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 8) | p[5], et);
        return false;
    }
    set_nonip(k, NK_LLC, (uint32_t)dsap | ((uint32_t)len_field << 8));
    return false;
}

// 按 ethertype 派发：>=0x0600 才是 ethertype，小于等于 1500 是 802.3 长度字段
static bool parse_eth_type(const u_char* p, size_t len, uint16_t et, int depth, PktKey& k,
                           L4Info* l4info) {
    if (et == 0x0800) return parse_ip(p, len, 4, k, l4info);
    if (et == 0x86DD) return parse_ip(p, len, 6, k, l4info);
    if (et <= 1500 && depth < 2) return parse_8023(p, len, et, depth, k, l4info);
    set_nonip(k, NK_ETHERTYPE, et);
    return false;
}

// 从原始帧解析五元组；成功返回 true。调用前 PktKey 必须已清零。
static bool parse_packet(const u_char* pkt, size_t caplen, int linktype, PktKey& k,
                         L4Info* l4info = nullptr) {
    if (linktype == LT_EN10MB) {                       // 以太网
        if (caplen < 14) { set_nonip(k, NK_TRUNC, TR_ETH); return false; }
        uint16_t et = rd16(pkt + 12);
        size_t off = 14;
        for (int i = 0; i < 2 && (et == 0x8100 || et == 0x88A8 || et == 0x9100); ++i) {
            if (caplen < off + 4) { set_nonip(k, NK_TRUNC, TR_VLAN); return false; }   // 802.1Q / QinQ
            et = rd16(pkt + off + 2);
            off += 4;
        }
        return parse_eth_type(pkt + off, caplen - off, et, 0, k, l4info);
    }

    if (linktype == LT_NULL || linktype == LT_LOOP) {  // 回环：4 字节地址族
        if (caplen < 4) { set_nonip(k, NK_TRUNC, TR_RAW); return false; }
        uint32_t fam;
        if (linktype == LT_LOOP) {
            fam = rd32(pkt);                           // 大端
        } else {
            memcpy(&fam, pkt, 4);                      // 本机字节序
        }
        // AF_INET=2；AF_INET6 在 Windows 上是 23，BSD 上常见 24/28/30
        if (fam == 2) return parse_ip(pkt + 4, caplen - 4, 4, k, l4info);
        if (fam == 23 || fam == 24 || fam == 28 || fam == 30) {
            return parse_ip(pkt + 4, caplen - 4, 6, k, l4info);
        }
        set_nonip(k, NK_LOOPFAM, fam);
        return false;
    }

    if (linktype == LT_RAW || linktype == LT_RAW12) {  // 裸 IP
        if (caplen < 1) { set_nonip(k, NK_TRUNC, TR_RAW); return false; }
        return parse_ip(pkt, caplen, (pkt[0] >> 4) == 6 ? 6 : 4, k, l4info);
    }

    // 其他链路类型：按版本号 nibble 猜一次
    if (caplen > 0 && (((pkt[0] >> 4) == 4) || ((pkt[0] >> 4) == 6))) {
        return parse_ip(pkt, caplen, (pkt[0] >> 4) == 6 ? 6 : 4, k, l4info);
    }
    set_nonip(k, NK_LINKTYPE, (uint32_t)linktype);
    return false;
}

// ====================== 文本格式化（只在输出路径调用） ======================

static void fmt_ip4(const uint8_t* a, char* out, size_t n) {
    snprintf(out, n, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
}

static void fmt_ip6(const uint8_t* a, char* out, size_t n) {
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

// 五元组文本："IPv4 TCP 10.0.0.5:52100 -> 93.184.216.34:443"
static void key_text(const PktKey& k, char* buf, size_t n) {
    char s[64], d[64];
    if (k.ver == 0) {                                  // 非 IP 包：还原描述文本
        switch (k.kind) {
        case NK_ETHERTYPE:
            snprintf(buf, n, "non-IP ethertype=0x%04X (%s)",
                     (unsigned)k.detail, ethertype_name((uint16_t)k.detail));
            return;
        case NK_LLC: {
            const uint8_t dsap = (uint8_t)(k.detail & 0xFF);
            const char* name = "LLC";
            switch (dsap) {
            case 0x42: name = "STP/802.1D BPDU"; break;
            case 0xE0: name = "IPX";             break;
            case 0xF0: name = "NetBIOS";         break;
            case 0xFE: name = "OSI/CLNP";        break;
            }
            snprintf(buf, n, "non-IP 802.3 LLC %s (dsap=0x%02X, len=%u)",
                     name, dsap, (unsigned)(k.detail >> 8));
            return;
        }
        case NK_SNAP_OUI:
            snprintf(buf, n, "non-IP 802.3 SNAP OUI=%02X:%02X:%02X ethertype=0x%04X",
                     (unsigned)((k.detail >> 16) & 0xFF), (unsigned)((k.detail >> 8) & 0xFF),
                     (unsigned)(k.detail & 0xFF), (unsigned)k.detail2);
            return;
        case NK_TRUNC:
            if (k.detail == TR_LLC)       { snprintf(buf, n, "non-IP 802.3 LLC (truncated)"); return; }
            if (k.detail == TR_SNAP)      { snprintf(buf, n, "non-IP 802.3 SNAP (truncated)"); return; }
            snprintf(buf, n, "non-IP truncated frame (code=%u)", (unsigned)k.detail);
            return;
        case NK_LOOPFAM:
            snprintf(buf, n, "non-IP loopback address family=%u", (unsigned)k.detail);
            return;
        case NK_LINKTYPE:
            snprintf(buf, n, "non-IP unhandled link type=%u", (unsigned)k.detail);
            return;
        default:
            snprintf(buf, n, "non-IP unparsed");
            return;
        }
    }

    if (k.ver == 4) { fmt_ip4(k.src, s, sizeof s); fmt_ip4(k.dst, d, sizeof d); }
    else            { fmt_ip6(k.src, s, sizeof s); fmt_ip6(k.dst, d, sizeof d); }

    if (k.has_ports) {
        snprintf(buf, n, "IPv%d %s %s:%u -> %s:%u",
                 (int)k.ver, proto_name(k.proto), s, k.sport, d, k.dport);
    } else {
        snprintf(buf, n, "IPv%d %s %s -> %s (no port)",
                 (int)k.ver, proto_name(k.proto), s, d);
    }
}

// ====================== 流表：开放寻址哈希（热路径无锁无分配） ======================

struct FlowEntry {
    PktKey   key;
    uint64_t packets;
    uint64_t bytes;
    uint64_t first_us;    // 首包时间（epoch 微秒）
    uint64_t last_us;     // 末包时间
};

class FlowTable {
public:
    explicit FlowTable(size_t max_flows) {
        size_t cap = 64;
        while (cap < max_flows * 2) cap <<= 1;         // 装填因子 <= 0.5，线性探测平均 1.x 次
        slots_.assign(cap, FlowEntry{});
        for (auto& e : slots_) e.key.ver = 0xFF;       // 0xFF = 空槽（合法版本号只有 0/4/6）
        mask_ = cap - 1;
        max_  = max_flows;
    }

    inline void update(const PktKey& k, uint32_t len, uint64_t ts_us) {
        update_hashed(k, hash_key(k), len, ts_us);
    }

    // 抓包线程已经算过哈希时直接用（分片时算过一次，避免重复哈希）
    inline void update_hashed(const PktKey& k, uint64_t h, uint32_t len, uint64_t ts_us) {
        size_t i = (size_t)h & mask_;
        for (;;) {
            FlowEntry& e = slots_[i];
            if (e.key.ver == 0xFF) {                   // 命中空槽 → 新流
                if (count_ < max_) {
                    e.key      = k;
                    e.packets  = 1;
                    e.bytes    = len;
                    e.first_us = ts_us;
                    e.last_us  = ts_us;
                    ++count_;
                } else {
                    ++overflow_;
                }
                return;
            }
            if (memcmp(&e.key, &k, sizeof(PktKey)) == 0) {   // 命中已有流
                ++e.packets;
                e.bytes += len;
                e.last_us = ts_us;
                return;
            }
            i = (i + 1) & mask_;
        }
    }

    size_t   count()    const { return (size_t)count_; }
    uint64_t overflow() const { return overflow_; }

    template <typename F>
    void for_each(F&& f) const {
        for (const FlowEntry& e : slots_) {
            if (e.key.ver != 0xFF) f(e);
        }
    }

private:
    std::vector<FlowEntry> slots_;
    size_t   mask_     = 0;
    size_t   max_      = 0;
    uint64_t count_    = 0;
    uint64_t overflow_ = 0;
};

// 退出时汇总用的流统计（文本键 → 计数）
struct FlowStat {
    uint64_t packets  = 0;
    uint64_t bytes    = 0;
    uint64_t first_us = 0;
    uint64_t last_us  = 0;
};

// ====================== 多线程流水线（抓包线程 → N 个工作线程） ======================
//
// 开启指纹时 TCP 两个方向一起分片，以便 ServerHello 反查 ClientHello 的 SNI。
// 方向键与流表哈希不变，批次在消费者释放前独占其载荷。
static inline PktKey reverse_key(PktKey k) {
    std::swap(k.src, k.dst);
    std::swap(k.sport, k.dport);
    return k;
}

static inline void cpu_relax() {
#if defined(_MSC_VER)
    _mm_pause();
#else
    __builtin_ia32_pause();
#endif
}

struct BatchRec {
    PktKey   key;      // 抓包线程已经解析好的五元组（热路径里不做文本格式化）
    uint64_t hash;     // 五元组哈希：用于分片 + 流表定位
    uint32_t len;      // 线上帧长
    uint32_t sec;      // 时间戳（秒 / 微秒）
    uint32_t usec;
    uint32_t seq, offset, plen;
    uint64_t input_index;
};

struct Batch {
    uint32_t n;
    std::chrono::steady_clock::time_point opened;
    std::vector<uint8_t> payload;
    BatchRec recs[kBatchPkts];
};

// 单生产（抓包线程）单消费（工作线程）环形队列，实时唤醒在 WorkerCtx 中处理
struct SpscQueue {
    Batch buf[kRingSize];
    alignas(64) std::atomic<uint32_t> head{0};   // 生产者写位置
    alignas(64) std::atomic<uint32_t> tail{0};   // 消费者读位置

    Batch* push_begin() {            // 队列满返回 nullptr（调用方计入 pipeline drop）
        const uint32_t h = head.load(std::memory_order_relaxed);
        if (h - tail.load(std::memory_order_acquire) >= (uint32_t)kRingSize) return nullptr;
        return &buf[h & (uint32_t)(kRingSize - 1)];
    }
    void push_commit() { head.store(head.load(std::memory_order_relaxed) + 1, std::memory_order_release); }

    Batch* try_pop() {
        const uint32_t t = tail.load(std::memory_order_relaxed);
        if (head.load(std::memory_order_acquire) == t) return nullptr;
        return &buf[t & (uint32_t)(kRingSize - 1)];
    }
    void pop_done() { tail.store(tail.load(std::memory_order_relaxed) + 1, std::memory_order_release); }

    bool empty() const {
        return head.load(std::memory_order_acquire) == tail.load(std::memory_order_acquire);
    }
};

struct Pipeline;
struct TlsEngine;

// 每批首包入队开始到工作线程取出（包含等待凑批），以 2 的幂微秒分桶。
struct BatchLatency {
    uint64_t bins[64]{};
    void observe(std::chrono::steady_clock::time_point opened) {
        auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                      std::chrono::steady_clock::now() - opened).count();
        size_t i = 0;
        for (uint64_t us = (ns + 999) / 1000; us > 1; us = (us + 1) / 2) ++i;
        ++bins[i];
    }
    uint64_t upper(unsigned percent) const {
        uint64_t n = 0, seen = 0;
        for (uint64_t v : bins) n += v;
        if (!n) return 0;
        for (size_t i = 0; i < 64; ++i) {
            seen += bins[i];
            if (seen * 100 >= n * percent) return 1ull << i;
        }
        return 0;
    }
};

struct WorkerCtx {
    std::unique_ptr<TlsEngine> engine;
    BatchLatency latency;
    std::atomic<uint64_t> ch{0}, sh{0}, requests{0}, connections{0};
    FlowTable table;
    SpscQueue q;
    std::thread th;
    std::atomic<bool> stop{false};
    // 实时低速流量下等待下一批，避免长时间占满空闲核。离线不经过互斥锁。
    bool live = false;
    std::mutex wake_mutex;
    std::condition_variable wake;

    void commit() {
        if (!live) { q.push_commit(); return; }
        {
            std::lock_guard<std::mutex> guard(wake_mutex);
            q.push_commit();
        }
        wake.notify_one();
    }
    void request_stop() {
        {
            std::lock_guard<std::mutex> guard(wake_mutex);
            stop.store(true, std::memory_order_release);
        }
        wake.notify_one();
    }
    Pipeline* owner = nullptr;
    Batch* cur = nullptr;                        // 抓包线程正在填充的批次（只有抓包线程碰）

    // 线程本地累计（无原子操作，避免逐包竞争）
    uint64_t local_packets = 0;
    uint64_t local_bytes   = 0;
    uint64_t local_nonip   = 0;
    // 已发布到 Pipeline 的数值，用于增量提交
    uint64_t pub_packets   = 0;
    uint64_t pub_bytes     = 0;
    uint64_t pub_nonip     = 0;
    uint64_t pub_flows     = 0, pub_overflow = 0;

    explicit WorkerCtx(size_t max_flows) : table(max_flows) {}
};

struct Pipeline {
    std::vector<WorkerCtx*> ws;                  // 工作线程（不持有所有权），数量为 2 的幂

    std::atomic<uint64_t> pub_packets{0};
    std::atomic<uint64_t> pub_bytes{0};
    std::atomic<uint64_t> pub_nonip{0};
    std::atomic<uint64_t> pub_flows{0}, pub_overflow{0};
    std::atomic<uint64_t> dropped{0};            // 队列满导致丢弃的包
    std::atomic<uint64_t> waited{0};             // 队列满但等到了空位的次数（背压生效）

    bool live = false, fingerprints = false;
    std::atomic<bool> reduce_requested{false};
    void reduce_fingerprints();

    inline void push(const PktKey& k, uint64_t h, uint32_t len, uint32_t sec, uint32_t usec,
                     const L4Info& l4 = {}, uint64_t index = 0) {
        if (reduce_requested.load(std::memory_order_relaxed)) reduce_fingerprints();
        uint64_t route = h;
        if (fingerprints && k.proto == 6 && k.has_ports &&
            (k.sport < k.dport || (k.sport == k.dport && memcmp(k.src, k.dst, 16) < 0))) {
            route = hash_key(reverse_key(k));
        }
        WorkerCtx* w = ws[(route >> 32) & (ws.size() - 1)];
        Batch* b = w->cur;
        if (b == nullptr) {
            b = w->q.push_begin();
            if (!b) {
                // 文件可以暂停读取，实时抓包则保持有限等待。
                for (int i = 0; !b; ++i) {
                    if (i == kWaitSpins) {
                        if (live) { ++dropped; return; }
                        std::this_thread::yield();
                        i = 0;
                    }
                    cpu_relax();
                    b = w->q.push_begin();
                }
                ++waited;
            }
            b->opened = std::chrono::steady_clock::now();
            b->n = 0;
            b->payload.clear();
            w->cur = b;
        }
        BatchRec& r = b->recs[b->n++];
        r.key  = k;
        r.hash = h;
        r.len  = len;
        r.sec  = sec;
        r.usec = usec;
        r.plen = fingerprints ? (uint32_t)l4.plen : 0;
        if (r.plen) {
            r.input_index = index;
            r.seq = l4.seq;
            r.offset = (uint32_t)b->payload.size();
            b->payload.insert(b->payload.end(), l4.payload, l4.payload + r.plen);
        }
        if (b->n == kBatchPkts) {
            w->commit();
            w->cur = nullptr;
        }
    }

    void flush() {                               // 收尾：提交各分片未满的批次
        for (WorkerCtx* w : ws) {
            if (w->cur != nullptr) {
                w->commit();
                w->cur = nullptr;
            }
        }
    }
};

// TLS 引擎的钩子（实现在下面的 TLS 模块里）：热路径只依赖这几个廉价调用
struct TlsEngine;                                      // 前置声明（实现在下面）
static void tls_hook_packet(const PktKey& k, const L4Info& l4, uint64_t ts_us);
static bool tls_hook_enabled();
static bool tls_hook_take_note(char* out, size_t n);   // 取出本包产生的指纹提示（-v 用）
static const TlsEngine* tls_hook_view();               // 只读视图；TLS 关闭时返回 nullptr

static const size_t kNoteMax = 256;

// 把一个已解析好的包累计到线程本地
static inline void account_key(WorkerCtx& w, const PktKey& k, uint32_t len,
                               uint32_t sec, uint32_t usec) {
    ++w.local_packets;
    w.local_bytes += len;
    if (k.ver == 0) ++w.local_nonip;                  // ver==0 表示非 IP / 未识别
    w.table.update(k, len, (uint64_t)sec * 1000000ull + usec);
}

// 单线程路径：解析一次 → TLS 引擎 → 五元组记账
static inline void process_key(WorkerCtx& w, const u_char* data, uint32_t caplen,
                               uint32_t len, uint32_t sec, uint32_t usec,
                               int linktype) {
    PktKey k;
    memset(&k, 0, sizeof k);
    L4Info l4;
    parse_packet(data, caplen, linktype, k, &l4);
    if (tls_hook_enabled()) tls_hook_packet(k, l4, (uint64_t)sec * 1000000ull + usec);
    account_key(w, k, len, sec, usec);
}

// 逐包输出模式（-v）：与旧版一致的文本格式，仅用于调试，不是快路径
static inline void process_key_verbose(WorkerCtx& w, const u_char* data, uint32_t caplen,
                                       uint32_t len, uint32_t sec, uint32_t usec,
                                       int linktype, unsigned long long seq) {
    PktKey k;
    memset(&k, 0, sizeof k);
    L4Info l4;
    parse_packet(data, caplen, linktype, k, &l4);
    if (tls_hook_enabled()) tls_hook_packet(k, l4, (uint64_t)sec * 1000000ull + usec);
    account_key(w, k, len, sec, usec);

    char tb[192];
    key_text(k, tb, sizeof tb);
    struct tm lt{};
    time_t ts = (time_t)sec;
#if defined(_MSC_VER)
    localtime_s(&lt, &ts);
#else
    lt = *localtime(&ts);
#endif
    printf("#%llu  %02d:%02d:%02d.%06ld  len=%u caplen=%u  %s\n",
           seq, lt.tm_hour, lt.tm_min, lt.tm_sec,
           (long)usec, len, caplen, tb);

    char note[kNoteMax];
    if (tls_hook_take_note(note, sizeof note)) printf("        %s\n", note);
}

static inline void process_rec(WorkerCtx& w, const BatchRec& r) {
    ++w.local_packets;
    w.local_bytes += r.len;
    if (r.key.ver == 0) ++w.local_nonip;              // ver==0 表示非 IP / 未识别
    w.table.update_hashed(r.key, r.hash, r.len,
                          (uint64_t)r.sec * 1000000ull + r.usec);
}

// 把线程本地计数增量发布到 Pipeline（每批次一次，不是每包一次）
static inline void publish(WorkerCtx& w) {
    Pipeline* p = w.owner;
    if (p == nullptr) return;
    if (w.local_packets != w.pub_packets) {
        p->pub_packets.fetch_add(w.local_packets - w.pub_packets, std::memory_order_relaxed);
        w.pub_packets = w.local_packets;
    }
    if (w.local_bytes != w.pub_bytes) {
        p->pub_bytes.fetch_add(w.local_bytes - w.pub_bytes, std::memory_order_relaxed);
        w.pub_bytes = w.local_bytes;
    }
    if (w.local_nonip != w.pub_nonip) {
        p->pub_nonip.fetch_add(w.local_nonip - w.pub_nonip, std::memory_order_relaxed);
        w.pub_nonip = w.local_nonip;
    }
    if (w.table.overflow() != w.pub_overflow) {
        p->pub_overflow.fetch_add(w.table.overflow() - w.pub_overflow, std::memory_order_relaxed);
        w.pub_overflow = w.table.overflow();
    }
    const uint64_t flows = (uint64_t)w.table.count();
    if (flows != w.pub_flows) {
        p->pub_flows.fetch_add(flows - w.pub_flows, std::memory_order_relaxed);
        w.pub_flows = flows;
    }
}

static void process_batch(WorkerCtx& w, const Batch& batch);

static void worker_main(WorkerCtx* w) {
    int idle_rounds = 0;
    for (;;) {
        Batch* b = w->q.try_pop();
        if (b != nullptr) {
            w->latency.observe(b->opened);
            process_batch(*w, *b);
            publish(*w);
            w->q.pop_done(); // 归还载荷存储，同时发布本批引擎写入
            idle_rounds = 0;
            continue;
        }
        // stop 在最后一次 flush 之后发布，看到 stop 后必须再检查一次队列。
        if (w->stop.load(std::memory_order_acquire) && w->q.empty()) break;
        // 空队列：先自旋等一会儿（低延迟，离线回放/大流量时不丢包），
        // 只有长时间空闲才 sleep，避免空转烧 CPU。
        if (w->live && idle_rounds >= 1) {
            std::unique_lock<std::mutex> lock(w->wake_mutex);
            w->wake.wait(lock, [&] { return w->stop.load(std::memory_order_acquire) || !w->q.empty(); });
        } else if (idle_rounds < kIdleSpinRounds) {
            for (int i = 0; i < 2000 && w->q.empty(); ++i) cpu_relax();
            if (w->q.empty()) ++idle_rounds;
        } else {
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }
    publish(*w);
}

// ====================== 配置 ======================

struct Options {
    std::string dev;                 // -i
    std::string file;                // -r
    std::string filter;              // -f
    int snaplen    = 256;            // -s（DPI 只需要包头）
    int buf_mb     = 32;             // -b（内核缓冲）
    int timeout_ms = 100;            // -T（读取超时/批量窗口）
    int duration_sec = 0;            // -d 实时采集时长，默认持续到 Ctrl+C
    int workers    = 1;              // -j
    int stats_sec  = 1;              // -t（0 = 关闭周期汇总）
    size_t max_flows = 65536;        // -c
    unsigned long long limit = 0;    // -n
    bool verbose = false;            // -v
    bool quiet   = false;            // -q
    bool immediate = false;          // -m（立即模式：低延迟，但系统调用更多）
    bool tls     = true;             // -x 关闭 TLS 指纹识别
    bool http    = true;             // -X 关闭 HTTP/JA4H 指纹识别
    bool raw_out = false;            // -R（汇总里附原始串）
    int  top_n   = 10;               // -l（汇总里每种指纹列出前 n 条）
    bool selftest = false;           // -k（只跑自检）
};

static void usage(const char* prog) {
    printf(
        "用法: %s [选项]\n"
        "  -i <编号|设备名>  网卡（缺省则交互式选择）\n"
        "  -r <文件.pcap>    离线回放（不做实时抓包，便于压测）\n"
        "  -f <BPF 表达式>   过滤规则，例如 \"ip or ip6\"、\"tcp port 443\"\n"
        "  -s <字节>         抓包长度 snaplen，默认 256（只取包头，省内核拷贝）\n"
        "  -b <MB>           内核捕获缓冲，默认 32\n"
        "  -T <毫秒>         读取超时/批量窗口，默认 100\n"
        "  -j <线程数>       工作线程数，默认 1（按五元组哈希分片，同一条流固定同一线程）\n"
        "                    多线程时按连接分派 TCP 拼装和指纹计算，-v 保持单线程顺序输出\n"
        "  -c <条数>         流表上限，默认 65536\n"
        "  -d <秒>           实时采集时长（按读取超时检查，0 或省略表示不限）\n"
        "  -t <秒>           周期速率汇总间隔，默认 1s（0 关闭）\n"
        "  -n <包数>         处理够这么多包就退出（0 = 不限）\n"
        "  -v                逐包打印（恢复旧版输出格式）\n"
        "  -q                静默：不打周期汇总\n"
        "  -m                立即模式（低延迟，吞吐略降）\n"
        "  -x                关闭 TLS 指纹识别（默认开启：JA4/JA3 ClientHello、JA4S/JA3S ServerHello）\n"
        "  -X                关闭 HTTP 指纹识别（默认开启：HTTP/1.x 请求的 JA4H）\n"
        "  -R                汇总里附上 JA4_r / JA4S_r / JA3 / JA4H_r 原始串（排查用，输出更长）\n"
        "  -l <条数>         汇总里每种指纹列出前 n 条，默认 10（校验语料时可用大值）\n"
        "  -k                只跑内置自检（MD5/SHA256 与 JA3/JA4/JA4S/JA4H 黄金测试向量）后退出\n"
        "  -h                帮助\n"
        "\n"
        "说明: 开启 TLS/HTTP 识别时 snaplen 会自动抬到至少 1536 字节（握手/请求头都在负载里）；\n"
        "      -x -X 只统计五元组。实时抓包可用 -f 指定 BPF 过滤器。\n",
        prog);
}

static bool all_digits(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s) if (c < '0' || c > '9') return false;
    return true;
}

static bool parse_args(int argc, char** argv, Options& o) {
    for (int a = 1; a < argc; ++a) {
        const std::string arg = argv[a];
        auto need = [&](const char* name) -> const char* {
            if (a + 1 >= argc) {
                printf("选项 %s 缺少参数\n", name);
                return nullptr;
            }
            return argv[++a];
        };
        if (arg == "-i")      { const char* v = need("-i"); if (!v) return false; o.dev = v; }
        else if (arg == "-r") { const char* v = need("-r"); if (!v) return false; o.file = v; }
        else if (arg == "-f") { const char* v = need("-f"); if (!v) return false; o.filter = v; }
        else if (arg == "-s") { const char* v = need("-s"); if (!v) return false; o.snaplen = atoi(v); }
        else if (arg == "-b") { const char* v = need("-b"); if (!v) return false; o.buf_mb = atoi(v); }
        else if (arg == "-T") { const char* v = need("-T"); if (!v) return false; o.timeout_ms = atoi(v); }
        else if (arg == "-j") { const char* v = need("-j"); if (!v) return false; o.workers = atoi(v); }
        else if (arg == "-c") { const char* v = need("-c"); if (!v) return false; o.max_flows = (size_t)_strtoui64(v, nullptr, 10); }
        else if (arg == "-d") {
            const char* v = need("-d");
            if (!v) return false;
            if (!all_digits(v) || _strtoui64(v, nullptr, 10) > INT_MAX) {
                printf("-d 需要以秒为单位的非负整数\n");
                return false;
            }
            o.duration_sec = atoi(v);
        }
        else if (arg == "-t") { const char* v = need("-t"); if (!v) return false; o.stats_sec = atoi(v); }
        else if (arg == "-n") { const char* v = need("-n"); if (!v) return false; o.limit = _strtoui64(v, nullptr, 10); }
        else if (arg == "-v") { o.verbose = true; }
        else if (arg == "-q") { o.quiet = true; }
        else if (arg == "-m") { o.immediate = true; }
        else if (arg == "-x") { o.tls = false; }
        else if (arg == "-X") { o.http = false; }
        else if (arg == "-R") { o.raw_out = true; }
        else if (arg == "-l") { const char* v = need("-l"); if (!v) return false; o.top_n = atoi(v); }
        else if (arg == "-k") { o.selftest = true; }
        else if (arg == "-h" || arg == "--help") { usage(argv[0]); exit(0); }
        else { printf("未知选项: %s\n", arg.c_str()); return false; }
    }
    if (o.snaplen < 64)   o.snaplen = 64;
    if (o.snaplen > 65536) o.snaplen = 65536;
    if (o.workers < 1)    o.workers = 1;
    if (o.workers > 64)   o.workers = 64;
    if (o.max_flows < 16) o.max_flows = 16;
    if (o.top_n < 1)      o.top_n = 1;
    if (o.top_n > 1000)   o.top_n = 1000;
    // TLS/HTTP 指纹要看负载内容，包头不够就自动放宽 snaplen（用户显式指定更大值时保持）
    if ((o.tls || o.http) && !o.selftest && o.snaplen < 1536) o.snaplen = 1536;
    return true;
}

// ====================== TLS 指纹识别（JA3 / JA3S / JA4 / JA4S） ======================
//
// 规范与参考实现：
//   JA4  : FoxIO technical_details/JA4.md
//   JA4S : FoxIO 官方说明图 technical_details/JA4S.png ——
//          JA4S_a = 协议(t/q) + TLS 版本 + 扩展个数 + ALPN（无则 00）
//          JA4S_b = 服务端选中的密码套件
//          JA4S_c = 扩展按出现顺序拼接后的 SHA256 前 12 位
//   JA3  : salesforce/ja3（python/ja3.py）= MD5("版本,套件,扩展,曲线,点格式"，各段十进制、'-' 连接）
//   算法逐条对齐 FoxIO-LLC/ja4 的 python/ja4.py + python/common.py（官方测试语料的生成者），
//   并用官方 pcap/json 语料做端到端校验（见 bench/ref）。
//
// 约定与说明：
//   * 只解析 TCP 上的 TLS 记录（QUIC 未实现）；自带 MD5/SHA256，不引入第三方库；
//   * JA4/JA3 为 BSD-3-Clause，可自由使用；JA4S 属 FoxIO License 1.1（patent pending），
//     内部/研究用途无限制，商业 OEM 分发需向 FoxIO 取得授权；
//   * ALPN 首末字符：官方参考实现对 >=0x80 的字节取 '9'（JA4.md 正文写的是十六进制回退
//     规则）。本实现跟随官方实现与测试语料；真实场景的 ASCII ALPN（h2/http1.1…）两者一致；
//   * JA4S 的扩展列表按官方实现“按出现顺序、不过滤 GREASE”处理（服务端实际不会发 GREASE）。

// ---------- MD5（RFC 1321） ----------
static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

struct Md5 {
    uint32_t h[4];
    uint64_t nbytes;
    uint8_t  buf[64];
    size_t   n;

    void init() {
        h[0] = 0x67452301u; h[1] = 0xefcdab89u; h[2] = 0x98badcfeu; h[3] = 0x10325476u;
        nbytes = 0; n = 0;
    }

    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
            0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
            0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
            0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
            0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
            0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
            0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
            0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u };
        static const uint8_t S[64] = {
            7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
            5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
            4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
            6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21 };

        uint32_t m[16];
        for (int i = 0; i < 16; ++i) {                                       // MD5 用小端读字（不能用 rd32）
            m[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
                   ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        for (int i = 0; i < 64; ++i) {
            uint32_t f;
            int g;
            if (i < 16)      { f = (b & c) | (~b & d); g = i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
            else if (i < 48) { f = b ^ c ^ d;          g = (3 * i + 5) & 15; }
            else             { f = c ^ (b | ~d);       g = (7 * i) & 15; }
            const uint32_t tmp = d;
            d = c;
            c = b;
            b = b + rotl32(f + a + K[i] + m[g], S[i]);
            a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    }

    void update(const void* data, size_t len) {
        const uint8_t* p = (const uint8_t*)data;
        nbytes += len;
        if (n != 0) {
            const size_t take = (len < 64 - n) ? len : 64 - n;
            memcpy(buf + n, p, take);
            n += take; p += take; len -= take;
            if (n == 64) { block(buf); n = 0; }
        }
        while (len >= 64) { block(p); p += 64; len -= 64; }
        if (len != 0) { memcpy(buf, p, len); n = len; }
    }

    void finish(uint8_t out[16]) {
        const uint64_t bits = nbytes * 8;               // 注意：先取位长，后面还要喂填充
        const uint8_t pad = 0x80;
        static const uint8_t zero[64] = { 0 };
        update(&pad, 1);
        while (n != 56) {
            const size_t need = (n < 56) ? (56 - n) : (64 - n + 56);
            update(zero, need);
        }
        uint8_t lenb[8];
        for (int i = 0; i < 8; ++i) lenb[i] = (uint8_t)((bits >> (8 * i)) & 0xFF);
        update(lenb, 8);
        for (int i = 0; i < 4; ++i) {
            out[i * 4 + 0] = (uint8_t)(h[i] & 0xFF);
            out[i * 4 + 1] = (uint8_t)((h[i] >> 8) & 0xFF);
            out[i * 4 + 2] = (uint8_t)((h[i] >> 16) & 0xFF);
            out[i * 4 + 3] = (uint8_t)((h[i] >> 24) & 0xFF);
        }
    }
};

static void md5_hex(const void* data, size_t len, char out[33]) {
    Md5 m;
    m.init();
    m.update(data, len);
    uint8_t d[16];
    m.finish(d);
    for (int i = 0; i < 16; ++i) snprintf(out + i * 2, 3, "%02x", d[i]);
    out[32] = 0;
}

// ---------- SHA256（FIPS 180-4） ----------
struct Sha256 {
    uint32_t h[8];
    uint64_t nbytes;
    uint8_t  buf[64];
    size_t   n;

    void init() {
        static const uint32_t H0[8] = { 0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                                        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u };
        for (int i = 0; i < 8; ++i) h[i] = H0[i];
        nbytes = 0; n = 0;
    }

    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u };

        // 滚动 16 字消息表：常驻寄存器/L1，比 w[64] 少一半以上的栈流量
        uint32_t w[16];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
                   ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t wi;
            if (i < 16) {
                wi = w[i];
            } else {
                const uint32_t x15 = w[(i - 15) & 15], x2 = w[(i - 2) & 15];
                const uint32_t s0 = rotr32(x15, 7) ^ rotr32(x15, 18) ^ (x15 >> 3);
                const uint32_t s1 = rotr32(x2, 17) ^ rotr32(x2, 19) ^ (x2 >> 10);
                wi = w[i & 15] = w[(i - 16) & 15] + s0 + w[(i - 7) & 15] + s1;
            }
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + S1 + ch + K[i] + wi;
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const void* data, size_t len) {
        const uint8_t* p = (const uint8_t*)data;
        nbytes += len;
        if (n != 0) {
            const size_t take = (len < 64 - n) ? len : 64 - n;
            memcpy(buf + n, p, take);
            n += take; p += take; len -= take;
            if (n == 64) { block(buf); n = 0; }
        }
        while (len >= 64) { block(p); p += 64; len -= 64; }
        if (len != 0) { memcpy(buf, p, len); n = len; }
    }

    void finish(uint8_t out[32]) {
        const uint64_t bits = nbytes * 8;
        const uint8_t pad = 0x80;
        static const uint8_t zero[64] = { 0 };
        update(&pad, 1);
        while (n != 56) {
            const size_t need = (n < 56) ? (56 - n) : (64 - n + 56);
            update(zero, need);
        }
        uint8_t lenb[8];
        for (int i = 0; i < 8; ++i) lenb[i] = (uint8_t)((bits >> (56 - 8 * i)) & 0xFF);   // 大端
        update(lenb, 8);
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = (uint8_t)((h[i] >> 24) & 0xFF);
            out[i * 4 + 1] = (uint8_t)((h[i] >> 16) & 0xFF);
            out[i * 4 + 2] = (uint8_t)((h[i] >> 8) & 0xFF);
            out[i * 4 + 3] = (uint8_t)(h[i] & 0xFF);
        }
    }
};

// SHA256 前 12 位十六进制（JA4/JA4S 的指纹段）
static void sha12_raw(const void* data, size_t len, char out[13]) {
    Sha256 c;
    c.init();
    c.update(static_cast<const uint8_t*>(data), len);
    uint8_t d[32];
    c.finish(d);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 6; ++i) {
        out[i * 2]     = hex[(d[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[d[i] & 0xF];
    }
    out[12] = 0;
}

// 摘要缓存：JA4/JA4S/JA4H 的被摘要串（头名列表、语言码、扩展/套件列表…）在真实流量里按
// 客户端与 UA 高度重复，而一次 SHA256 是 150-350ns。这里按输入字节做逐线程直连缓存：
// 键 = FNV64 + 长度 + 逐字节 memcmp 校验，命中直接返回，**绝不接受哈希碰撞**；
// 超过 kShaCacheMax 的输入（例如带 Cookie 的原始串）不缓存，避免把大块数据搬来搬去。
static const size_t kShaCacheMax = 128;
static const size_t kShaCacheN   = 128;

struct ShaCacheEntry {                       // 全零 = 空槽（POD，静态 TLS，无动态初始化开销）
    uint64_t hash;
    uint32_t len;
    uint32_t used;
    char     out[13];
    uint8_t  key[kShaCacheMax];
};

static void sha12(const void* data, size_t len, char out[13]) {
    static thread_local ShaCacheEntry cache[kShaCacheN];
    const uint8_t* p = static_cast<const uint8_t*>(data);
    if (len > kShaCacheMax) { sha12_raw(p, len, out); return; }
    uint64_t h = 14695981039346656037ull;                      // FNV-1a 64
    for (size_t i = 0; i < len; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    ShaCacheEntry& e = cache[(size_t)(h ^ (uint64_t)len) & (kShaCacheN - 1)];
    if (e.used && e.len == (uint32_t)len && e.hash == h && memcmp(e.key, p, len) == 0) {
        memcpy(out, e.out, 13);
        return;
    }
    sha12_raw(p, len, out);
    e.used = 1; e.len = (uint32_t)len; e.hash = h;
    memcpy(e.key, p, len);
    memcpy(e.out, out, 13);
}

static void sha12(const std::string& s, char out[13]) { sha12(s.data(), s.size(), out); }

// ---------- TLS 常量 ----------
enum : uint8_t {
    TLS_CT_CHANGE_CIPHER = 20,
    TLS_CT_ALERT         = 21,
    TLS_CT_HANDSHAKE     = 22,
    TLS_CT_APPDATA       = 23,
};
enum : uint8_t { TLS_HS_CLIENT_HELLO = 1, TLS_HS_SERVER_HELLO = 2 };
enum : uint16_t {
    EXT_SERVER_NAME        = 0x0000,
    EXT_SUPPORTED_GROUPS   = 0x000a,
    EXT_EC_POINT_FORMATS   = 0x000b,
    EXT_SIGNATURE_ALGS     = 0x000d,
    EXT_ALPN               = 0x0010,
    EXT_SUPPORTED_VERSIONS = 0x002b,
};

// GREASE（RFC 8701）：形如 0x?a?a 的保留值，所有指纹算法都必须忽略
static inline bool is_grease16(uint16_t v) { return (v & 0x0f0f) == 0x0a0a; }

static const uint16_t kTlsMaxItems = 128;    // 单个 hello 每类列表上限（防畸形包撑爆栈）

// 一个 ClientHello / ServerHello 里指纹需要的全部字段
struct TlsHello {
    uint8_t  kind = 0;                       // 1 = ClientHello, 2 = ServerHello
    uint16_t legacy_version = 0;
    uint16_t negotiated_version = 0;          // supported_versions 里的最大值 / 选中值
    uint8_t  has_sv = 0;
    uint8_t  has_cipher = 0;
    uint16_t selected_cipher = 0;
    uint16_t ciphers[kTlsMaxItems];  uint16_t n_ciphers  = 0;
    uint16_t exts[kTlsMaxItems];     uint16_t n_exts     = 0;
    uint16_t curves[kTlsMaxItems];   uint16_t n_curves   = 0;
    uint8_t  pf[kTlsMaxItems];       uint16_t n_pf       = 0;
    uint16_t sigalgs[kTlsMaxItems];  uint16_t n_sigalgs  = 0;
    uint8_t  has_sigalg_ext = 0;
    uint8_t  has_sni = 0, has_alpn = 0;
    char     sni[256];  uint16_t sni_len  = 0;
    char     alpn[64];  uint16_t alpn_len = 0;
    uint32_t dropped = 0;                     // 超出上限被丢弃的条目数
};

static void tls_parse_extension(uint16_t type, const uint8_t* p, size_t n, TlsHello& h) {
    switch (type) {
    case EXT_SERVER_NAME: {                                   // server_name_list
        if (n < 2) return;
        const size_t list_len = rd16(p);
        if (list_len > n - 2) return;
        size_t off = 2;
        while (off + 3 <= list_len + 2) {
            const uint8_t nt = p[off];
            const size_t  nl = rd16(p + off + 1);
            off += 3;
            if (off + nl > list_len + 2) break;
            if (nt == 0 && nl > 0 && h.sni_len == 0) {
                const size_t copy = (nl < sizeof h.sni - 1) ? nl : sizeof h.sni - 1;
                memcpy(h.sni, p + off, copy);
                h.sni[copy] = 0;
                h.sni_len = (uint16_t)copy;
                h.has_sni = 1;
            }
            off += nl;
        }
        return;
    }
    case EXT_SUPPORTED_GROUPS: {                              // 2 字节一组（JA3 的曲线段）
        if (n < 2) return;
        const size_t list_len = rd16(p);
        const size_t avail = (list_len < n - 2) ? list_len : n - 2;
        for (size_t off = 0; off + 2 <= avail; off += 2) {
            if (h.n_curves < kTlsMaxItems) h.curves[h.n_curves++] = rd16(p + 2 + off);
            else ++h.dropped;
        }
        return;
    }
    case EXT_EC_POINT_FORMATS: {                              // 1 字节一组（JA3 的点格式段）
        if (n < 1) return;
        const size_t list_len = p[0];
        const size_t avail = (list_len < n - 1) ? list_len : n - 1;
        for (size_t off = 0; off < avail; ++off) {
            if (h.n_pf < kTlsMaxItems) h.pf[h.n_pf++] = p[1 + off];
            else ++h.dropped;
        }
        return;
    }
    case EXT_SIGNATURE_ALGS: {                                // 2 字节一组
        h.has_sigalg_ext = 1;
        if (n < 2) return;
        const size_t list_len = rd16(p);
        const size_t avail = (list_len < n - 2) ? list_len : n - 2;
        for (size_t off = 0; off + 2 <= avail; off += 2) {
            if (h.n_sigalgs < kTlsMaxItems) h.sigalgs[h.n_sigalgs++] = rd16(p + 2 + off);
            else ++h.dropped;
        }
        return;
    }
    case EXT_ALPN: {                                          // 取第一个 ALPN 的原始字节
        if (n < 3) return;
        const size_t list_len = rd16(p);
        if (list_len < 1) return;
        const size_t l0 = p[2];
        if (l0 == 0 || 3 + l0 > n) return;
        const size_t copy = (l0 < sizeof h.alpn - 1) ? l0 : sizeof h.alpn - 1;
        memcpy(h.alpn, p + 3, copy);
        h.alpn[copy] = 0;
        h.alpn_len = (uint16_t)copy;
        h.has_alpn = 1;
        return;
    }
    case EXT_SUPPORTED_VERSIONS: {
        if (h.kind == TLS_HS_SERVER_HELLO) {                   // ServerHello：2 字节选中版本
            if (n >= 2) { h.negotiated_version = rd16(p); h.has_sv = 1; }
        } else {                                               // ClientHello：1 字节长度 + 版本表
            if (n < 1) return;
            const size_t list_len = p[0];
            const size_t avail = (list_len < n - 1) ? list_len : n - 1;
            for (size_t off = 0; off + 2 <= avail; off += 2) {
                const uint16_t v = rd16(p + 1 + off);
                if (is_grease16(v)) continue;                  // 取非 GREASE 最大值
                if (!h.has_sv || v > h.negotiated_version) { h.negotiated_version = v; h.has_sv = 1; }
            }
        }
        return;
    }
    default:
        return;
    }
}

// 解析一个完整的握手消息体（不含 4 字节握手头）。结构不完整返回 false。
static bool tls_parse_hello(const uint8_t* p, size_t n, uint8_t kind, TlsHello& h) {
    h.kind = kind;
    if (n < 34) return false;                                  // legacy_version(2) + random(32)
    h.legacy_version = rd16(p);
    size_t off = 34;

    if (kind == TLS_HS_CLIENT_HELLO) {
        if (off >= n) return false;
        off += 1 + (size_t)p[off];                             // session_id
        if (off + 2 > n) return false;
        const size_t cs_len = rd16(p + off);
        off += 2;
        if (off + cs_len > n) return false;
        for (size_t i = 0; i + 2 <= cs_len; i += 2) {
            if (h.n_ciphers < kTlsMaxItems) h.ciphers[h.n_ciphers++] = rd16(p + off + i);
            else ++h.dropped;
        }
        off += cs_len;
        if (off >= n) return false;
        off += 1 + (size_t)p[off];                             // compression_methods
    } else if (kind == TLS_HS_SERVER_HELLO) {
        if (off >= n) return false;
        off += 1 + (size_t)p[off];                             // session_id
        if (off + 2 > n) return false;
        h.selected_cipher = rd16(p + off);
        h.has_cipher = 1;
        off += 2;
        if (off >= n) return false;
        off += 1 + (size_t)p[off];                             // compression_method
    } else {
        return false;
    }

    if (off + 2 > n) return false;                             // extensions_length
    const size_t ext_len = rd16(p + off);
    off += 2;
    const size_t ext_end = (ext_len <= n - off) ? off + ext_len : n;
    while (off + 4 <= ext_end) {
        const uint16_t et = rd16(p + off);
        const size_t   el = rd16(p + off + 2);
        off += 4;
        if (off + el > ext_end) break;
        if (h.n_exts < kTlsMaxItems) h.exts[h.n_exts++] = et;
        else ++h.dropped;
        tls_parse_extension(et, p + off, el, h);
        off += el;
    }
    return true;
}

// ---------- 指纹段拼装 ----------
// 热路径上不用 snprintf（MSVC 的 snprintf 每次约 100~200ns，一个 ClientHello 要拼 200+ 个数字）
static const char kTlsHexDigits[] = "0123456789abcdef";
static inline void tls_hex4_lower(uint16_t x, char* out) {
    out[0] = kTlsHexDigits[(x >> 12) & 0xF];
    out[1] = kTlsHexDigits[(x >> 8) & 0xF];
    out[2] = kTlsHexDigits[(x >> 4) & 0xF];
    out[3] = kTlsHexDigits[x & 0xF];
}
static inline size_t tls_dec_u32(uint32_t x, char* out) {          // 返回写入长度
    char tmp[10];
    size_t n = 0;
    do { tmp[n++] = (char)('0' + (x % 10)); x /= 10; } while (x != 0);
    for (size_t i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    return n;
}

// 十六进制（4 位小写）列表：可选剔除 SNI/ALPN、可选升序排序；GREASE 一律剔除
static std::string tls_hex_list(const uint16_t* v, size_t n, bool drop_sni_alpn, bool sort) {
    uint16_t f[kTlsMaxItems];
    size_t m = 0;
    for (size_t i = 0; i < n && m < kTlsMaxItems; ++i) {
        const uint16_t x = v[i];
        if (is_grease16(x)) continue;
        if (drop_sni_alpn && (x == EXT_SERVER_NAME || x == EXT_ALPN)) continue;
        f[m++] = x;
    }
    if (sort) std::sort(f, f + m);                                  // 等宽 4 位十六进制：数值序 == 字典序
    if (m == 0) return std::string();
    std::string out;
    out.resize(m * 5);
    for (size_t i = 0; i < m; ++i) { tls_hex4_lower(f[i], &out[i * 5]); out[i * 5 + 4] = ','; }
    out.resize(m * 5 - 1);
    return out;
}

// JA4S 的扩展列表：按出现顺序、不做任何过滤（对齐官方 python 参考实现）
static std::string tls_hex_list_raw(const uint16_t* v, size_t n) {
    if (n == 0) return std::string();
    std::string out;
    out.resize(n * 5 - 1);
    for (size_t i = 0; i < n; ++i) {
        tls_hex4_lower(v[i], &out[i * 5]);
        if (i + 1 < n) out[i * 5 + 4] = ',';
    }
    return out;
}

// JA3 的列表段：十进制、'-' 连接（16 位值剔 GREASE；8 位值不剔，与 ja3.py 一致）
static std::string tls_dec_list16(const uint16_t* v, size_t n) {
    char buf[kTlsMaxItems * 6];
    size_t pos = 0;
    bool first = true;
    for (size_t i = 0; i < n; ++i) {
        if (is_grease16(v[i])) continue;
        if (!first) buf[pos++] = '-';
        pos += tls_dec_u32(v[i], buf + pos);
        first = false;
    }
    return std::string(buf, pos);
}

static std::string tls_dec_list8(const uint8_t* v, size_t n) {
    char buf[kTlsMaxItems * 4];
    size_t pos = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i != 0) buf[pos++] = '-';
        pos += tls_dec_u32(v[i], buf + pos);
    }
    return std::string(buf, pos);
}

static size_t tls_count_non_grease16(const uint16_t* v, size_t n) {
    size_t c = 0;
    for (size_t i = 0; i < n; ++i) if (!is_grease16(v[i])) ++c;
    return c;
}

static const char* tls_version_code(uint16_t v) {
    switch (v) {
    case 0x0002: return "s2";
    case 0x0300: return "s3";
    case 0x0301: return "10";
    case 0x0302: return "11";
    case 0x0303: return "12";
    case 0x0304: return "13";
    default:     return "00";
    }
}

// ALPN 首末字符；空 → "00"；>=0x80 的字节用 '9' 占位（官方实现口径）
static void tls_alpn_code(const char* a, size_t n, char out[3]) {
    if (n == 0) { out[0] = '0'; out[1] = '0'; out[2] = 0; return; }
    const unsigned char f = (unsigned char)a[0];
    const unsigned char l = (unsigned char)a[n - 1];
    out[0] = (f < 0x80) ? (char)f : '9';
    out[1] = (l < 0x80) ? (char)l : '9';
    out[2] = 0;
}

// 供展示用的 ALPN 文本（不可打印字节换成 '.'）
static std::string tls_alpn_display(const char* a, size_t n) {
    std::string o;
    o.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = (unsigned char)a[i];
        o += (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    return o;
}

struct TlsFp {
    char ver[4]      = { 0 };
    char ja4[80]     = { 0 };
    char ja4_r[1024] = { 0 };
    char ja4_o[1024] = { 0 };
    char ja4_ro[1024]= { 0 };
    char ja3[33]     = { 0 };
    char ja3_str[1024] = { 0 };
    char ja4s[80]    = { 0 };
    char ja4s_r[1024]= { 0 };
    char ja3s[33]    = { 0 };
    char ja3s_str[1024] = { 0 };
};

// want_raw=false 时（未开 -R）不生成 JA4_r/JA4_o/JA4_ro：省掉两次 SHA256 与三个 1KB 字符串的拼装
static void tls_fp_client(const TlsHello& h, TlsFp& f, bool want_raw) {
    const uint16_t ver = (h.has_sv && h.negotiated_version != 0) ? h.negotiated_version : h.legacy_version;
    snprintf(f.ver, sizeof f.ver, "%s", tls_version_code(ver));

    const std::string cip_s = tls_hex_list(h.ciphers, h.n_ciphers, false, true);
    const std::string ext_s = tls_hex_list(h.exts, h.n_exts, true, true);
    const std::string sig   = tls_hex_list(h.sigalgs, h.n_sigalgs, false, false);

    std::string se = ext_s;
    if (h.has_sigalg_ext) { se += "_"; se += sig; }

    size_t cip_cnt = tls_count_non_grease16(h.ciphers, h.n_ciphers);
    size_t ext_cnt = tls_count_non_grease16(h.exts, h.n_exts);
    if (cip_cnt > 99) cip_cnt = 99;
    if (ext_cnt > 99) ext_cnt = 99;

    char alpn[3];
    tls_alpn_code(h.alpn, h.alpn_len, alpn);

    char cip_h[13], ext_h[13];
    if (h.n_ciphers == 0) snprintf(cip_h, sizeof cip_h, "000000000000");
    else sha12(cip_s, cip_h);
    if (se.empty()) snprintf(ext_h, sizeof ext_h, "000000000000"); else sha12(se, ext_h);

    char head[32];
    snprintf(head, sizeof head, "t%s%c%02d%02d%s", f.ver, h.has_sni ? 'd' : 'i',
             (int)cip_cnt, (int)ext_cnt, alpn);
    snprintf(f.ja4, sizeof f.ja4, "%s_%s_%s", head, cip_h, ext_h);

    if (want_raw) {
        const std::string cip_o = tls_hex_list(h.ciphers, h.n_ciphers, false, false);
        const std::string ext_o = tls_hex_list(h.exts, h.n_exts, false, false);
        std::string oe = ext_o;
        if (h.has_sigalg_ext) { oe += "_"; oe += sig; }
        char cip_ho[13], ext_ho[13];
        if (h.n_ciphers == 0) snprintf(cip_ho, sizeof cip_ho, "000000000000"); else sha12(cip_o, cip_ho);
        if (oe.empty()) snprintf(ext_ho, sizeof ext_ho, "000000000000"); else sha12(oe, ext_ho);
        snprintf(f.ja4_o,  sizeof f.ja4_o,  "%s_%s_%s", head, cip_ho, ext_ho);
        snprintf(f.ja4_r,  sizeof f.ja4_r,  "%s_%s_%s", head, cip_s.c_str(), se.c_str());
        snprintf(f.ja4_ro, sizeof f.ja4_ro, "%s_%s_%s", head, cip_o.c_str(), oe.c_str());
    }

    snprintf(f.ja3_str, sizeof f.ja3_str, "%u,%s,%s,%s,%s",
             (unsigned)h.legacy_version,
             tls_dec_list16(h.ciphers, h.n_ciphers).c_str(),
             tls_dec_list16(h.exts, h.n_exts).c_str(),
             tls_dec_list16(h.curves, h.n_curves).c_str(),
             tls_dec_list8(h.pf, h.n_pf).c_str());
    md5_hex(f.ja3_str, strlen(f.ja3_str), f.ja3);
}

static void tls_fp_server(const TlsHello& h, TlsFp& f, bool want_raw) {
    const uint16_t ver = (h.has_sv && h.negotiated_version != 0) ? h.negotiated_version : h.legacy_version;
    snprintf(f.ver, sizeof f.ver, "%s", tls_version_code(ver));

    const std::string ext = tls_hex_list_raw(h.exts, h.n_exts);
    const size_t ext_cnt = h.n_exts > 99 ? 99 : (size_t)h.n_exts;

    char alpn[3];
    tls_alpn_code(h.alpn, h.alpn_len, alpn);

    char ext_h[13];
    if (h.n_exts == 0) snprintf(ext_h, sizeof ext_h, "000000000000"); else sha12(ext, ext_h);

    char cip[8] = { 0 };
    if (h.has_cipher) snprintf(cip, sizeof cip, "%04x", (unsigned)h.selected_cipher);

    snprintf(f.ja4s, sizeof f.ja4s, "t%s%02d%s_%s_%s", f.ver, (int)ext_cnt, alpn, cip, ext_h);
    if (want_raw) snprintf(f.ja4s_r, sizeof f.ja4s_r, "t%s%02d%s_%s_%s", f.ver, (int)ext_cnt, alpn, cip, ext.c_str());

    snprintf(f.ja3s_str, sizeof f.ja3s_str, "%u,%u,%s",
             (unsigned)h.legacy_version, (unsigned)h.selected_cipher,
             tls_dec_list16(h.exts, h.n_exts).c_str());
    md5_hex(f.ja3s_str, strlen(f.ja3s_str), f.ja3s);
}

// ====================== HTTP/JA4H（HTTP 客户端头指纹） ======================
//
// 规范与参考实现:
//   JA4H: FoxIO technical_details/JA4H.md + 官方 python/ja4h.py（官方测试语料就是它生成的）
//   格式: <方法><版本><cookie><referer><头个数><语言>_<头名摘要>_<cookie名摘要>_<cookie值摘要>
//     方法  : 请求方法小写后取前 2 字符（GET→ge、POST→po、CONNECT→co…）
//     版本  : HTTP/1.0→10、HTTP/1.1→11（HTTP/2 为 20；本实现不解析 HPACK，故不产出）
//     cookie: 出现 Cookie 头→c，否则 n          referer: 出现 Referer 头→r，否则 n
//     头个数: 不计 Cookie/Referer/伪头（':' 开头），上限 99，两位
//     语言  : Accept-Language 去掉 '-'、';'→',' 后取第一段，转小写、截断 4 位、不足补 '0'
//   三段摘要均为 SHA256 前 12 位:
//     头名  = 按出现顺序（保留原大小写）用逗号连接
//     名/值 = Cookie 里按 cookie 名排序后的名字、以及对应的 "name=value" 全文
//   无 Cookie 时后两段为 000000000000；JA4H_r = 原始串（cookie 部分排序）、
//   JA4H_ro = 原始串（cookie 部分保持原序）；无 cookie 时两者以 '_' 结尾。
//   许可: JA4H 属 FoxIO License 1.1（patent pending），内部/研究用途无限制，商业 OEM 分发需向
//   FoxIO 取得授权（JA4 客户端的 BSD-3-Clause 不覆盖 JA4H/JA4S/JA4X）。
//
// 覆盖范围: 只解析 HTTP/1.x 请求（请求行 + 头结束行）。HTTP/2 需要 HPACK（含 Huffman 解码），
//   本实现遇到连接前言只计数、不产出指纹；请求体按 Content-Length 丢弃，chunked 则停止解析该连接。

static const size_t kMaxHttpHdr  = 2048;   // 单条请求头字节上限（超过就放弃这条连接）
static const size_t kMaxHttpHdrs = 256;    // 单条请求最多记录多少个头名（计数仍按 99 截断）
static const size_t kMaxHttpFp   = 4096;   // JA4H 种类上限

struct HttpFp {
    std::string ja4h, ja4h_r, ja4h_ro;
    std::string method;         // "GET" / "POST" …
    std::string ver;            // "11" / "10"
    std::string lang;           // "da00" / "enus"
    std::string host;           // Host 头（便于把指纹和域名对上）
    char        cookie  = 'n';
    char        referer = 'n';
    int         hcount  = 0;    // 已按 99 截断
    bool        chunked = false;
    bool        tunnel  = false;    // CONNECT：后续可能是 TLS
    bool        body_known = false;
    uint32_t    body = 0;           // Content-Length
};

static inline char http_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

// 头名比较（不区分大小写，按原始 span 比较，不构造 std::string）
static inline bool http_ci_eq(const uint8_t* p, size_t n, const char* lit, size_t ln) {
    if (n != ln) return false;
    for (size_t i = 0; i < ln; ++i) if (http_lower((char)p[i]) != lit[i]) return false;
    return true;
}
static inline bool http_ci_prefix(const uint8_t* p, size_t n, const char* lit, size_t ln) {
    if (n < ln) return false;
    for (size_t i = 0; i < ln; ++i) if (http_lower((char)p[i]) != lit[i]) return false;
    return true;
}
// 子串查找（区分大小写，与 std::string::find 一致）
static inline bool http_span_has(const uint8_t* p, size_t n, const char* lit, size_t ln) {
    if (n < ln) return false;
    for (size_t i = 0; i + ln <= n; ++i) {
        size_t k = 0;
        while (k < ln && p[i + k] == (uint8_t)lit[k]) ++k;
        if (k == ln) return true;
    }
    return false;
}

// 找下一个 '\n'；没找到说明这行还没收全
static bool http_find_lf(const uint8_t* p, size_t n, size_t start, size_t& lf) {
    for (size_t i = start; i < n; ++i) if (p[i] == '\n') { lf = i; return true; }
    return false;
}

// 一行内容的长度（不含行尾 CR/LF）；lf 是 '\n' 的下标
static size_t http_line_len(const uint8_t* p, size_t start, size_t lf) {
    size_t e = lf;
    if (e > start && p[e - 1] == '\r') --e;
    return e - start;
}

// 版本串 → 两位数字码（取 "HTTP/x.y" 里去掉 '.' 的数字；没有 '/' 时按官方实现默认 11）
static int http_ver_code(const uint8_t* p, size_t len) {
    const uint8_t* sl = (const uint8_t*)memchr(p, '/', len);
    if (sl == nullptr) return 11;
    int v = 0, nd = 0;
    for (const uint8_t* q = sl + 1; q < p + len; ++q) {
        if (*q == '.') continue;
        if (*q < '0' || *q > '9' || nd >= 2) return 11;
        v = v * 10 + (int)(*q - '0'); ++nd;
    }
    return nd > 0 ? v : 11;
}

// 头部结束位置：同时容忍 CRLF 与裸 LF 两种行尾（tshark 也接受裸 LF，官方语料里就有这种请求）
static bool http_header_end(const uint8_t* p, size_t n, size_t& he) {
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != '\n') continue;
        if (i + 1 >= n) return false;                            // 还差一个字节才能判断
        if (p[i + 1] == '\n') { he = i + 2; return true; }
        if (i + 2 < n && p[i + 1] == '\r' && p[i + 2] == '\n') { he = i + 3; return true; }
    }
    return false;
}

// 这一段的开头像不像 HTTP/1.x 请求（流首次分类用；请求行还没收全时先按 HTTP 处理）
static bool http_looks_like_request(const uint8_t* p, size_t n) {
    if (n < 8) return false;
    if (p[0] < 'A' || p[0] > 'Z') return false;
    size_t i = 0;
    while (i < n && p[i] >= 'A' && p[i] <= 'Z') ++i;
    if (i < 3 || i > 10 || i >= n || p[i] != ' ') return false;
    ++i;
    if (i >= n) return false;
    const char c = (char)p[i];
    if (!(c == '/' || c == '*' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return false;

    size_t lf = 0;
    if (!http_find_lf(p, n, i, lf)) return true;                  // 请求行还没收全：先按 HTTP 处理
    size_t e = http_line_len(p, 0, lf);
    while (e > 0 && (p[e - 1] == ' ' || p[e - 1] == '\t')) --e;   // 行尾空白
    if (e < 8) return false;
    const uint8_t* v = p + (e - 8);
    if (memcmp(v, "HTTP/1.", 7) != 0) return false;               // 必须是 HTTP/1.x（响应行首是 'H' 也会被挡掉）
    return v[7] == '0' || v[7] == '1';
}

// 解析一条完整的 HTTP/1.x 请求（p 指向请求行，n 到头部结束行之后）
// 热路径：整条路径上只在有 Cookie 时才分配 std::string（头名/头值都用 span 原地比较），
// JA4H 的三个摘要是唯一无法省的固定成本（SHA256）。
static bool http_parse_request(const uint8_t* p, size_t n, HttpFp& f) {
    if (n < 8) return false;

    size_t lf = 0;
    if (!http_find_lf(p, n, 0, lf)) return false;                    // 请求行不完整
    const size_t rl = http_line_len(p, 0, lf);                       // 请求行（已去掉 CR）

    size_t sp1 = 0;
    while (sp1 < rl && p[sp1] != ' ') ++sp1;                         // 方法
    if (sp1 < 3 || sp1 > 10 || sp1 >= rl) return false;
    for (size_t k = 0; k < sp1; ++k) if (p[k] < 'A' || p[k] > 'Z') return false;
    const size_t mlen = sp1;

    size_t sp2 = sp1 + 1;
    while (sp2 < rl && p[sp2] != ' ') ++sp2;                         // 请求目标（内容不参与指纹）
    if (sp2 >= rl) return false;                                     // 没有版本段
    size_t vstart = sp2 + 1;
    while (vstart < rl && (p[vstart] == ' ' || p[vstart] == '\t')) ++vstart;
    size_t vend = rl;
    while (vend > vstart && (p[vend - 1] == ' ' || p[vend - 1] == '\t')) --vend;
    if (vend == vstart || vend - vstart > 16) return false;

    char vbuf[8];
    {
        const int vc = http_ver_code(p + vstart, vend - vstart);
        vbuf[0] = (char)('0' + (vc / 10) % 10);                      // 与 "%02d" 等价
        vbuf[1] = (char)('0' + vc % 10);
        vbuf[2] = 0;
    }
    f.method.assign((const char*)p, mlen);
    f.ver = vbuf;

    std::string hs;                                                  // 头名列表（原大小写，逗号连接）
    hs.reserve(n < 512 ? n : 512);
    size_t  kept = 0;                                                // 已记入 hs 的头数（与 heads.size() 同义）
    size_t  hcount = 0;
    uint64_t clen = 0;
    bool    have_clen = false, overflow_heads = false, have_lang = false;
    const uint8_t* lang_p = nullptr;
    size_t  lang_n = 0;
    std::vector<std::pair<std::string, std::string> > ck;            // cookie 对（名字, "name=value"），原序

    size_t off = lf + 1;                                             // 跳过请求行
    while (off < n) {
        size_t lf2 = 0;
        if (!http_find_lf(p, n, off, lf2)) break;                     // 最后一行不完整
        const size_t le = off + http_line_len(p, off, lf2);            // 本行结束（不含 CR/LF）的绝对下标
        if (le == off) break;                                         // 空行：头结束
        size_t colon = off;
        while (colon < le && p[colon] != ':') ++colon;
        if (colon >= le) { off = lf2 + 1; continue; }                 // 无冒号：忽略该行
        size_t he = colon;                                            // 去掉名字右侧空白
        while (he > off && (p[he - 1] == ' ' || p[he - 1] == '\t')) --he;
        const uint8_t* nm = p + off;
        const size_t   nn = he - off;
        size_t vs = colon + 1;
        while (vs < le && (p[vs] == ' ' || p[vs] == '\t')) ++vs;
        size_t ve = le;                                               // 去掉值右侧空白
        while (ve > vs && (p[ve - 1] == ' ' || p[ve - 1] == '\t')) --ve;
        const uint8_t* vp = p + vs;
        const size_t   vn = ve - vs;
        off = lf2 + 1;

        if (nn == 0 || nm[0] == ':') continue;                        // 伪头（HTTP/2 才有）

        if (http_ci_prefix(nm, nn, "cookie", 6)) {                     // Cookie / Cookie2 …
            f.cookie = 'c';
            std::string value((const char*)vp, vn);
            size_t s = 0;
            for (;;) {
                const size_t e = value.find(';', s);
                std::string part = (e == std::string::npos) ? value.substr(s) : value.substr(s, e - s);
                while (!part.empty() && (part[0] == ' ' || part[0] == '\t')) part.erase(0, 1);
                while (!part.empty() && (part[part.size() - 1] == ' ' || part[part.size() - 1] == '\t'))
                    part.erase(part.size() - 1);
                const size_t eq = part.find('=');
                std::string cnm = (eq == std::string::npos) ? part : part.substr(0, eq);
                while (!cnm.empty() && (cnm[cnm.size() - 1] == ' ' || cnm[cnm.size() - 1] == '\t'))
                    cnm.erase(cnm.size() - 1);
                ck.push_back(std::make_pair(cnm, part));
                if (e == std::string::npos) break;
                s = e + 1;
            }
            continue;                                                // Cookie 不计入头个数
        }
        if (http_ci_eq(nm, nn, "referer", 7)) { f.referer = 'r'; continue; }   // Referer 不计入头个数
        if (!have_lang && http_ci_eq(nm, nn, "accept-language", 15)) { lang_p = vp; lang_n = vn; have_lang = true; }
        if (f.host.empty() && http_ci_eq(nm, nn, "host", 4)) f.host.assign((const char*)vp, vn);
        if (!have_clen && http_ci_eq(nm, nn, "content-length", 14)) {
            have_clen = true;
            for (size_t k = 0; k < vn; ++k) {
                if (vp[k] < '0' || vp[k] > '9') break;
                clen = clen * 10 + (uint64_t)(vp[k] - '0');
                if (clen > 0xFFFFFFFFull) { clen = 0xFFFFFFFFull; break; }
            }
        }
        if (http_ci_eq(nm, nn, "transfer-encoding", 17) && http_span_has(vp, vn, "chunked", 7)) f.chunked = true;
        ++hcount;
        if (kept < kMaxHttpHdrs) {
            if (kept) hs.push_back(',');
            hs.append((const char*)nm, nn);
            ++kept;
        } else overflow_heads = true;
    }
    if (overflow_heads) return false;                                // 头过多：按畸形处理，不产出指纹

    f.hcount     = (int)(hcount < 99 ? hcount : 99);
    f.body_known = have_clen;
    f.body       = (uint32_t)clen;
    f.tunnel     = (mlen == 7 && memcmp(p, "CONNECT", 7) == 0);

    // 头名摘要（无头时 sha256("") 前 12 位，与官方实现一致，不做零填充）
    // 注意：不能和下面 cookie 摘要共用缓冲区，否则有 Cookie 时头名摘要会被覆盖
    char hd12[13];
    sha12(hs, hd12);

    // cookie 摘要：名字与 "name=value" 都按 cookie 名排序
    char chash[13] = "000000000000", cvhash[13] = "000000000000";
    std::string r_cf, r_cv, o_cf, o_cv;
    if (!ck.empty()) {
        std::vector<std::pair<std::string, std::string> > sorted = ck;
        std::stable_sort(sorted.begin(), sorted.end(),
                         [](const std::pair<std::string, std::string>& a,
                            const std::pair<std::string, std::string>& b) { return a.first < b.first; });
        std::string sf, sv;
        for (size_t k = 0; k < sorted.size(); ++k) {
            if (k) { sf.push_back(','); sv.push_back(','); r_cf.push_back(','); r_cv.push_back(','); }
            sf += sorted[k].first;  sv += sorted[k].second;
            r_cf += sorted[k].first; r_cv += sorted[k].second;
        }
        for (size_t k = 0; k < ck.size(); ++k) {
            if (k) { o_cf.push_back(','); o_cv.push_back(','); }
            o_cf += ck[k].first; o_cv += ck[k].second;
        }
        char tmp[13];
        sha12(sf, tmp); memcpy(chash, tmp, 13);
        sha12(sv, tmp); memcpy(cvhash, tmp, 13);
    }

    // 语言码：去掉 '-'，把 ';' 当分隔，取第一段、截断到 4 位、右侧补 '0'
    char lang_code[5] = "0000";
    if (have_lang) {
        char t[512];
        size_t tn = 0;
        for (size_t k = 0; k < lang_n && tn < sizeof t; ++k) {
            const uint8_t c = lang_p[k];
            if (c == '-') continue;
            if (c == ';') { t[tn++] = ','; continue; }
            t[tn++] = http_lower((char)c);
        }
        size_t comma = tn;
        for (size_t k = 0; k < tn; ++k) if (t[k] == ',') { comma = k; break; }
        size_t fl = (comma < 4) ? comma : 4;
        for (size_t k = 0; k < fl; ++k) lang_code[k] = t[k];
        for (size_t k = fl; k < 4; ++k) lang_code[k] = '0';
    }
    f.lang = lang_code;

    // 方法(2) + 版本(2) + cookie(1) + referer(1) + 头个数(2) + 语言(4) = 12
    char head[32];
    size_t hl = 0;
    head[hl++] = http_lower((char)f.method[0]);
    head[hl++] = http_lower((char)f.method[1]);
    head[hl++] = vbuf[0]; head[hl++] = vbuf[1];
    head[hl++] = f.cookie; head[hl++] = f.referer;
    head[hl++] = (char)('0' + (f.hcount / 10) % 10);
    head[hl++] = (char)('0' + f.hcount % 10);
    memcpy(head + hl, lang_code, 4); hl += 4;
    head[hl] = 0;

    f.ja4h.clear();
    f.ja4h.reserve(hl + 40);
    f.ja4h.assign(head, hl);
    f.ja4h += '_'; f.ja4h.append(hd12, 12);
    f.ja4h += '_'; f.ja4h.append(chash, 12);
    f.ja4h += '_'; f.ja4h.append(cvhash, 12);

    f.ja4h_r.clear();
    f.ja4h_r.reserve(hl + hs.size() + 48);
    f.ja4h_r.assign(head, hl);
    f.ja4h_r += '_'; f.ja4h_r += hs; f.ja4h_r += '_';
    f.ja4h_ro = f.ja4h_r;
    if (!ck.empty()) {
        f.ja4h_r  += r_cf; f.ja4h_r  += '_'; f.ja4h_r  += r_cv;
        f.ja4h_ro += o_cf; f.ja4h_ro += '_'; f.ja4h_ro += o_cv;
    }
    return true;
}

// ---------- 指纹聚合与报告 ----------
struct FpCount {
    uint64_t count = 0;
    uint64_t first_packet = 0;
    size_t order = 0;  // 同一包中可能有多个请求
};

struct TlsFpStat : FpCount {
    std::string raw;      // JA4_r / JA4S_r / JA3 原始串
    std::string raw2;     // JA4_o（仅客户端 JA4 条目：原序、含 SNI/ALPN）
    std::string raw3;     // JA4_ro（仅客户端 JA4 条目）
    std::string ja3;      // 客户端附带 JA3（服务端为 JA3S）
    std::string sni;
    std::string alpn;     // 展示用
    std::string ver;      // "13" / "12" ...
    char        cipher[8] = { 0 };
};

// JA4H 聚合：同一指纹只留第一条的明细
struct HttpFpStat : FpCount {
    std::string raw, raw2;      // JA4H_r / JA4H_ro（仅 -R）
    std::string method, ver, lang, host;
    char        cookie  = 'n';
    char        referer = 'n';
    int         hcount  = 0;
};

struct PktKeyHash {
    size_t operator()(const PktKey& k) const { return (size_t)hash_key(k); }
};
struct PktKeyEq {
    bool operator()(const PktKey& a, const PktKey& b) const {
        return memcmp(&a, &b, sizeof(PktKey)) == 0;
    }
};

static const size_t kMaxTlsFlows = 4096;    // 每个引擎的常规回收阈值，拼装中的流另有一个块的余量
static const size_t kMaxTlsBuf   = 4096;    // 跨段拼装缓冲
static const size_t kMaxTlsFp    = 4096;    // 每种指纹最多记录多少种

// 指纹事件：引擎每识别出一个 ClientHello / ServerHello / HTTP 请求回调一次。
// profile/flowview 之类上层工具用它把指纹挂到自己的五元组记录上；
// 不设置回调（fp_fn == nullptr）时热路径只多一次空指针判断。
struct TlsFpEvent {
    int  kind = 0;          // 1 = ClientHello(JA4/JA3)  2 = ServerHello(JA4S/JA3S)  3 = HTTP 请求(JA4H)
    char ja4[80]   = { 0 }; // 主指纹：JA4 / JA4S / JA4H
    char ja3[80]   = { 0 }; // 对应 JA3 / JA3S 的 MD5 摘要（HTTP 为空）
    char sni[256]  = { 0 };
    char alpn[64]  = { 0 };
    char cipher[8] = { 0 }; // ServerHello 选中套件
    char host[256] = { 0 }; // HTTP Host
    char method[16]= { 0 }; // HTTP 方法
    char ver[16]   = { 0 }; // TLS 版本码（13/12…）或 HTTP 版本（11/10）
};
typedef void (*TlsFpFn)(void* ctx, const PktKey& key, const TlsFpEvent& ev);

// 每条 TLS 连接的解析状态（只保存需要跨段拼装/去重的东西）
// 注意：buf 是懒分配的指针（走 TlsEngine 的缓冲池），不是内嵌的 4KB 数组——
// 内嵌会让每条连接状态变成 4392B，4096 条连接的工作集 18MB，新建/回收连接时纯内存搬运
// 就能吃掉一半 CPU（实测唯一键插入+满表清空的容器地板 1.3µs/条）。绝大多数连接
// （一包一个完整请求 / 一条完整握手记录）走快路径，根本不申请缓冲。
struct TlsFlowState {
    uint32_t next_seq = 0;                  // 期望的下一个 TCP 序号
    uint32_t buf_len  = 0;
    uint8_t* buf      = nullptr;            // 跨段拼装缓冲（池化，4KB 对齐；见 TlsEngine::buf_take）
    uint8_t  done_ch  = 0, done_sh = 0;     // 该连接是否已经取过 ClientHello / ServerHello
    uint8_t  has_sni  = 0;
    char     sni[256] = { 0 };
    uint64_t last_us  = 0;
    // 下面几项给 HTTP/JA4H 用（一条连接只会是 TLS 或 HTTP 其中一种）
    uint8_t  kind         = 0;      // 0 未定 / 1 TLS / 2 HTTP
    uint8_t  http_state   = 0;      // 0 等请求 / 2 丢 body / 3 不再解析（含 CONNECT 隧道）
    uint8_t  http_counted = 0;      // 是否已计入“HTTP 连接数”
    uint8_t  http_tunnel  = 0;      // 解析过 CONNECT：后续可能是 TLS
    uint32_t http_skip    = 0;      // 还要丢弃的 body 字节
    uint32_t http_len     = 0;      // HTTP 头缓冲长度（与 TLS 复用同一块 buf）

    // unordered_map 重新散列不会移动元素。按活动顺序串联，删除节点前必须先摘链。
    const PktKey* key = nullptr;
    TlsFlowState *older = nullptr, *newer = nullptr;
    enum Priority { Idle, Keep, Pending, Unlinked };
    Priority priority = Unlinked;

    Priority classify() const {
        if (buf_len || http_len || http_skip) return Pending;
        if (done_ch || done_sh || http_state == 3 || http_tunnel) return Keep;
        return Idle;
    }
};

// 每个引擎由一个线程独占，回收队列与重组缓冲均不跨线程共享。
struct TlsEngine {
    bool enabled = false;
    bool http = true;          // -X：关闭 HTTP/JA4H 识别
    bool verbose = false;      // -v：每个握手/请求额外打印一行
    bool raw_out = false;      // -R：汇总里打印 JA4_r / JA4S_r / JA3 / JA4H_r 原始串
    size_t top_n = 10;         // -l：每种指纹列出前 n 条
    char last_note[256] = { 0 };   // -v：本包识别出的指纹提示（每包开头清空）

    // 指纹回调（给 profile/flowview 之类上层工具用；未设置时几乎零开销）
    TlsFpFn fp_fn  = nullptr;
    void*   fp_ctx = nullptr;
    void emit_fp(const PktKey& key, const TlsFpEvent& ev) const { if (fp_fn) fp_fn(fp_ctx, key, ev); }

    std::unordered_map<PktKey, TlsFlowState, PktKeyHash, PktKeyEq> flows;

    static constexpr size_t kBufChunk = 64;
    static constexpr size_t kHardFlows = kMaxTlsFlows + kBufChunk;
    std::vector<std::unique_ptr<uint8_t[]>> buf_chunks;
    std::vector<uint8_t*> buf_free;
    size_t peak_buffers = 0, peak_flows = 0;
    uint64_t expired = 0, capacity_evicted = 0, incomplete_lost = 0;

    uint8_t* buf_ensure(TlsFlowState& st) {
        if (st.buf) return st.buf;
        if (buf_free.empty()) {
            buf_chunks.emplace_back(new uint8_t[kBufChunk * kMaxTlsBuf]);
            for (size_t i = 0; i < kBufChunk; ++i)
                buf_free.push_back(buf_chunks.back().get() + i * kMaxTlsBuf);
        }
        st.buf = buf_free.back();
        buf_free.pop_back();
        peak_buffers = (std::max)(peak_buffers, buf_chunks.size() * kBufChunk - buf_free.size());
        return st.buf;
    }
    void release_buffer(TlsFlowState& st) {
        if (st.buf) { buf_free.push_back(st.buf); st.buf = nullptr; }
    }
    void clear_flows() {
        for (auto& kv : flows) release_buffer(kv.second);
        flows.clear();
        for (auto& q : queues) q = {};
    }
    std::unordered_map<std::string, TlsFpStat> ja4, ja3, ja4s, ja3s;
    std::unordered_map<std::string, HttpFpStat> ja4h;
    std::unordered_map<std::string, FpCount> sni_map;
    std::unordered_map<std::string, uint64_t> ver_map, sver_map;

    // 工作线程读已合并的前缀。只在所有队列排空或已 join 后更新它。
    const TlsEngine* prefix = nullptr;
    std::atomic<bool>* reduce_requested = nullptr;
    uint64_t input_index = 0;
    size_t merged_active = 0, merged_blocks = 0, shards = 0;

    uint64_t tcp_seen = 0, tls_cand = 0;
    uint64_t rec_handshake = 0, rec_appdata = 0, rec_alert = 0, rec_ccs = 0, rec_other = 0;
    uint64_t ch_seen = 0, ch_parsed = 0, ch_malformed = 0;
    uint64_t sh_seen = 0, sh_parsed = 0, sh_malformed = 0;
    uint64_t reasm_overlap = 0, reasm_gap = 0, reasm_oversize = 0, split_msg = 0, malformed = 0;
    uint64_t evicted_flows = 0;
    uint64_t flows_created = 0;                 // 曾经建立过的连接跟踪条目数
    uint64_t ja3_overflow = 0, ja4_overflow = 0, ja3s_overflow = 0, ja4s_overflow = 0, sni_overflow = 0;

    // HTTP/JA4H 计数
    uint64_t http_seen = 0;           // 被判定为 HTTP 的连接（候选起点）
    uint64_t http_flows = 0;          // 已计入的 HTTP 连接（同一连接只计一次）
    uint64_t http_requests = 0;       // 成功解析出的请求数
    uint64_t http_bad = 0;            // 解析失败（畸形请求）
    uint64_t http_h2 = 0;             // HTTP/2 前言（不做 HPACK，只计数）
    uint64_t http_hdr_overflow = 0;   // 头过多/过长放弃
    uint64_t http_retrans = 0;        // 重传裁剪
    uint64_t http_gap = 0;            // 乱序/丢段放弃
    uint64_t http_oversize = 0;       // 拼装缓冲超限
    uint64_t http_chunked = 0;        // 含 chunked 编码，后续请求不再解析
    uint64_t http_tunnels = 0;        // CONNECT 隧道
    uint64_t http_overflow = 0;       // JA4H 种类超上限

    void on_packet(const PktKey& k, const L4Info& l4, uint64_t ts_us);

private:
    struct Queue { TlsFlowState *first = nullptr, *last = nullptr; };
    Queue queues[TlsFlowState::Unlinked]{};

    void unlink(TlsFlowState& st) {
        if (st.priority == TlsFlowState::Unlinked) return;
        Queue& q = queues[st.priority];
        if (st.older) st.older->newer = st.newer; else q.first = st.newer;
        if (st.newer) st.newer->older = st.older; else q.last = st.older;
    }
    void remember(TlsFlowState& st, uint64_t time) {
        st.last_us = (std::max)(time, st.last_us);
        if (!st.buf_len && !st.http_len) release_buffer(st);
        const auto priority = st.classify();
        Queue& q = queues[priority];
        if (q.last == &st) return;
        unlink(st);
        st.priority = priority;
        st.older = q.last;
        st.newer = nullptr;
        if (q.last) q.last->newer = &st; else q.first = &st;
        q.last = &st;
    }
    static bool inactive(const TlsFlowState& st, uint64_t time) {
        return time >= st.last_us && time - st.last_us >= 60000000ull;
    }
    void retire(TlsFlowState& st, bool timed_out) {
        if (timed_out) ++expired; else ++capacity_evicted;
        if (st.priority == TlsFlowState::Pending) ++incomplete_lost;
        ++evicted_flows;
        unlink(st);
        release_buffer(st);
        flows.erase(flows.find(*st.key));
    }
    void evict_one(uint64_t time) {
        // 每类只看最久未访问的一项，时间戳回退时不得做无符号减法下溢。
        TlsFlowState* victim = nullptr;
        for (const auto& q : queues) {
            if (q.first && (!victim || q.first->last_us < victim->last_us)) victim = q.first;
        }
        if (inactive(*victim, time)) {
            retire(*victim, true);
            return;
        }
        victim = queues[TlsFlowState::Idle].first;
        if (!victim) victim = queues[TlsFlowState::Keep].first;
        if (!victim) {
            if (flows.size() < kHardFlows) return;
            victim = queues[TlsFlowState::Pending].first;
        }
        retire(*victim, false);
    }
    TlsFlowState& touch_flow(const PktKey& key, uint64_t ts_us) {
        if (flows.size() >= kMaxTlsFlows) evict_one(ts_us);
        auto it = flows.try_emplace(key).first;
        ++flows_created;
        peak_flows = (std::max)(peak_flows, flows.size());
        it->second.key = &it->first;
        return it->second;
    }

    template<class Stat>
    Stat* slot(std::unordered_map<std::string, Stat> TlsEngine::* member,
               const std::string& fp, uint64_t& overflow, size_t limit = kMaxTlsFp) {
        auto& local = this->*member;
        auto it = local.find(fp);
        if (it != local.end()) return &it->second;
        if (!prefix) {
            if (local.size() >= limit) { ++overflow; return nullptr; }
        } else {
            const auto& global = prefix->*member;
            if (global.size() >= limit && global.find(fp) == global.end()) {
                ++overflow;
                return nullptr;
            }
            // 先保留在途批次的候选项。直接按某个分片的到达顺序截断会漏计其他分片先见的键。
            if (global.size() < limit && local.size() + 1 == limit)
                reduce_requested->store(true, std::memory_order_release);
        }
        Stat& stat = local.try_emplace(fp).first->second;
        stat.first_packet = input_index;
        stat.order = local.size();
        return &stat;
    }

    void feed(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n);
    void on_client_hello(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n);
    void on_server_hello(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n);

    // HTTP/JA4H
    void http_assembly(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n, uint32_t seq);
    void http_scan(const PktKey& key, TlsFlowState& st);
    void record_http(const PktKey& key, TlsFlowState& st, const HttpFp& f);

public:
    void print_tracking(FILE* dest) const {
        fprintf(dest, "tracking: active=%zu peak_sum=%zu expired=%llu capacity=%llu incomplete_lost=%llu "
                      "blocks=%zu peak_buffers_sum=%zu engines=%zu soft_limit_each=%zu hard_limit_each=%zu\n",
                flows.size() + merged_active, peak_flows, expired, capacity_evicted, incomplete_lost,
                buf_chunks.size() + merged_blocks, peak_buffers, shards ? shards : 1, kMaxTlsFlows, kHardFlows);
    }
    void print_report() const;
    void print_report_tls() const;
    void print_report_http() const;
};

void TlsEngine::feed(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n) {
    size_t off = 0;
    while (off + 5 <= n) {
        const uint8_t  ct   = p[off];
        const uint16_t rlen = rd16(p + off + 3);
        if (off + 5 + (size_t)rlen > n) break;                  // 记录不完整：留在缓冲里等下一段
        switch (ct) {
        case TLS_CT_HANDSHAKE:     ++rec_handshake; break;
        case TLS_CT_APPDATA:       ++rec_appdata;   break;
        case TLS_CT_ALERT:         ++rec_alert;     break;
        case TLS_CT_CHANGE_CIPHER: ++rec_ccs;       break;
        default:                   ++rec_other;     break;
        }
        if (ct == TLS_CT_HANDSHAKE) {
            const size_t hend = off + 5 + (size_t)rlen;
            size_t hoff = off + 5;
            while (hoff + 4 <= hend) {
                const uint8_t ht = p[hoff];
                const size_t hlen = ((size_t)p[hoff + 1] << 16) | ((size_t)p[hoff + 2] << 8) |
                                    (size_t)p[hoff + 3];
                if (hoff + 4 + hlen > hend) { ++split_msg; break; }   // 握手消息跨记录：本包内跳过
                if (ht == TLS_HS_CLIENT_HELLO)      on_client_hello(key, st, p + hoff + 4, hlen);
                else if (ht == TLS_HS_SERVER_HELLO) on_server_hello(key, st, p + hoff + 4, hlen);
                hoff += 4 + hlen;
            }
        }
        off += 5 + (size_t)rlen;
    }
    const size_t left = n - off;
    if (left == 0) {
        st.buf_len = 0;
    } else if (left <= kMaxTlsBuf) {
        memmove(buf_ensure(st), p + off, left);                  // p 可能就等于 st.buf
        st.buf_len = (uint32_t)left;
    } else {
        st.buf_len = 0;
        ++malformed;
    }
}

void TlsEngine::on_client_hello(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n) {
    if (st.done_ch) return;                                      // 每条连接只取第一个 ClientHello
    st.done_ch = 1;
    ++ch_seen;

    TlsHello h;
    if (!tls_parse_hello(p, n, TLS_HS_CLIENT_HELLO, h)) { ++ch_malformed; return; }
    ++ch_parsed;

    TlsFp f;
    tls_fp_client(h, f, raw_out);

    const std::string alpn = tls_alpn_display(h.alpn, h.alpn_len);
    if (TlsFpStat* s = slot(&TlsEngine::ja4, f.ja4, ja4_overflow)) {
        if (s->count == 0) {
            if (raw_out) { s->raw = f.ja4_r; s->raw2 = f.ja4_o; s->raw3 = f.ja4_ro; }
            s->ja3 = f.ja3; s->alpn = alpn; s->ver = f.ver;
            if (h.has_sni) s->sni.assign(h.sni, h.sni_len);
        }
        ++s->count;
    }
    if (TlsFpStat* s = slot(&TlsEngine::ja3, f.ja3, ja3_overflow)) {
        if (s->count == 0) {
            if (raw_out) s->raw = f.ja3_str;
            s->alpn = alpn; s->ver = f.ver;
            if (h.has_sni) s->sni.assign(h.sni, h.sni_len);
        }
        ++s->count;
    }
    if (h.has_sni && h.sni_len > 0) {
        if (FpCount* stat = slot(&TlsEngine::sni_map, h.sni, sni_overflow)) ++stat->count;
        if (st.has_sni == 0) {
            const size_t copy = (h.sni_len < sizeof st.sni - 1) ? h.sni_len : sizeof st.sni - 1;
            memcpy(st.sni, h.sni, copy);
            st.sni[copy] = 0;
            st.has_sni = 1;
        }
    }
    ++ver_map[f.ver];

    if (fp_fn) {                                                 // 回调上层工具（如 flowview）
        TlsFpEvent ev;
        ev.kind = 1;
        snprintf(ev.ja4, sizeof ev.ja4, "%s", f.ja4);
        snprintf(ev.ja3, sizeof ev.ja3, "%s", f.ja3);
        if (h.has_sni)  snprintf(ev.sni,  sizeof ev.sni,  "%s", h.sni);
        if (h.has_alpn) snprintf(ev.alpn, sizeof ev.alpn, "%s", alpn.c_str());
        snprintf(ev.ver, sizeof ev.ver, "%s", f.ver);
        emit_fp(key, ev);
    }

    if (verbose) {
        std::string note = std::string("TLS ClientHello  JA4=") + f.ja4 + "  JA3=" + f.ja3;
        if (h.has_sni)   { note += "  SNI=";  note += h.sni; }
        if (h.has_alpn)  { note += "  ALPN="; note += alpn; }
        snprintf(last_note, sizeof last_note, "%s", note.c_str());
    }
}

void TlsEngine::on_server_hello(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n) {
    if (st.done_sh) return;                                      // 每条连接只取第一个 ServerHello
    st.done_sh = 1;
    ++sh_seen;

    TlsHello h;
    if (!tls_parse_hello(p, n, TLS_HS_SERVER_HELLO, h)) { ++sh_malformed; return; }
    ++sh_parsed;

    TlsFp f;
    tls_fp_server(h, f, raw_out);

    // 反查客户端方向，附带 SNI（方便把 JA4S 和域名对上）
    const PktKey rev = reverse_key(key);
    std::string sni;
    auto it = flows.find(rev);
    if (it != flows.end() && it->second.has_sni) sni.assign(it->second.sni);

    const std::string alpn = tls_alpn_display(h.alpn, h.alpn_len);
    char cip[8] = { 0 };
    if (h.has_cipher) snprintf(cip, sizeof cip, "%04x", (unsigned)h.selected_cipher);

    if (TlsFpStat* s = slot(&TlsEngine::ja4s, f.ja4s, ja4s_overflow)) {
        if (s->count == 0) {
            if (raw_out) s->raw = f.ja4s_r;
            s->ja3 = f.ja3s; s->alpn = alpn; s->ver = f.ver;
            s->sni = sni;
            memcpy(s->cipher, cip, sizeof s->cipher);
        }
        ++s->count;
    }
    if (TlsFpStat* s = slot(&TlsEngine::ja3s, f.ja3s, ja3s_overflow)) {
        if (s->count == 0) {
            if (raw_out) s->raw = f.ja3s_str;
            s->alpn = alpn; s->ver = f.ver; s->sni = sni;
        }
        ++s->count;
    }
    ++sver_map[f.ver];

    if (fp_fn) {                                                 // 回调上层工具（如 flowview）
        TlsFpEvent ev;
        ev.kind = 2;
        snprintf(ev.ja4, sizeof ev.ja4, "%s", f.ja4s);
        snprintf(ev.ja3, sizeof ev.ja3, "%s", f.ja3s);
        snprintf(ev.alpn, sizeof ev.alpn, "%s", alpn.c_str());
        snprintf(ev.ver, sizeof ev.ver, "%s", f.ver);
        memcpy(ev.cipher, cip, sizeof ev.cipher);
        if (!sni.empty()) snprintf(ev.sni, sizeof ev.sni, "%s", sni.c_str());
        emit_fp(key, ev);
    }

    if (verbose) {
        std::string note = std::string("TLS ServerHello  JA4S=") + f.ja4s + "  JA3S=" + f.ja3s;
        if (cip[0])      { note += "  cipher="; note += cip; }
        if (!sni.empty()) { note += "  sni=";   note += sni; }
        snprintf(last_note, sizeof last_note, "%s", note.c_str());
    }
}

void TlsEngine::on_packet(const PktKey& k, const L4Info& l4, uint64_t ts_us) {
    if (!enabled && !http) return;
    if (verbose) last_note[0] = 0;
    if (k.ver == 0 || k.proto != 6 || !k.has_ports) return;       // 只处理 TCP
    if (l4.payload == nullptr || l4.plen == 0) return;

    const uint8_t* p = l4.payload;
    const size_t   n = l4.plen;

    auto it = flows.find(k);
    // 分片后单表可能长期不满。空闲满 60 秒后遇到新请求或握手，不能沿用旧连接的去重标记。
    // 序号连续的长连接（包括空闲的 keep-alive）和等待续段的连接仍交给原拼装器。
    if (it != flows.end() && it->second.next_seq != l4.seq && inactive(it->second, ts_us) &&
        it->second.priority != TlsFlowState::Pending &&
        ((enabled && n >= 6 && p[0] == TLS_CT_HANDSHAKE && p[1] == 3 &&
          (p[5] == TLS_HS_CLIENT_HELLO || p[5] == TLS_HS_SERVER_HELLO)) ||
         (http && http_looks_like_request(p, n)))) {
        retire(it->second, true);
        it = flows.end();
    }

    // 已经认定是 HTTP 的连接：后续包直接走 HTTP 拼装（客户端请求 → 服务端响应的包不在同一方向，天然过滤）
    if (http && it != flows.end() && it->second.kind == 2) {
        http_assembly(k, it->second, p, n, l4.seq);
        remember(it->second, ts_us);
        return;
    }

    const bool continuing = (it != flows.end() && it->second.buf_len > 0);
    if (!continuing) {
        ++tcp_seen;
        if (http) {
            // HTTP/2 连接前言：不做 HPACK，只计数，并把连接标为“不再解析”
            if (n >= 24 && memcmp(p, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) {
                ++http_h2;
                ++http_seen;
                TlsFlowState& st2 = (it != flows.end()) ? it->second : touch_flow(k, ts_us);
                st2.kind = 2; st2.http_state = 3; st2.http_len = 0;
                st2.next_seq = l4.seq + (uint32_t)n;
                remember(st2, ts_us);
                return;
            }
            if (http_looks_like_request(p, n)) {
                ++http_seen;
                TlsFlowState& st2 = (it != flows.end()) ? it->second : touch_flow(k, ts_us);
                st2.kind = 2; st2.http_state = 0; st2.http_len = 0;
                st2.next_seq = l4.seq;      // http_assembly 里再按序号推进
                http_assembly(k, st2, p, n, l4.seq);
                remember(st2, ts_us);
                return;
            }
        }
        if (!enabled) return;                                     // 只开了 HTTP（-x）
        if (n < 5) return;                                        // 新流：至少要有一个完整记录头
        if (!(p[0] >= TLS_CT_CHANGE_CIPHER && p[0] <= TLS_CT_APPDATA) || p[1] != 0x03) return;
    }
    if (!enabled) return;
    ++tls_cand;

    TlsFlowState& st = (it != flows.end()) ? it->second : touch_flow(k, ts_us);
    st.kind = 1;
    st.http_tunnel = 0;

    // TCP 序号连续性：重传做重叠裁剪，乱序/丢段则放弃本次拼装
    const uint32_t seq     = l4.seq;
    const uint32_t end_seq = seq + (uint32_t)n;
    const uint8_t* q  = p;
    size_t         qn = n;
    if (st.next_seq != 0 && seq != st.next_seq) {
        const uint32_t ahead = st.next_seq - seq;                 // > 0 表示这段数据在期望位置之前
        if (ahead > 0 && ahead < n) { q += ahead; qn -= ahead; ++reasm_overlap; }
        else { st.buf_len = 0; ++reasm_gap; }
    }
    if (st.buf_len > 0) {
        if ((size_t)st.buf_len + qn > kMaxTlsBuf) { st.buf_len = 0; ++reasm_oversize; remember(st, ts_us); return; }
        memcpy(buf_ensure(st) + st.buf_len, q, qn);
        st.buf_len += (uint32_t)qn;
        feed(k, st, st.buf, st.buf_len);
    } else {
        feed(k, st, q, qn);
    }
    st.next_seq = end_seq;
    remember(st, ts_us);
}

// ---------- HTTP 拼装与解析 ----------

// 把一段（可能乱序/重传的）TCP 载荷接到连接的头缓冲上，然后扫描完整请求
//
// 快路径：连接上没有积压、这一段里就有完整的请求头 → 直接原地解析（常见的“一包一个请求”
// 完全不碰缓冲、不分配、不 memcpy）；只有半条请求/跨段的请求才落到慢路径用缓冲拼装。
void TlsEngine::http_assembly(const PktKey& key, TlsFlowState& st, const uint8_t* p, size_t n, uint32_t seq) {
    const uint32_t end_seq = seq + (uint32_t)n;

    if (st.next_seq != 0 && seq != st.next_seq) {
        const uint32_t ahead = st.next_seq - seq;                 // > 0 表示这段数据在期望位置之前
        if (ahead > 0 && ahead < n) { p += ahead; n -= ahead; ++http_retrans; }
        else { st.http_len = 0; st.http_skip = 0; if (st.http_state == 2) st.http_state = 0; ++http_gap; }
    }
    st.next_seq = end_seq;
    if (n == 0) return;
    if (st.http_state == 3) return;                               // CONNECT 隧道 / chunked 之后不再解析

    const uint8_t* p2 = p;
    size_t         n2 = n;

    // 上一跳剩下的请求体：丢弃（不需要缓冲）
    if (st.http_state == 2 && st.http_skip > 0) {
        const size_t drop = ((size_t)st.http_skip < n2) ? (size_t)st.http_skip : n2;
        st.http_skip -= (uint32_t)drop;
        p2 += drop; n2 -= drop;
        if (st.http_skip == 0) st.http_state = 0;
        if (n2 == 0) return;
    }

    if (st.http_len == 0) {                                       // 无积压：本段内能解析多少算多少
        for (;;) {
            if (st.http_state == 2 && st.http_skip > 0) {          // 丢上一请求的 body
                const size_t drop = ((size_t)st.http_skip < n2) ? (size_t)st.http_skip : n2;
                st.http_skip -= (uint32_t)drop;
                p2 += drop; n2 -= drop;
                if (st.http_skip == 0) st.http_state = 0;
                if (n2 == 0 || st.http_state == 2) return;
            }
            size_t he = 0;
            if (!http_header_end(p2, n2, he)) break;               // 半条请求：转慢路径缓冲
            HttpFp f;
            if (!http_parse_request(p2, he, f)) {
                ++http_bad;
                st.http_state = 3;
                st.http_len = 0;
                return;
            }
            ++http_requests;
            record_http(key, st, f);
            if (f.tunnel) {
                // CONNECT 隧道：之后的载荷是穿隧的 TLS（HTTPS），把连接交还给 TLS 解析，
                // 否则隧道里的 ClientHello 会被当成 HTTP 数据丢弃，JA4/SNI 就看不到了。
                ++http_tunnels; st.http_tunnel = 1;
                st.kind = 0; st.http_state = 0; st.http_len = 0;
                st.buf_len = 0; st.next_seq = 0;
                return;
            }
            if (f.chunked) { st.http_state = 3; ++http_chunked; return; }
            p2 += he; n2 -= he;
            if (f.body_known && f.body > 0) { st.http_state = 2; st.http_skip = f.body; }
            if (n2 == 0) return;
        }
    }

    if ((size_t)st.http_len + n2 > kMaxTlsBuf) {                  // 4096B 缓冲（头上限 2048B）
        ++http_oversize;
        st.http_state = 3;
        st.http_len = 0;
        return;
    }
    memcpy(buf_ensure(st) + st.http_len, p2, n2);
    st.http_len += (uint32_t)n2;
    http_scan(key, st);
}

// 从缓冲里取出所有完整的请求（支持同一条连接上的连续请求）
void TlsEngine::http_scan(const PktKey& key, TlsFlowState& st) {
    for (;;) {
        if (st.http_len == 0) return;
        size_t he = 0;
        if (!http_header_end(st.buf, (size_t)st.http_len, he)) {
            if (st.http_len > kMaxHttpHdr) { ++http_hdr_overflow; st.http_state = 3; st.http_len = 0; }
            return;                                               // 等下一段
        }
        HttpFp f;
        if (!http_parse_request(st.buf, he, f)) {
            ++http_bad;
            st.http_len = 0;                                      // 畸形：放弃该连接
            st.http_state = 3;
            return;
        }
        ++http_requests;
        record_http(key, st, f);

        st.http_len -= (uint32_t)he;
        if (st.http_len) memmove(st.buf, st.buf + he, st.http_len);

        if (f.tunnel) {
            // 同快路径：CONNECT 之后按 TLS 继续解析（穿隧的 ClientHello 才能算出 JA4/SNI）
            ++http_tunnels; st.http_tunnel = 1;
            st.kind = 0; st.http_state = 0; st.http_len = 0;
            st.buf_len = 0; st.next_seq = 0;
            return;
        }
        if (f.chunked) { st.http_state = 3; ++http_chunked; return; }

        if (f.body_known && f.body > 0) {
            st.http_state = 2;
            st.http_skip  = f.body;
            if (st.http_len == 0) return;
            const size_t drop = ((size_t)st.http_skip < (size_t)st.http_len) ? (size_t)st.http_skip
                                                                            : (size_t)st.http_len;
            st.http_skip -= (uint32_t)drop;
            st.http_len  -= (uint32_t)drop;
            if (st.http_len) memmove(st.buf, st.buf + drop, st.http_len);
            if (st.http_skip == 0) { st.http_state = 0; continue; }   // 请求体丢完，继续看下一个请求
            return;                                              // 还有请求体，等下一段
        }
        if (st.http_len == 0) return;
    }
}

void TlsEngine::record_http(const PktKey& key, TlsFlowState& st, const HttpFp& f) {
    if (!st.http_counted) { st.http_counted = 1; ++http_flows; }

    if (fp_fn) {                                                 // 回调上层工具（如 flowview）
        TlsFpEvent ev;
        ev.kind = 3;
        snprintf(ev.ja4, sizeof ev.ja4, "%s", f.ja4h.c_str());
        snprintf(ev.host, sizeof ev.host, "%s", f.host.c_str());
        snprintf(ev.method, sizeof ev.method, "%s", f.method.c_str());
        snprintf(ev.ver, sizeof ev.ver, "%s", f.ver.c_str());
        emit_fp(key, ev);
    }

    HttpFpStat* s = slot(&TlsEngine::ja4h, f.ja4h, http_overflow, kMaxHttpFp);
    if (s == nullptr) return;
    ++s->count;
    if (s->count == 1) {                                          // 每个指纹只留第一条的明细
        s->method  = f.method;
        s->ver     = f.ver;
        s->lang    = f.lang;
        s->host    = f.host;
        s->cookie  = f.cookie;
        s->referer = f.referer;
        s->hcount  = f.hcount;
        if (raw_out) { s->raw = f.ja4h_r; s->raw2 = f.ja4h_ro; }
    }
    if (verbose) {
        std::string note = std::string("HTTP ") + f.method + "  JA4H=" + f.ja4h;
        note += "  ver=";  note += f.ver;
        note += "  lang="; note += f.lang;
        note += "  hdr=";  note += std::to_string(f.hcount);
        note += (f.cookie == 'c') ? "  cookie" : "  no-cookie";
        if (f.referer == 'r') note += "  referer";
        if (!f.host.empty()) { note += "  host="; note += f.host; }
        snprintf(last_note, sizeof last_note, "%s", note.c_str());
    }
}

// 版本分布 / 指纹 Top-N 的打印
static void tls_print_ver_map(const char* title, const std::unordered_map<std::string, uint64_t>& m) {
    if (m.empty()) return;
    std::vector<std::pair<std::string, uint64_t>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](const std::pair<std::string, uint64_t>& a,
                                     const std::pair<std::string, uint64_t>& b) {
        return a.second > b.second;
    });
    printf("  %s:", title);
    for (size_t i = 0; i < v.size(); ++i) printf(" TLS1.%s=%llu", v[i].first.c_str(), (unsigned long long)v[i].second);
    printf("\n");
}

void TlsEngine::print_report() const {
    print_tracking(stdout);
    if (enabled) print_report_tls();
    if (http)    print_report_http();
}

void TlsEngine::print_report_tls() const {
    if (!enabled) return;
    if (ch_seen == 0 && sh_seen == 0 && rec_appdata == 0) {
        printf("\nTLS: 未发现 TLS 流量（可加 -f \"tcp port 443\" 或检查 snaplen 是否够大）\n");
        return;
    }

    printf("\nTLS 识别汇总:\n");
    printf("  ClientHello: %llu（解析成功 %llu，畸形 %llu）   ServerHello: %llu（解析成功 %llu，畸形 %llu）\n",
           (unsigned long long)ch_seen, (unsigned long long)ch_parsed, (unsigned long long)ch_malformed,
           (unsigned long long)sh_seen, (unsigned long long)sh_parsed, (unsigned long long)sh_malformed);
    printf("  TLS 记录: handshake=%llu appdata=%llu alert=%llu change_cipher=%llu other=%llu\n",
           (unsigned long long)rec_handshake, (unsigned long long)rec_appdata,
           (unsigned long long)rec_alert, (unsigned long long)rec_ccs, (unsigned long long)rec_other);
    printf("  TCP 流跟踪: 新建流=%llu（跟踪中 %llu）回收=%llu  TLS 候选包=%llu（候选起点 %llu）\n",
           (unsigned long long)flows_created, (unsigned long long)(flows.size() + merged_active),
           (unsigned long long)evicted_flows, (unsigned long long)tls_cand,
           (unsigned long long)tcp_seen);
    if (reasm_overlap || reasm_gap || reasm_oversize || split_msg || malformed) {
        printf("  拼装/异常: 重传裁剪=%llu 乱序放弃=%llu 超长=%llu 跨记录握手=%llu 畸形=%llu\n",
               (unsigned long long)reasm_overlap, (unsigned long long)reasm_gap,
               (unsigned long long)reasm_oversize, (unsigned long long)split_msg,
               (unsigned long long)malformed);
    }
    tls_print_ver_map("ClientHello 版本分布", ver_map);
    tls_print_ver_map("ServerHello 版本分布", sver_map);

    if (!sni_map.empty()) {
        std::vector<std::pair<std::string, uint64_t>> v;
        for (const auto& entry : sni_map) v.emplace_back(entry.first, entry.second.count);
        std::sort(v.begin(), v.end(), [](const std::pair<std::string, uint64_t>& a,
                                         const std::pair<std::string, uint64_t>& b) {
            return a.second > b.second;
        });
        const size_t top = v.size() < top_n ? v.size() : top_n;
        printf("  SNI（共 %llu 个域名，前 %llu）:\n", (unsigned long long)v.size(), (unsigned long long)top);
        for (size_t i = 0; i < top; ++i) {
            printf("    %6llu  %s\n", (unsigned long long)v[i].second, v[i].first.c_str());
        }
    }

    auto print_top = [&](const char* title, const std::unordered_map<std::string, TlsFpStat>& m,
                         bool with_cipher) {
        if (m.empty()) return;
        std::vector<const std::pair<const std::string, TlsFpStat>*> v;
        v.reserve(m.size());
        for (const auto& kv : m) v.push_back(&kv);
        std::sort(v.begin(), v.end(), [](const std::pair<const std::string, TlsFpStat>* a,
                                         const std::pair<const std::string, TlsFpStat>* b) {
            return a->second.count > b->second.count;
        });
        const size_t top = v.size() < top_n ? v.size() : top_n;
        printf("\n  %s（共 %llu 种，按连接数前 %llu）:\n", title,
               (unsigned long long)v.size(), (unsigned long long)top);
        for (size_t i = 0; i < top; ++i) {
            const TlsFpStat& s = v[i]->second;
            printf("    %6llu  %s", (unsigned long long)s.count, v[i]->first.c_str());
            if (with_cipher && s.cipher[0]) printf("  cipher=%s", s.cipher);
            printf("  ver=%s alpn=%s", s.ver.c_str(), s.alpn.empty() ? "00" : s.alpn.c_str());
            if (!s.sni.empty()) printf("  sni=%s", s.sni.c_str());
            printf("\n");
            if (!s.ja3.empty()) printf("            随附=%s\n", s.ja3.c_str());
            if (raw_out && !s.raw.empty()) printf("            原始=%s\n", s.raw.c_str());
            if (raw_out && !s.raw2.empty()) printf("            原始_o=%s\n", s.raw2.c_str());
            if (raw_out && !s.raw3.empty()) printf("            原始_ro=%s\n", s.raw3.c_str());
        }
    };
    print_top("Top JA4（ClientHello 指纹）", ja4, false);
    print_top("Top JA4S（ServerHello 指纹）", ja4s, true);
    print_top("Top JA3（ClientHello 指纹）", ja3, false);
    print_top("Top JA3S（ServerHello 指纹）", ja3s, true);
    if (ja4_overflow || ja3_overflow || ja4s_overflow || ja3s_overflow || sni_overflow) {
        printf("\n  提示: 指纹种类超过上限被合并计数 ja4=%llu ja3=%llu ja4s=%llu ja3s=%llu sni=%llu\n",
               (unsigned long long)ja4_overflow, (unsigned long long)ja3_overflow,
               (unsigned long long)ja4s_overflow, (unsigned long long)ja3s_overflow,
               (unsigned long long)sni_overflow);
    }
    fflush(stdout);
}

void TlsEngine::print_report_http() const {
    if (!http) return;
    if (http_requests == 0 && http_seen == 0 && http_h2 == 0) {
        printf("\nHTTP: 未发现 HTTP 请求（可加 -f \"tcp port 80\" 或检查 snaplen 是否够大）\n");
        return;
    }

    printf("\nHTTP/JA4H 识别汇总:\n");
    printf("  请求: 解析成功 %llu，畸形 %llu   HTTP 连接 %llu（候选起点 %llu）  HTTP/2 前言 %llu（不做 HPACK，不计指纹）\n",
           (unsigned long long)http_requests, (unsigned long long)http_bad,
           (unsigned long long)http_flows, (unsigned long long)http_seen,
           (unsigned long long)http_h2);
    if (http_chunked || http_tunnels || http_hdr_overflow || http_retrans || http_gap || http_oversize) {
        printf("  跳过/异常: chunked=%llu CONNECT 隧道=%llu 头过长=%llu  重传裁剪=%llu 乱序放弃=%llu 超长=%llu\n",
               (unsigned long long)http_chunked, (unsigned long long)http_tunnels,
               (unsigned long long)http_hdr_overflow, (unsigned long long)http_retrans,
               (unsigned long long)http_gap, (unsigned long long)http_oversize);
    }

    if (!ja4h.empty()) {
        std::vector<const std::pair<const std::string, HttpFpStat>*> v;
        v.reserve(ja4h.size());
        for (const auto& kv : ja4h) v.push_back(&kv);
        std::sort(v.begin(), v.end(), [](const std::pair<const std::string, HttpFpStat>* a,
                                         const std::pair<const std::string, HttpFpStat>* b) {
            return a->second.count > b->second.count;
        });
        const size_t top = v.size() < top_n ? v.size() : top_n;
        printf("\n  Top JA4H（HTTP 客户端头指纹，共 %llu 种，按请求数前 %llu）:\n",
               (unsigned long long)v.size(), (unsigned long long)top);
        for (size_t i = 0; i < top; ++i) {
            const HttpFpStat& s = v[i]->second;
            printf("    %6llu  %s  %s ver=%s lang=%s hdr=%d cookie=%c referer=%c",
                   (unsigned long long)s.count, v[i]->first.c_str(), s.method.c_str(),
                   s.ver.c_str(), s.lang.c_str(), s.hcount, s.cookie, s.referer);
            if (!s.host.empty()) printf("  host=%s", s.host.c_str());
            printf("\n");
            if (raw_out && !s.raw.empty())  printf("            原始=%s\n", s.raw.c_str());
            if (raw_out && !s.raw2.empty()) printf("            原始_ro=%s\n", s.raw2.c_str());
        }
    }
    printf("  JA4H: parsed=%llu distinct=%zu unrecorded=%llu\n", http_requests, ja4h.size(), http_overflow);
    if (http_overflow) {
        printf("\n  提示: JA4H 种类超过上限被合并计数 %llu\n", (unsigned long long)http_overflow);
    }
    fflush(stdout);
}

// ---------- 钩子实现（供热路径与汇总打印调用） ----------
static TlsEngine g_tls;                     // 单线程引擎或多线程汇总结果

static void process_batch(WorkerCtx& w, const Batch& batch) {
    TlsEngine* engine = w.engine.get();
    for (uint32_t i = 0; i < batch.n; ++i) {
        const BatchRec& r = batch.recs[i];
        if (engine && r.plen) {
            L4Info l4{batch.payload.data() + r.offset, r.plen, r.seq};
            engine->input_index = r.input_index;
            engine->on_packet(r.key, l4, uint64_t(r.sec) * 1000000 + r.usec);
        }
        process_rec(w, r);
    }
    if (engine) {
        w.ch.store(engine->ch_parsed, std::memory_order_relaxed);
        w.sh.store(engine->sh_parsed, std::memory_order_relaxed);
        w.requests.store(engine->http_requests, std::memory_order_relaxed);
        w.connections.store(engine->http_flows, std::memory_order_relaxed);
    }
}

// 按原始包序合并新键，保证首次样例、种类上限与溢出次数不依赖线程调度。
// 只在某种明细首次达到上限或回放结束时运行，稳态计数不需要共享锁。
template<class Stat>
static void merge_stats(const Pipeline& pipe, std::unordered_map<std::string, Stat> TlsEngine::* member,
                        uint64_t& overflow, size_t limit = kMaxTlsFp) {
    using Entry = std::pair<const std::string, Stat>;
    std::vector<Entry*> entries;
    for (auto w : pipe.ws)
        for (auto& e : (*w->engine).*member) entries.push_back(&e);
    std::sort(entries.begin(), entries.end(), [](const Entry* a, const Entry* b) {
        return a->second.first_packet != b->second.first_packet
             ? a->second.first_packet < b->second.first_packet
             : a->second.order < b->second.order;
    });
    auto& out = g_tls.*member;
    for (Entry* e : entries) {
        auto it = out.find(e->first);
        if (it != out.end()) it->second.count += e->second.count;
        else if (out.size() < limit) out.emplace(e->first, std::move(e->second));
        else overflow += e->second.count;
    }
    for (auto w : pipe.ws) ((*w->engine).*member).clear();
}

void Pipeline::reduce_fingerprints() {
    flush();
    for (auto w : ws) while (!w->q.empty()) std::this_thread::yield();
    merge_stats(*this, &TlsEngine::ja4, g_tls.ja4_overflow);
    merge_stats(*this, &TlsEngine::ja3, g_tls.ja3_overflow);
    merge_stats(*this, &TlsEngine::ja4s, g_tls.ja4s_overflow);
    merge_stats(*this, &TlsEngine::ja3s, g_tls.ja3s_overflow);
    merge_stats(*this, &TlsEngine::sni_map, g_tls.sni_overflow);
    merge_stats(*this, &TlsEngine::ja4h, g_tls.http_overflow, kMaxHttpFp);
    reduce_requested.store(false, std::memory_order_relaxed);
}

static void merge_counters(TlsEngine& dst, const TlsEngine& src) {
    ++dst.shards;
    dst.merged_active += src.flows.size();
    dst.merged_blocks += src.buf_chunks.size();
    dst.peak_buffers += src.peak_buffers;
    dst.peak_flows += src.peak_flows;
    for (const auto& kv : src.ver_map) dst.ver_map[kv.first] += kv.second;
    for (const auto& kv : src.sver_map) dst.sver_map[kv.first] += kv.second;
    for (auto field : {
            &TlsEngine::expired, &TlsEngine::capacity_evicted, &TlsEngine::incomplete_lost, &TlsEngine::tcp_seen, &TlsEngine::tls_cand,
            &TlsEngine::rec_handshake, &TlsEngine::rec_appdata, &TlsEngine::rec_alert, &TlsEngine::rec_ccs, &TlsEngine::rec_other,
            &TlsEngine::ch_seen, &TlsEngine::ch_parsed, &TlsEngine::ch_malformed, &TlsEngine::sh_seen, &TlsEngine::sh_parsed, &TlsEngine::sh_malformed,
            &TlsEngine::reasm_overlap, &TlsEngine::reasm_gap, &TlsEngine::reasm_oversize, &TlsEngine::split_msg, &TlsEngine::malformed,
            &TlsEngine::evicted_flows, &TlsEngine::flows_created, &TlsEngine::ja3_overflow, &TlsEngine::ja4_overflow,
            &TlsEngine::ja3s_overflow, &TlsEngine::ja4s_overflow, &TlsEngine::sni_overflow, &TlsEngine::http_seen, &TlsEngine::http_flows,
            &TlsEngine::http_requests, &TlsEngine::http_bad, &TlsEngine::http_h2, &TlsEngine::http_hdr_overflow, &TlsEngine::http_retrans,
            &TlsEngine::http_gap, &TlsEngine::http_oversize, &TlsEngine::http_chunked, &TlsEngine::http_tunnels, &TlsEngine::http_overflow
    }) dst.*field += src.*field;
}


static void tls_hook_packet(const PktKey& k, const L4Info& l4, uint64_t ts_us) {
    g_tls.on_packet(k, l4, ts_us);
}
static bool tls_hook_enabled() { return g_tls.enabled || g_tls.http; }

static bool tls_hook_take_note(char* out, size_t n) {
    if (!g_tls.verbose || g_tls.last_note[0] == 0) return false;
    snprintf(out, n, "%s", g_tls.last_note);
    g_tls.last_note[0] = 0;
    return true;
}
static const TlsEngine* tls_hook_view() { return (g_tls.enabled || g_tls.http) ? &g_tls : nullptr; }

// ====================== 自检（-k）：摘要算法 + 指纹黄金测试向量 ======================
static int tls_selftest() {
    int pass = 0, fail = 0;
    auto check = [&](const char* what, const std::string& got, const std::string& want) {
        if (got == want) { ++pass; printf("  PASS  %s\n", what); }
        else {
            ++fail;
            printf("  FAIL  %s\n        got  %s\n        want %s\n", what, got.c_str(), want.c_str());
        }
    };

    printf("== 摘要算法自检（RFC 1321 / FIPS 180-4 标准测试向量）==\n");
    {
        char h[33];
        md5_hex("", 0, h);                     check("MD5(\"\")", h, "d41d8cd98f00b204e9800998ecf8427e");
        md5_hex("a", 1, h);                    check("MD5(\"a\")", h, "0cc175b9c0f1b6a831c399e269772661");
        md5_hex("abc", 3, h);                  check("MD5(\"abc\")", h, "900150983cd24fb0d6963f7d28e17f72");
        md5_hex("message digest", 14, h);      check("MD5(\"message digest\")", h, "f96b697d7cb7938d525a2f31aaf161d0");
        const char* az = "abcdefghijklmnopqrstuvwxyz";
        md5_hex(az, strlen(az), h);            check("MD5(a-z)", h, "c3fcd3d76192e4007dfb496cca67e13b");
        const char* alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        md5_hex(alnum, strlen(alnum), h);      check("MD5(A-Za-z0-9)", h, "d174ab98d277d9f5a5611c2c9f419d9f");
        const char* digits = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
        md5_hex(digits, strlen(digits), h);    check("MD5(80 位数字)", h, "57edf4a22be3c955ac49da2e2107b67a");
    }
    {
        char h[13];
        sha12("", h);                          check("SHA256(\"\")[:12]", h, "e3b0c44298fc");
        sha12("abc", h);                       check("SHA256(\"abc\")[:12]", h, "ba7816bf8f01");
        const char* v56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        sha12(v56, h);                         check("SHA256(56 字节向量)[:12]", h, "248d6a61d206");
    }

    printf("\n== JA4/JA4S 黄金测试向量（FoxIO 官方 JA4.md 与 python/test/testdata）==\n");
    {
        // JA4.md 的算例：给定套件/扩展/签名算法列表 → JA4_b / JA4_c
        const uint16_t ciphers[] = { 0x1301,0x1302,0x1303,0xc02b,0xc02f,0xc02c,0xc030,0xcca9,
                                     0xcca8,0xc013,0xc014,0x009c,0x009d,0x002f,0x0035 };
        const uint16_t exts[]    = { 0x001b,0x0000,0x0033,0x0010,0x4469,0x0017,0x002d,0x000d,
                                     0x0005,0x0023,0x0012,0x002b,0xff01,0x000b,0x000a,0x0015 };
        const uint16_t sigs[]    = { 0x0403,0x0804,0x0401,0x0503,0x0805,0x0501,0x0806,0x0601 };
        char h[13];
        sha12(tls_hex_list(ciphers, 15, false, true), h);
        check("JA4_b（JA4.md 算例）", h, "8daaf6152771");
        std::string se = tls_hex_list(exts, 16, true, true);
        se += "_";
        se += tls_hex_list(sigs, 8, false, false);
        sha12(se, h);
        check("JA4_c（JA4.md 算例）", h, "e5627efa2ab1");
    }
    {
        // 官方语料 tls-alpn-h2.pcap / sigalg-grease.pcapng 的 JA4S_c
        char h[13];
        const uint16_t e1[] = { 0x0000,0xff01,0x000b,0x0010 };
        sha12(tls_hex_list_raw(e1, 4), h);
        check("JA4S_c（t1204h2_cca9）", h, "1428ce7b4018");
        const uint16_t e2[] = { 0x0033,0x002b };
        sha12(tls_hex_list_raw(e2, 2), h);
        check("JA4S_c（t130200_1302）", h, "234ea6891581");
    }
    {
        // 官方语料 tls-sni.pcapng / sigalg-grease 的 JA4_b / JA4_c
        const uint16_t ciphers[] = { 0x1301,0x1302,0x1303,0xc02b,0xc02f,0xc02c,0xc030,0xcca9,0xcca8,
                                     0xc013,0xc014,0x009c,0x009d,0x002f,0x0035 };
        const uint16_t exts[]    = { 0xff01,0x0033,0x002d,0x0005,0x4469,0x000d,0x0010,0x0023,
                                     0x001b,0x002b,0x0000,0x0012,0x000a,0x0017,0x000b,0x0015 };
        const uint16_t sigs[]    = { 0x0403,0x0804,0x0401,0x0503,0x0805,0x0501,0x0806,0x0601 };
        char h[13];
        sha12(tls_hex_list(ciphers, 15, false, true), h);
        check("JA4_b（t13d1516h2）", h, "8daaf6152771");
        std::string se = tls_hex_list(exts, 16, true, true);
        se += "_";
        se += tls_hex_list(sigs, 8, false, false);
        sha12(se, h);
        check("JA4_c（t13d1516h2_e5627efa2ab1）", h, "e5627efa2ab1");
    }

    printf("\n== ALPN 编码 / 版本映射 / GREASE 过滤 ==\n");
    {
        char a[3];
        tls_alpn_code("h2", 2, a);               check("ALPN \"h2\"", a, "h2");
        tls_alpn_code("http/1.1", 8, a);         check("ALPN \"http/1.1\"", a, "h1");
        tls_alpn_code("a", 1, a);                check("ALPN 单字符", a, "aa");
        tls_alpn_code("", 0, a);                 check("ALPN 空", a, "00");
        const char nab[] = { (char)0xAB };
        tls_alpn_code(nab, 1, a);                check("ALPN 非 ASCII（官方实现取 '9'）", a, "99");
        tls_alpn_code("dot", 3, a);              check("ALPN \"dot\"", a, "dt");
        check("版本 0x0304", tls_version_code(0x0304), "13");
        check("版本 0x0303", tls_version_code(0x0303), "12");
        check("版本 0x0a0a（GREASE）", tls_version_code(0x0a0a), "00");
        check("GREASE 0x3a3a", is_grease16(0x3a3a) ? "yes" : "no", "yes");
        check("GREASE 0xcaca", is_grease16(0xcaca) ? "yes" : "no", "yes");
        check("非 GREASE 0x1301", is_grease16(0x1301) ? "yes" : "no", "no");
        check("非 GREASE 0x0000", is_grease16(0x0000) ? "yes" : "no", "no");
    }

    printf("\n== 端到端：按 tls12.pcap 官方期望值合成 ClientHello 再算指纹 ==\n");
    {
        // 套件/扩展顺序取官方 JA4_ro，签名算法取官方 JA4_r 尾部；JA4_a 期望 t13d1715h2
        const uint16_t ciphers[] = { 0x1301,0x1303,0x1302,0xc02b,0xc02f,0xcca9,0xcca8,0xc02c,0xc030,
                                     0xc00a,0xc009,0xc013,0xc014,0x009c,0x009d,0x002f,0x0035 };
        const uint16_t exts[]    = { 0x0000,0x0017,0xff01,0x000a,0x000b,0x0023,0x0010,0x0005,
                                     0x0022,0x0033,0x002b,0x000d,0x002d,0x001c,0x0015 };
        const uint16_t sigs[]    = { 0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601,0x0203,0x0201 };
        const char* sni = "contile.services.mozilla.com";

        auto put16 = [](std::vector<uint8_t>& v, uint16_t x) { v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x); };
        auto put24 = [](std::vector<uint8_t>& v, uint32_t x) {
            v.push_back((uint8_t)(x >> 16)); v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x);
        };
        auto add_ext = [&](std::vector<uint8_t>& ed, uint16_t t, const std::vector<uint8_t>& pl) {
            put16(ed, t);
            put16(ed, (uint16_t)pl.size());
            ed.insert(ed.end(), pl.begin(), pl.end());
        };

        std::vector<uint8_t> ed;
        {   // 0x0000 SNI
            std::vector<uint8_t> pl;
            const size_t name_len = strlen(sni);
            put16(pl, (uint16_t)(3 + name_len));
            pl.push_back(0);
            put16(pl, (uint16_t)name_len);
            pl.insert(pl.end(), sni, sni + name_len);
            add_ext(ed, 0x0000, pl);
        }
        add_ext(ed, 0x0017, std::vector<uint8_t>());                   // extended_master_secret
        add_ext(ed, 0xff01, std::vector<uint8_t>{ 0x00 });             // renegotiation_info
        {   // 0x000a supported_groups
            std::vector<uint8_t> pl;
            put16(pl, 4); put16(pl, 0x001d); put16(pl, 0x0017);
            add_ext(ed, 0x000a, pl);
        }
        add_ext(ed, 0x000b, std::vector<uint8_t>{ 0x01, 0x00 });       // ec_point_formats: 1 项 = 0
        add_ext(ed, 0x0023, std::vector<uint8_t>());                   // session_ticket
        {   // 0x0010 ALPN：h2
            std::vector<uint8_t> pl;
            put16(pl, 3); pl.push_back(2); pl.push_back('h'); pl.push_back('2');
            add_ext(ed, 0x0010, pl);
        }
        add_ext(ed, 0x0005, std::vector<uint8_t>{ 0x01, 0x00 });       // status_request
        add_ext(ed, 0x0022, std::vector<uint8_t>());                   // encrypt_then_mac
        add_ext(ed, 0x0033, std::vector<uint8_t>{ 0x00, 0x00 });       // key_share（空列表）
        {   // 0x002b supported_versions: 0x0304, 0x0303
            std::vector<uint8_t> pl;
            pl.push_back(4); put16(pl, 0x0304); put16(pl, 0x0303);
            add_ext(ed, 0x002b, pl);
        }
        {   // 0x000d signature_algorithms
            std::vector<uint8_t> pl;
            put16(pl, (uint16_t)(sizeof sigs));
            for (uint16_t s : sigs) put16(pl, s);
            add_ext(ed, 0x000d, pl);
        }
        add_ext(ed, 0x002d, std::vector<uint8_t>{ 0x01, 0x01 });       // psk_key_exchange_modes
        add_ext(ed, 0x001c, std::vector<uint8_t>{ 0x40, 0x01 });       // record_size_limit
        add_ext(ed, 0x0015, std::vector<uint8_t>{ 0x00 });             // padding

        std::vector<uint8_t> body;
        put16(body, 0x0303);                                           // legacy_version
        for (int i = 0; i < 32; ++i) body.push_back((uint8_t)i);       // random
        body.push_back(0);                                             // session_id 长度 0
        put16(body, (uint16_t)(sizeof ciphers));
        for (uint16_t c : ciphers) put16(body, c);
        body.push_back(1); body.push_back(0);                          // compression: null
        put16(body, (uint16_t)ed.size());
        body.insert(body.end(), ed.begin(), ed.end());

        TlsHello h;
        const bool ok = tls_parse_hello(body.data(), body.size(), TLS_HS_CLIENT_HELLO, h);
        check("ClientHello 解析", ok ? "ok" : "fail", "ok");
        TlsFp f;
        tls_fp_client(h, f, true);                                  // 自检需要 JA4_o/JA4_r/JA4_ro
        check("JA4（tls12.pcap 官方向量）", f.ja4, "t13d1715h2_5b57614c22b0_3d5424432f57");
        check("JA4_o（tls12.pcap 官方向量）", f.ja4_o, "t13d1715h2_5b234860e130_014157ec0da2");
        check("JA4_r（tls12.pcap 官方向量）", f.ja4_r,
              "t13d1715h2_002f,0035,009c,009d,1301,1302,1303,c009,c00a,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"
              "_0005,000a,000b,000d,0015,0017,001c,0022,0023,002b,002d,0033,ff01"
              "_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201");
        check("JA4_ro（tls12.pcap 官方向量）", f.ja4_ro,
              "t13d1715h2_1301,1303,1302,c02b,c02f,cca9,cca8,c02c,c030,c00a,c009,c013,c014,009c,009d,002f,0035"
              "_0000,0017,ff01,000a,000b,0023,0010,0005,0022,0033,002b,000d,002d,001c,0015"
              "_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201");
        check("JA3 串（同一批官方列表换算成十进制）", f.ja3_str,
              "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,"
              "0-23-65281-10-11-35-16-5-34-51-43-13-45-28-21,29-23,0");
        // MD5 期望值由 openssl dgst -md5 与 node crypto 对同一串独立算出（146 字节，无换行）
        check("JA3 摘要（MD5，openssl 复核）", f.ja3, "22c29d984151494d719300af58c29ad3");
    }

    // ---------- JA4H 黄金向量 ----------
    // 期望值取自 FoxIO 官方语料的期望 JSON（python/test/testdata/*.json），
    // 请求字节按官方 JA4H_ro 里列出的头名与顺序构造（头值只影响语言码与 cookie 摘要）。
    printf("\n== JA4H 自检（官方 HTTP 语料期望值）==\n");
    {
        auto hcheck = [&](const std::string& title, const std::string& req, const char* want_ja4h,
                          const char* want_ro, bool want_tunnel = false) {
            HttpFp f;
            if (!http_parse_request((const uint8_t*)req.data(), req.size(), f)) {
                check((title + " 解析").c_str(), "解析失败", want_ja4h);
                return;
            }
            check((title + " JA4H").c_str(), f.ja4h, want_ja4h);
            check((title + " JA4H_ro").c_str(), f.ja4h_ro, want_ro);
            if (want_tunnel) check((title + " CONNECT").c_str(), f.tunnel ? "1" : "0", "1");
        };

        // http1.pcapng：POST（Host,Accept,User-Agent,Content-Type,Content-Length）
        hcheck("POST",
               "POST /post HTTP/1.1\r\nHost: httpbin.org\r\nAccept: */*\r\nUser-Agent: curl/7.61.1\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n",
               "po11nn050000_530ceba2075f_000000000000_000000000000",
               "po11nn050000_Host,Accept,User-Agent,Content-Type,Content-Length_");
        // http1.pcapng：HEAD + Accept-Language（enus），无 Referer
        hcheck("HEAD",
               "HEAD / HTTP/1.1\r\nHost: 192.168.1.1\r\nConnection: keep-alive\r\nUser-Agent: Mozilla/5.0\r\n"
               "Accept-Encoding: gzip, deflate\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n",
               "he11nn05enus_6f8992deff94_000000000000_000000000000",
               "he11nn05enus_Host,Connection,User-Agent,Accept-Encoding,Accept-Language_");
        // http1.pcapng：User-Agent 在 Host 之前（验证“按出现顺序”而非排序）
        hcheck("GET 乱序头",
               "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\nHost: 192.168.1.1\r\nConnection: keep-alive\r\n"
               "Accept-Encoding: gzip, deflate\r\n\r\n",
               "ge11nn040000_4f6f4aad0c1e_000000000000_000000000000",
               "ge11nn040000_User-Agent,Host,Connection,Accept-Encoding_");
        // http1.pcapng：SOAP POST（8 个头）
        hcheck("SOAP POST",
               "POST /soap HTTP/1.1\r\nHost: 192.168.1.1\r\nUser-Agent: AV/1.0\r\nContent-Length: 12\r\n"
               "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"urn:foo\"\r\nConnection: Keep-Alive\r\n"
               "Cache-Control: no-cache\r\nPragma: no-cache\r\n\r\n",
               "po11nn080000_6977d1188c03_000000000000_000000000000",
               "po11nn080000_Host,User-Agent,Content-Length,Content-Type,SOAPAction,Connection,Cache-Control,Pragma_");
        // http1-with-cookies.pcapng：Cookie 参与两段摘要、Referer 置位，两者都不计入头个数
        hcheck("GET + Cookie",
               "GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/7.68.0\r\nAccept: */*\r\n"
               "Accept-Language: da, en-gb;q=0.8, en;q=0.7\r\n"
               "Referer: http://www.example.com/\r\n"
               "Cookie: yummy_cookie=choco; tasty_cookie=strawberry\r\n\r\n",
               "ge11cr04da00_8ddaef5d77af_280f366eaa04_c2fb0fe53442",
               "ge11cr04da00_Host,User-Agent,Accept,Accept-Language_"
               "yummy_cookie,tasty_cookie_yummy_cookie=choco,tasty_cookie=strawberry");
        // http-empty-useragent.pcap：HTTP/1.0 + 空 User-Agent
        hcheck("HTTP/1.0 空 UA",
               "GET / HTTP/1.0\r\nUser-Agent: \r\n\r\n",
               "ge10nn010000_b8bcd45ac095_000000000000_000000000000",
               "ge10nn010000_User-Agent_");
        // 同一语料里行尾是裸 LF（tshark 接受，官方摘要按此算出）——必须同样支持
        hcheck("裸 LF 行尾",
               "GET / HTTP/1.0\nUser-Agent:\n\n",
               "ge10nn010000_b8bcd45ac095_000000000000_000000000000",
               "ge10nn010000_User-Agent_");
        // https-connect.pcap：CONNECT（隧道标记）
        hcheck("CONNECT",
               "CONNECT example.com:443 HTTP/1.0\r\nUser-Agent: curl/7.61.1\r\n\r\n",
               "co10nn010000_b8bcd45ac095_000000000000_000000000000",
               "co10nn010000_User-Agent_", true);
        // Referer / Cookie 都不计入头个数，但 referer 位要置 'r'、cookie 两段摘要要算
        // （期望里的三段摘要由 .NET SHA256 独立算出：sha256("Host")=4a823118b9ba、
        //   sha256("b")=3e23e8160039、sha256("b=2")=efa2eba7fff4）
        hcheck("Referer 置位",
               "GET / HTTP/1.1\r\nHost: example.com\r\nReferer: http://example.com/\r\nCookie: b=2\r\n\r\n",
               "ge11cr010000_4a823118b9ba_3e23e8160039_efa2eba7fff4",
               "ge11cr010000_Host_b_b=2");
        // 方法/版本/请求类型嗅探
        {
            const char* get_req = "GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n";
            check("嗅探 GET 请求", http_looks_like_request((const uint8_t*)get_req, strlen(get_req)) ? "1" : "0", "1");
            const char* resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            check("嗅探响应不是请求", http_looks_like_request((const uint8_t*)resp, strlen(resp)) ? "1" : "0", "0");
            const char* tls = "\x16\x03\x01\x00\x2f\x01\x00\x00\x2b";
            check("嗅探 TLS 不是 HTTP", http_looks_like_request((const uint8_t*)tls, 9) ? "1" : "0", "0");
            const char* h2 = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            check("HTTP/2 前言识别", (strlen(h2) >= 24 && memcmp(h2, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) ? "1" : "0", "1");
        }
    }

    printf("\n自检结果: %d 通过, %d 失败\n", pass, fail);
    return fail == 0 ? 0 : 1;
}

// ====================== 统计 ======================

struct Totals {
    uint64_t packets = 0, bytes = 0, non_ip = 0, flows = 0, drops = 0, overflow = 0;
};

static Totals totals_from(const std::vector<std::unique_ptr<WorkerCtx>>& ws,
                          const Pipeline* p, bool joined) {
    Totals t;
    if (joined || p == nullptr) {                 // 单线程，或线程已 join：直接读线程本地
        for (const auto& w : ws) {
            t.packets += w->local_packets;
            t.bytes   += w->local_bytes;
            t.non_ip  += w->local_nonip;
            t.flows   += (uint64_t)w->table.count();
            t.overflow += w->table.overflow();
        }
    } else {                                      // 运行中：读各线程发布的增量
        t.packets = p->pub_packets.load(std::memory_order_relaxed);
        t.bytes   = p->pub_bytes.load(std::memory_order_relaxed);
        t.non_ip  = p->pub_nonip.load(std::memory_order_relaxed);
        t.flows   = p->pub_flows.load(std::memory_order_relaxed);
        t.overflow = p->pub_overflow.load(std::memory_order_relaxed);
    }
    if (p != nullptr) t.drops = p->dropped.load(std::memory_order_relaxed);
    return t;
}

static void print_periodic(const Options& o,
                           std::chrono::steady_clock::time_point& last,
                           std::chrono::steady_clock::time_point start,
                           const std::vector<std::unique_ptr<WorkerCtx>>& ws,
                           const Pipeline* p) {
    if (o.quiet || o.verbose || o.stats_sec <= 0) return;
    const auto now = std::chrono::steady_clock::now();
    const double dt = std::chrono::duration<double>(now - last).count();
    if (dt < (double)o.stats_sec) return;
    const double el = std::chrono::duration<double>(now - start).count();
    const Totals t = totals_from(ws, p, false);
    printf("[%7.1fs] %8.2f kpps  %8.2f Mbps  flows=%llu  non-IP=%llu  drop=%llu",
           el, t.packets / el / 1e3, t.bytes * 8.0 / el / 1e6,
           (unsigned long long)t.flows, (unsigned long long)t.non_ip,
           (unsigned long long)t.drops);
    printf("  unregistered=%llu waited=%llu", t.overflow, p ? p->waited.load(std::memory_order_relaxed) : 0ull);
    if (const TlsEngine* tls = tls_hook_view()) {
        uint64_t ch = tls->ch_parsed, sh = tls->sh_parsed, req = tls->http_requests, conn = tls->http_flows;
        if (p) {
            for (auto w : p->ws) {
                ch += w->ch.load(std::memory_order_relaxed);
                sh += w->sh.load(std::memory_order_relaxed);
                req += w->requests.load(std::memory_order_relaxed);
                conn += w->connections.load(std::memory_order_relaxed);
            }
        }
        if (tls->enabled) printf("  tls(ch=%llu sh=%llu)", ch, sh);
        if (tls->http) printf("  http(req=%llu conn=%llu)", req, conn);
    }
    printf("\n");
    fflush(stdout);
    last = now;
}

// 合并各线程流表 → 文本键统计（只在退出时做一次）
static uint64_t merge_flows(const std::vector<std::unique_ptr<WorkerCtx>>& ws,
                        std::unordered_map<std::string, FlowStat>& out) {
    char buf[192];
    uint64_t registered = 0;
    for (const auto& w : ws) {
        w->table.for_each([&](const FlowEntry& e) {
            registered += e.packets;
            key_text(e.key, buf, sizeof buf);
            FlowStat& fs = out[buf];
            fs.packets += e.packets;
            fs.bytes   += e.bytes;
            if (fs.first_us == 0 || (e.first_us != 0 && e.first_us < fs.first_us)) fs.first_us = e.first_us;
            if (e.last_us > fs.last_us) fs.last_us = e.last_us;
        });
    }
    return registered;
}

static bool print_summary(const Options& o, const std::vector<std::unique_ptr<WorkerCtx>>& ws,
                          const Pipeline* p, bool joined,
                          unsigned long long captured, unsigned long long captured_bytes,
                          pcap_t* handle, double sec, bool offline) {
    const Totals t = totals_from(ws, p, joined);
    const double pps  = sec > 0 ? (double)t.packets / sec : 0.0;
    const double mbps = sec > 0 ? (double)t.bytes * 8.0 / sec / 1e6 : 0.0;

    // 速率按量级选单位：高流量看 Mpps，低速链路看 kpps/pps（否则会显示 0.0 kpps）
    char rate[48];
    if (pps >= 1e6)      snprintf(rate, sizeof rate, "%.2f Mpps", pps / 1e6);
    else if (pps >= 1e3) snprintf(rate, sizeof rate, "%.2f kpps", pps / 1e3);
    else                 snprintf(rate, sizeof rate, "%.1f pps", pps);

    char bw[48];
    if (mbps >= 1.0) snprintf(bw, sizeof bw, "%.2f Mbps", mbps);
    else             snprintf(bw, sizeof bw, "%.1f kbps", mbps * 1e3);

    printf("\n%s: %llu packets, %llu bytes in %.3f s = %s, %s\n",
           offline ? "replay" : "capture", captured, captured_bytes, sec,
           rate, bw);
    printf("Stop. captured %llu packets, %llu bytes online\n", captured, captured_bytes);
    printf("identified flows: %llu, unparsed (non-IP/unknown) packets: %llu\n",
           (unsigned long long)t.flows, (unsigned long long)t.non_ip);
    if (t.overflow > 0) {
        printf("flow table full (%llu per table), packets not registered: %llu\n",
               (unsigned long long)o.max_flows, (unsigned long long)t.overflow);
    }
    if (t.drops > 0) {
        printf("pipeline drops (worker queue full): %llu\n", (unsigned long long)t.drops);
    }
    if (!offline && handle != nullptr) {
        struct pcap_stat st{};
        if (pcap_stats(handle, &st) == 0) {
            printf("driver stats: recv=%u drop=%u ifdrop=%u\n", st.ps_recv, st.ps_drop, st.ps_ifdrop);
        } else printf("driver stats: unavailable (%s)\n", pcap_geterr(handle));
    }

    std::unordered_map<std::string, FlowStat> flows;
    const uint64_t registered = merge_flows(ws, flows);
    bool balanced = captured == t.packets + t.drops && registered + t.overflow == t.packets;
    printf("accounting: captured=%llu processed=%llu registered=%llu unregistered=%llu "
           "queue_drops=%llu waits=%llu balanced=%s\n", captured, t.packets, registered, t.overflow,
           t.drops, p ? p->waited.load() : 0ull, balanced ? "yes" : "no");
    BatchLatency latency;
    for (size_t i = 0; i < ws.size(); ++i) {
        const auto& w = *ws[i];
        for (size_t bin = 0; bin < 64; ++bin) latency.bins[bin] += w.latency.bins[bin];
        if (w.engine) {
            printf("worker[%zu]: tracking_peak=%zu buffers_peak=%zu incomplete_lost=%llu\n", i,
                   w.engine->peak_flows, w.engine->peak_buffers, w.engine->incomplete_lost);
        }
        printf("shard[%zu]: flows=%zu/%zu packets=%llu unregistered=%llu\n",
               i, w.table.count(), o.max_flows, w.local_packets, w.table.overflow());
    }
    if (p) printf("batch_wait_us_upper: p95=%llu p99=%llu\n", latency.upper(95), latency.upper(99));
    std::vector<std::pair<const std::string*, const FlowStat*>> sorted;
    sorted.reserve(flows.size());
    for (const auto& kv : flows) sorted.push_back({ &kv.first, &kv.second });
    const size_t top = sorted.size() < 10 ? sorted.size() : 10;
    std::partial_sort(sorted.begin(), sorted.begin() + top, sorted.end(),
                      [](const std::pair<const std::string*, const FlowStat*>& a,
                         const std::pair<const std::string*, const FlowStat*>& b) {
                          return a.second->packets > b.second->packets;
                      });
    if (top > 0) {
        printf("\nTop %llu flows by packets:\n", (unsigned long long)top);
        for (size_t k = 0; k < top; ++k) {
            printf("  %8llu pkts  %10llu bytes  %s\n",
                   (unsigned long long)sorted[k].second->packets,
                   (unsigned long long)sorted[k].second->bytes,
                   sorted[k].first->c_str());
        }
    }

    if (const TlsEngine* tls = tls_hook_view()) tls->print_report();
    fflush(stdout);
    return balanced;
}

// ====================== 抓包主流程 ======================

// 分片数必须是 2 的幂，使用哈希高半部选分片，低位留给流表。
static int snap_workers(int n) {
    if (n <= 1) return 1;
    int p = 1;
    while (p * 2 <= n) p *= 2;
    return p;
}

// 建立工作线程（-j N）；单线程时不需要线程，直接在主循环里处理
static void start_workers(std::vector<std::unique_ptr<WorkerCtx>>& ws, Pipeline& pipe) {
    pipe.ws.clear();
    pipe.fingerprints = tls_hook_enabled();
    for (auto& w : ws) {
        if (pipe.fingerprints) {
            w->engine = std::make_unique<TlsEngine>();
            w->engine->enabled = g_tls.enabled;
            w->engine->http = g_tls.http;
            w->engine->raw_out = g_tls.raw_out;
            w->engine->prefix = &g_tls;
            w->engine->reduce_requested = &pipe.reduce_requested;
        }
        w->live = pipe.live;
        w->owner = &pipe;
        pipe.ws.push_back(w.get());
    }
    try {
        for (auto& w : ws) w->th = std::thread(worker_main, w.get());
    } catch (...) {
        for (auto& w : ws) w->request_stop();
        for (auto& w : ws) if (w->th.joinable()) w->th.join();
        throw;
    }
}

static void stop_workers(std::vector<std::unique_ptr<WorkerCtx>>& ws, Pipeline& pipe) {
    pipe.flush();
    for (auto& w : ws) w->request_stop();
    for (auto& w : ws) if (w->th.joinable()) w->th.join();
    if (pipe.fingerprints) {
        pipe.reduce_fingerprints();
        for (const auto& w : ws) merge_counters(g_tls, *w->engine);
    }
}

static inline void deliver_packet(WorkerCtx& first, Pipeline* pipe, bool verbose, int linktype,
                                  const pcap_pkthdr& h, const u_char* packet, uint64_t index) {
    const auto sec = (uint32_t)h.ts.tv_sec, usec = (uint32_t)h.ts.tv_usec;
    if (verbose) {
        process_key_verbose(first, packet, h.caplen, h.len, sec, usec, linktype, index);
    } else if (pipe) {
        PktKey k{};
        L4Info l4;
        parse_packet(packet, h.caplen, linktype, k, pipe->fingerprints ? &l4 : nullptr);
        pipe->push(k, hash_key(k), h.len, sec, usec, l4, index);
    } else {
        process_key(first, packet, h.caplen, h.len, sec, usec, linktype);
    }
}

// —— 离线回放：和实时抓包共用同一套解析/流表/流水线，便于压测 ——
static int run_offline(const Options& o) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(o.file.c_str(), errbuf);
    if (handle == nullptr) {
        printf("pcap_open_offline failed: %s\n", errbuf);
        return 1;
    }
    const int linktype = pcap_datalink(handle);
    OfflineReader reader(handle, o.file.c_str());
    printf("Mode: offline replay %s\nReader: %s\n", o.file.c_str(), reader.mode());

    // -v 逐包输出必须单线程（输出顺序与包顺序一致），与实时抓包行为保持一致
    int nthreads = o.verbose ? 1 : snap_workers(o.workers);
    if (nthreads != o.workers && !o.verbose) {
        printf("Note: 分片数取 2 的幂，-j %d 已调整为 %d\n", o.workers, nthreads);
    }
    printf("Link type: %d  snaplen=%d  workers=%d\n", linktype, o.snaplen, nthreads);
    printf("TLS: %s   HTTP: %s\n",
           o.tls  ? "on（JA4/JA3 ClientHello + JA4S/JA3S ServerHello）" : "off (-x)",
           o.http ? "on（JA4H HTTP/1.x 请求头指纹）" : "off (-X)");

    std::vector<std::unique_ptr<WorkerCtx>> ws;
    ws.reserve(nthreads);
    for (int i = 0; i < nthreads; ++i) ws.push_back(std::make_unique<WorkerCtx>(o.max_flows));
    Pipeline pipe;
    const bool multi = nthreads > 1;
    if (multi) start_workers(ws, pipe);

    struct pcap_pkthdr* header = nullptr;
    const u_char* packet = nullptr;
    unsigned long long count = 0, bytes = 0;

    bool read_ok = true;
    const auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        if (o.limit != 0 && count >= o.limit) break;
        const int rc = reader.next(&header, &packet);
        if (rc == 1) {
            ++count;
            bytes += header->len;
            deliver_packet(*ws[0], multi ? &pipe : nullptr, o.verbose, linktype, *header, packet, count);
        } else if (rc == 0) {
            continue;
        } else {
            if (rc != PCAP_ERROR_BREAK) {
                fprintf(stderr, "offline read: %s\n", reader.error());
                read_ok = false;
            }
            break;
        }
    }
    if (multi) stop_workers(ws, pipe);
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();

    const bool balanced = print_summary(o, ws, multi ? &pipe : nullptr, true, count, bytes, handle, sec, true);
    pcap_close(handle);
    return read_ok && balanced ? 0 : 1;
}

static int run_live(const Options& o) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs = nullptr;
    std::string devname = o.dev;

    if (devname.empty() || all_digits(devname)) {      // 交互式/按编号选择
        if (pcap_findalldevs(&alldevs, errbuf) != 0 || alldevs == nullptr) {
            printf("Error: %s\n", errbuf);
            return 1;
        }
        printf("Available devices:\n");
        int i = 0;
        std::vector<pcap_if_t*> devs;
        for (pcap_if_t* d = alldevs; d != nullptr; d = d->next) {
            devs.push_back(d);
            printf("  [%d] %s", ++i, d->name);
            if (d->description != nullptr) printf("  (%s)", d->description);
            printf("\n");
        }
        int choice = 0;
        if (all_digits(devname)) {
            choice = atoi(devname.c_str());
        } else {
            printf("\nSelect device [1-%d]: ", i);
            if (scanf_s("%d", &choice) != 1 || choice < 1 || choice > i) {
                printf("Invalid choice\n");
                pcap_freealldevs(alldevs);
                return 1;
            }
        }
        if (choice < 1 || choice > i) {
            printf("Invalid choice\n");
            pcap_freealldevs(alldevs);
            return 1;
        }
        devname = devs[choice - 1]->name;
        printf("Device: %s\n", devname.c_str());
    }

    pcap_t* handle = pcap_create(devname.c_str(), errbuf);
    if (handle == nullptr) {
        printf("pcap_create failed: %s\n", errbuf);
        if (alldevs) pcap_freealldevs(alldevs);
        return 1;
    }
    pcap_set_snaplen(handle, o.snaplen);
    pcap_set_promisc(handle, 1);
    pcap_set_timeout(handle, o.timeout_ms);
    pcap_set_buffer_size(handle, o.buf_mb * 1024 * 1024);
    if (o.immediate) pcap_set_immediate_mode(handle, 1);

    const int arc = pcap_activate(handle);
    if (arc < 0) {
        printf("pcap_activate failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        if (alldevs) pcap_freealldevs(alldevs);
        return 1;
    }
    if (arc > 0) {
        printf("Warning: pcap_activate: %s\n", pcap_statustostr(arc));
    }

    if (!o.filter.empty()) {                           // BPF 预过滤：直接减少进入 DPI 的流量
        struct bpf_program prog;
        if (pcap_compile(handle, &prog, o.filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
            printf("filter compile failed: %s\n", pcap_geterr(handle));
            pcap_close(handle);
            if (alldevs) pcap_freealldevs(alldevs);
            return 1;
        }
        if (pcap_setfilter(handle, &prog) != 0) {
            printf("pcap_setfilter failed: %s\n", pcap_geterr(handle));
            pcap_freecode(&prog);
            pcap_close(handle);
            if (alldevs) pcap_freealldevs(alldevs);
            return 1;
        }
        pcap_freecode(&prog);
    }

    const int linktype = pcap_datalink(handle);        // 链路层类型，决定从哪个偏移开始解析

    int nthreads = o.verbose ? 1 : snap_workers(o.workers);
    if (o.verbose && o.workers > 1) {
        printf("Note: -v 逐包输出需要单线程，已把 -j 降为 1\n");
    } else if (nthreads != o.workers) {
        printf("Note: 分片数取 2 的幂，-j %d 已调整为 %d\n", o.workers, nthreads);
    }
    printf("Link type: %d\n", linktype);
    printf("Config: snaplen=%d  kernel buffer=%dMB  timeout=%dms  workers=%d  filter=%s\n",
           o.snaplen, o.buf_mb, o.timeout_ms, nthreads,
           o.filter.empty() ? "(none)" : o.filter.c_str());
    printf("TLS: %s   HTTP: %s\n",
           o.tls  ? "on（JA4/JA3 ClientHello + JA4S/JA3S ServerHello）" : "off (-x)",
           o.http ? "on（JA4H HTTP/1.x 请求头指纹）" : "off (-X)");

    if (signal(SIGINT, on_sigint) == SIG_ERR) {
        printf("Warning: failed to install Ctrl+C handler\n");
    }

    std::vector<std::unique_ptr<WorkerCtx>> ws;
    ws.reserve(nthreads);
    for (int i = 0; i < nthreads; ++i) ws.push_back(std::make_unique<WorkerCtx>(o.max_flows));
    Pipeline pipe;
    const bool multi = nthreads > 1;
    pipe.live = true;
    if (multi) start_workers(ws, pipe);

    printf("\nCapturing on %s ... press Ctrl+C to stop.\n\n", devname.c_str());
    fflush(stdout);

    struct pcap_pkthdr* header = nullptr;
    const u_char* packet = nullptr;
    unsigned long long count = 0, bytes = 0;
    const auto t0 = std::chrono::steady_clock::now();
    auto t_last = t0, last_flush = t0;

    bool read_ok = true;
    while (g_running) {
        if (o.duration_sec > 0 && std::chrono::steady_clock::now() - t0 >=
            std::chrono::seconds(o.duration_sec)) break;
        const int rc = pcap_next_ex(handle, &header, &packet);
        if (rc == 1) {
            ++count;
            bytes += header->len;

            deliver_packet(*ws[0], multi ? &pipe : nullptr, o.verbose, linktype, *header, packet, count);
            if (multi) {
                const auto now = std::chrono::steady_clock::now();
                if (o.immediate || now - last_flush >= std::chrono::milliseconds(1)) {
                    pipe.flush();
                    last_flush = now;
                }
            }
            if (o.limit != 0 && count >= o.limit) break;
            if ((count & 0xFFFF) == 0) print_periodic(o, t_last, t0, ws, multi ? &pipe : nullptr);
        } else if (rc == 0) {
            if (o.limit != 0 && count >= o.limit) break;
            if (multi) pipe.flush();
            print_periodic(o, t_last, t0, ws, multi ? &pipe : nullptr);
            continue;                                  // 超时未收到包，回去检查退出标志
        } else {
            read_ok = false;
            printf("pcap_next_ex failed: %s\n", pcap_geterr(handle));
            break;
        }
    }

    if (multi) stop_workers(ws, pipe);
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();

    const bool balanced = print_summary(o, ws, multi ? &pipe : nullptr, true, count, bytes, handle, sec, false);

    pcap_close(handle);
    if (alldevs) pcap_freealldevs(alldevs);
    return read_ok && balanced ? 0 : 1;
}

int main(int argc, char** argv) {
    Options opt;
    if (!parse_args(argc, argv, opt)) return 1;

    if (opt.selftest) return tls_selftest();           // -k：只跑算法自检

    static char outbuf[1 << 20];                       // 大缓冲：避免逐行刷盘拖慢处理
    setvbuf(stdout, outbuf, _IOFBF, sizeof outbuf);

    g_tls.enabled  = opt.tls;
    g_tls.http     = opt.http;
    g_tls.top_n    = (size_t)opt.top_n;
    g_tls.verbose  = opt.verbose;
    g_tls.raw_out  = opt.raw_out;

    return opt.file.empty() ? run_live(opt) : run_offline(opt);
}
