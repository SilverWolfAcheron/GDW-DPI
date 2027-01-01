// httpbench.cpp - HTTP/JA4H 热路径开销分解（内存合成请求，不涉及 pcap I/O）
//
//   httpbench.exe [iterations]
//
// 口径（每请求耗时 ns/req 与 Mreq/s）：
//   C   只解析 http_parse_request（字符串分配 + SHA256）
//   C2  只解析，但 4096 条请求头名各不相同（摘要缓存 100% 不命中 = 最坏情况）
//   A2  复用同一条连接（解析 + 指纹记账，但不新建连接状态）
//   B1  每请求一个独立五元组（真实场景：解析 + 记账 + 新建连接状态）
//   B1u 同 B1，但头名唯一（最坏情况全量）
//   B2  HTTP 关闭（请求根本不会被判定为 HTTP → 不建连接状态）
//   F   纯容器churn：唯一键插入 TlsFlowState 表、满 4096 整表清空（量化分配/回收）
//   D   指纹引擎整体关闭（parse_packet + 五元组哈希地板）
// 拆解：解析 = C；记账 = A2-C；连接状态 = B1-A2；容器地板 = F；包路径地板 = D
#define main dpi_main_disabled
#include "../main.cpp"
#undef main

#include <chrono>
#include <cstdio>

static const char* kReqs[] = {
    "GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n",
    "GET /api/v1/items?page=2 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n",
    "POST /submit HTTP/1.1\r\nHost: forms.example.com\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
    "HEAD / HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: probe/1.0\r\nConnection: close\r\n\r\n"
};
static const size_t kNumReqs = sizeof(kReqs) / sizeof(kReqs[0]);

// 构造一帧以太网/IPv4/TCP，载荷是一条完整 HTTP 请求
static size_t build_frame(uint8_t* buf, const std::string& req, uint32_t sip, uint16_t sport, uint32_t seq) {
    size_t o = 0;
    for (int i = 0; i < 6; ++i) buf[o++] = 0x02;
    for (int i = 0; i < 6; ++i) buf[o++] = 0x03;
    buf[o++] = 0x08; buf[o++] = 0x00;
    const uint16_t ip_total = (uint16_t)(20 + 20 + req.size());
    buf[o++] = 0x45; buf[o++] = 0x00;
    buf[o++] = (uint8_t)(ip_total >> 8); buf[o++] = (uint8_t)ip_total;
    buf[o++] = 0; buf[o++] = 0;
    buf[o++] = 0x40; buf[o++] = 0x00;
    buf[o++] = 64; buf[o++] = 6;
    buf[o++] = 0; buf[o++] = 0;
    buf[o++] = (uint8_t)(sip >> 24); buf[o++] = (uint8_t)(sip >> 16); buf[o++] = (uint8_t)(sip >> 8); buf[o++] = (uint8_t)sip;
    buf[o++] = 93; buf[o++] = 184; buf[o++] = 216; buf[o++] = 34;
    buf[o++] = (uint8_t)(sport >> 8); buf[o++] = (uint8_t)sport;
    buf[o++] = 0x00; buf[o++] = 0x50;                       // dport 80
    buf[o++] = (uint8_t)(seq >> 24); buf[o++] = (uint8_t)(seq >> 16); buf[o++] = (uint8_t)(seq >> 8); buf[o++] = (uint8_t)seq;
    buf[o++] = 0; buf[o++] = 0; buf[o++] = 0; buf[o++] = 0;
    buf[o++] = 0x50; buf[o++] = 0x18;
    buf[o++] = 0xff; buf[o++] = 0xff;
    buf[o++] = 0; buf[o++] = 0;
    buf[o++] = 0; buf[o++] = 0;
    memcpy(buf + o, req.data(), req.size());
    o += req.size();
    return o;
}

template <typename Fn>
static double bench(const char* name, uint64_t iters, Fn fn) {
    const auto t0 = std::chrono::steady_clock::now();
    fn();
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();
    const double nsp = sec * 1e9 / (double)iters;
    std::printf("%-44s %8.1f ns/req  %6.2f Mreq/s\n", name, nsp, (double)iters / sec / 1e6);
    return nsp;
}

int main(int argc, char** argv) {
    uint64_t iters = (argc > 1) ? strtoull(argv[1], nullptr, 10) : 300000;
    if (iters < 1000) iters = 1000;

    HttpFp fp;
    if (!http_parse_request((const uint8_t*)kReqs[0], strlen(kReqs[0]), fp)) {
        std::printf("http_parse_request 失败\n");
        return 1;
    }
    std::printf("样本 JA4H = %s\n迭代 %llu 次   sizeof(TlsFlowState)=%zu B  kMaxTlsFlows=%zu\n\n",
                fp.ja4h.c_str(), (unsigned long long)iters, sizeof(TlsFlowState), kMaxTlsFlows);

    uint64_t sink = 0;
    uint8_t frame[2048];

    // 最坏情况语料：4096 条请求，头名各不相同（直连摘要缓存必然不命中）；
    // 请求文本在计时循环外构造，循环里只轮换，避免把 std::string 构造算进成本。
    std::vector<std::string> uniq;
    uniq.reserve(4096);
    for (int i = 0; i < 4096; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "X-Trace-%04d", i);
        std::string r = std::string("GET /p") + nm + " HTTP/1.1\r\nHost: www.example.com\r\n";
        r += nm; r += ": 1\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n";
        uniq.push_back(r);
    }

    // C：只解析
    const double c = bench("C   只解析 http_parse_request", iters, [&] {
        for (uint64_t i = 0; i < iters; ++i) {
            HttpFp f;
            const char* r = kReqs[i & 3u];
            if (http_parse_request((const uint8_t*)r, strlen(r), f)) sink += f.ja4h.size() + (uint64_t)f.hcount;
        }
    });

    // C2：只解析，但头名唯一（摘要缓存 100% 不命中 = 最坏情况）
    const double c2 = bench("C2  只解析（头名唯一，摘要缓存不命中）", iters, [&] {
        for (uint64_t i = 0; i < iters; ++i) {
            HttpFp f;
            const std::string& r = uniq[i & 4095u];
            if (http_parse_request((const uint8_t*)r.data(), r.size(), f)) sink += f.ja4h.size() + (uint64_t)f.hcount;
        }
    });

    // A2：复用同一条连接的整包路径
    double a2 = 0;
    {
        g_tls.enabled = true; g_tls.http = true; g_tls.verbose = false; g_tls.raw_out = false;
        g_tls.clear_flows();
        PktKey k0;
        memset(&k0, 0, sizeof k0);
        L4Info l4;
        const size_t n0 = build_frame(frame, kReqs[0], 0x0a000001u, 40000, 1000);
        parse_packet(frame, n0, 1, k0, &l4);
        g_tls.on_packet(k0, l4, 1700000000000000ull);          // 先把连接建起来
        a2 = bench("A2  复用连接（解析+记账，无新建）", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) {
                const std::string& r = kReqs[i & 3u];
                const size_t n = build_frame(frame, r, 0x0a000001u, 40000, 1000);
                if (!parse_packet(frame, n, 1, k0, &l4)) continue;
                TlsFlowState& st = g_tls.flows[k0];            // 重置连接状态，强制每次重新解析
                st.kind = 2; st.http_state = 0; st.http_len = 0; st.http_skip = 0; st.next_seq = l4.seq;
                g_tls.on_packet(k0, l4, 1700000000000000ull + i * 1000ull);
                sink += k0.sport;
            }
        });
    }

    // B1：每请求一个独立五元组
    double b1 = 0;
    {
        g_tls.clear_flows();
        b1 = bench("B1  每请求新连接（真实：+新建/回收状态）", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) {
                const std::string& r = kReqs[i & 3u];
                const uint16_t sport = (uint16_t)(1024u + (i % 60000u));
                const uint32_t sip = 0x0a000001u + (uint32_t)(i % 64u);
                const size_t n = build_frame(frame, r, sip, sport, 1000);
                PktKey k;
                memset(&k, 0, sizeof k);
                L4Info l4;
                if (parse_packet(frame, n, 1, k, &l4)) {
                    g_tls.on_packet(k, l4, 1700000000000000ull + i * 1000ull);
                    sink += k.sport;
                }
            }
        });
    }

    // B1u：每请求新连接 + 头名唯一（最坏情况全量）
    double b1u = 0;
    {
        g_tls.clear_flows();
        b1u = bench("B1u 每请求新连接（头名唯一，最坏情况）", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) {
                const std::string& r = uniq[i & 4095u];
                const uint16_t sport = (uint16_t)(1024u + (i % 60000u));
                const uint32_t sip = 0x0a000001u + (uint32_t)(i % 64u);
                const size_t n = build_frame(frame, r, sip, sport, 1000);
                PktKey k;
                memset(&k, 0, sizeof k);
                L4Info l4;
                if (parse_packet(frame, n, 1, k, &l4)) {
                    g_tls.on_packet(k, l4, 1700000000000000ull + i * 1000ull);
                    sink += k.sport;
                }
            }
        });
    }

    // B2：HTTP 关闭（请求不会被当作 HTTP，也就不建连接状态）
    {
        g_tls.http = false;
        g_tls.clear_flows();
        bench("B2  HTTP 关闭（不建连接状态）", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) {
                const std::string& r = kReqs[i & 3u];
                const uint16_t sport = (uint16_t)(1024u + (i % 60000u));
                const size_t n = build_frame(frame, r, 0x0a000001u, sport, 1000);
                PktKey k;
                memset(&k, 0, sizeof k);
                L4Info l4;
                if (parse_packet(frame, n, 1, k, &l4)) {
                    g_tls.on_packet(k, l4, 1700000000000000ull + i * 1000ull);
                    sink += k.sport;
                }
            }
        });
    }

    // F：纯容器 churn（等价于 touch_flow + evict_old 的整表清空）
    double fv = 0;
    {
        typedef std::unordered_map<PktKey, TlsFlowState, PktKeyHash, PktKeyEq> Map;
        Map m;
        fv = bench("F   纯容器：唯一键插入 + 满表清空", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) {
                PktKey k;
                memset(&k, 0, sizeof k);
                k.ver = 4; k.proto = 6; k.has_ports = 1;
                k.sport = (uint16_t)(1024u + (i % 60000u));
                k.dport = 80;
                k.src[15] = (uint8_t)(0x0a000001u + (uint32_t)(i % 64u));
                if (m.size() >= kMaxTlsFlows) m.clear();
                m[k].last_us = i;
                sink += m.size();
            }
        });
    }

    // G：SHA256 单独成本（JA4H 每请求 1~3 次）
    {
        const std::string short_s = "hostuser-agentacceptaccept-language";      // 39 B → 2 block
        const std::string long_s  = std::string(150, 'x');                       // 150 B → 4 block
        char out[13];
        bench("G1  sha12(39B)", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) { sha12(short_s, out); sink += out[0]; }
        });
        bench("G2  sha12(150B)", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) { sha12(long_s, out); sink += out[0]; }
        });
        // G3：4096 个互不相同的 36B 输入（名字保证不截断；缓存必然不命中 = 纯 SHA256 + 查表开销）
        std::vector<std::string> keys;
        keys.reserve(4096);
        for (int i = 0; i < 4096; ++i) {
            char nm[64];
            snprintf(nm, sizeof nm, "hostuser-agentacceptX-Trace-%08d", i);
            keys.push_back(nm);
        }
        bench("G3  sha12(39B，4096 个不同输入)", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) { sha12(keys[i & 4095u], out); sink += out[0]; }
        });
    }

    // D：指纹引擎整体关闭
    double d = 0;
    {
        g_tls.enabled = false; g_tls.http = false;
        d = bench("D   关指纹引擎（parse_packet + hash_key）", iters, [&] {
            for (uint64_t i = 0; i < iters; ++i) {
                const std::string& r = kReqs[i & 3u];
                const size_t n = build_frame(frame, r, 0x0a000001u, 40000, (uint32_t)(1000 + i * r.size()));
                PktKey k;
                memset(&k, 0, sizeof k);
                L4Info l4;
                if (parse_packet(frame, n, 1, k, &l4)) sink += hash_key(k);
            }
        });
    }

    std::printf("\n拆解: 解析 C=%.1f | 记账 A2-C=%.1f | 连接状态 B1-A2=%.1f | 全量 B1=%.1f | 容器地板 F=%.1f | 包地板 D=%.1f\n",
                c, a2 - c, b1 - a2, b1, fv, d);
    std::printf("最坏情况（头名全不同）: 解析 C2=%.1f | 全量 B1u=%.1f | 全量/解析 比 = %.2fx\n",
                c2, b1u, b1u / c2);
    std::printf("\n[sink=%llu]\n", (unsigned long long)sink);
    return 0;
}
