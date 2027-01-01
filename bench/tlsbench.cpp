// tlsbench.cpp - 量测 TLS/JA3/JA4 指纹识别在热路径上的成本。
// 用官方测试 pcap 里的真实 TLS 记录，给每个重复配一个唯一源端口（保证每次都是新连接、不会被 done_ch 跳过），
// 分别量测「只解析五元组」与「解析 + TLS 引擎」的吞吐，并打印引擎汇总做正确性对照。
// usage: tlsbench.exe <pcap> [reps]
#define main dpi_main_disabled
#include "../main.cpp"
#undef main

#include <vector>
#include <chrono>

struct Frame {
    std::vector<uint8_t> payload;
    PktKey key;
    uint32_t seq = 0;
    uint32_t len = 0;
};

int main(int argc, char** argv) {
    const char* file = (argc > 1) ? argv[1] : "bench\\ref\\tls-alpn-h2.pcap";
    const int   reps = (argc > 2) ? atoi(argv[2]) : 50000;

    char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
    pcap_t* ph = pcap_open_offline(file, errbuf);
    if (!ph) { printf("pcap_open_offline(%s) failed: %s\n", file, errbuf); return 2; }
    const int lt = pcap_datalink(ph);

    Frame c2s, s2c;
    bool has_c2s = false, has_s2c = false;
    struct pcap_pkthdr* hdr = nullptr;
    const u_char* pkt = nullptr;
    while (pcap_next_ex(ph, &hdr, &pkt) == 1) {
        PktKey k;
        memset(&k, 0, sizeof k);
        L4Info l4;
        if (!parse_packet(pkt, hdr->caplen, lt, k, &l4)) continue;
        if (k.proto != 6 || l4.payload == nullptr || l4.plen == 0) continue;
        Frame f;
        f.payload.assign(l4.payload, l4.payload + l4.plen);
        f.key = k;
        f.seq = l4.seq;
        f.len = hdr->len;
        if (k.dport == 443) { c2s = std::move(f); has_c2s = true; }
        else if (k.sport == 443) { s2c = std::move(f); has_s2c = true; }
    }
    pcap_close(ph);
    printf("source=%s reps=%d  frames: client->443=%d server->%d (client payload bytes=%llu)\n",
           file, reps, (int)has_c2s, (int)has_s2c,
           (unsigned long long)(has_c2s ? c2s.payload.size() : 0));
    if (!has_c2s && !has_s2c) { printf("no TCP payload frames found\n"); return 2; }

    const long long packets = (long long)reps * ((has_c2s ? 1 : 0) + (has_s2c ? 1 : 0));
    std::vector<uint8_t> sink(1);

    // --- 基线：只解析五元组（等价 -x 关闭 TLS） ---
    auto t0 = std::chrono::steady_clock::now();
    uint64_t acc = 0;
    for (int r = 0; r < reps; ++r) {
        const uint16_t eph = (uint16_t)(1024 + (r % 60000));
        PktKey k = c2s.key; k.sport = eph; k.dport = 443;
        acc += k.sport;
        if (has_s2c) { PktKey k2 = s2c.key; k2.sport = 443; k2.dport = eph; acc += k2.dport; }
    }
    auto t1 = std::chrono::steady_clock::now();
    const double parse_s = std::chrono::duration<double>(t1 - t0).count();
    sink[0] = (uint8_t)acc;

    // --- 探针 A：只做 ClientHello 解析 + 指纹拼装 + 摘要（不碰任何表） ---
    const uint8_t* body = c2s.payload.data();
    size_t body_len = c2s.payload.size();
    const size_t hs_body = (body_len > 9) ? body_len - 9 : 0;      // 跳过 TLS 记录头 5 + 握手头 4
    auto a0 = std::chrono::steady_clock::now();
    uint64_t acc2 = 0;
    if (hs_body > 0) {
        for (int r = 0; r < reps; ++r) {
            TlsHello h;
            if (tls_parse_hello(body + 9, hs_body, TLS_HS_CLIENT_HELLO, h)) {
                TlsFp f;
                tls_fp_client(h, f, true);                 // 含 JA4_o/JA4_r/JA4_ro（-R 语义）
                acc2 += (uint8_t)f.ja4[0];
            }
        }
    }
    auto a1 = std::chrono::steady_clock::now();
    const double probe_s = std::chrono::duration<double>(a1 - a0).count();
    sink[0] ^= (uint8_t)acc2;

    // --- 探针 A2：同上，但不开 -R（不生成 JA4_o/JA4_r/JA4_ro） ---
    auto a2t0 = std::chrono::steady_clock::now();
    if (hs_body > 0) {
        for (int r = 0; r < reps; ++r) {
            TlsHello h;
            if (tls_parse_hello(body + 9, hs_body, TLS_HS_CLIENT_HELLO, h)) {
                TlsFp f;
                tls_fp_client(h, f, false);                // 默认路径
                acc2 += (uint8_t)f.ja4[0];
            }
        }
    }
    auto a2t1 = std::chrono::steady_clock::now();
    const double probe_noraw_s = std::chrono::duration<double>(a2t1 - a2t0).count();
    sink[0] ^= (uint8_t)acc2;

    // --- 探针 B：连接跟踪表的插入与回收（同样 4096 上限） ---
    auto b0 = std::chrono::steady_clock::now();
    {
        std::unordered_map<PktKey, TlsFlowState, PktKeyHash, PktKeyEq> m;
        for (int r = 0; r < reps; ++r) {
            const uint16_t eph = (uint16_t)(1024 + (r % 60000));
            PktKey k = c2s.key; k.sport = eph; k.dport = 443;
            if (m.find(k) == m.end()) { if (m.size() >= 4096) m.clear(); TlsFlowState& st = m[k]; st.last_us = (uint64_t)r; }
        }
        acc2 += m.size();
    }
    auto b1 = std::chrono::steady_clock::now();
    const double map_s = std::chrono::duration<double>(b1 - b0).count();
    sink[0] ^= (uint8_t)acc2;

    // --- 处理路径：parse_packet + TLS 引擎 ---
    g_tls.enabled = true;
    g_tls.verbose = false;
    g_tls.raw_out = false;
    uint64_t ts = 1700000000000000ull;
    auto t2 = std::chrono::steady_clock::now();
    for (int r = 0; r < reps; ++r) {
        const uint16_t eph = (uint16_t)(1024 + (r % 60000));
        ts += 1000;
        if (has_c2s) {
            PktKey k = c2s.key; k.sport = eph; k.dport = 443;
            L4Info l4; l4.payload = c2s.payload.data(); l4.plen = c2s.payload.size(); l4.seq = c2s.seq;
            g_tls.on_packet(k, l4, ts);
        }
        if (has_s2c) {
            PktKey k = s2c.key; k.sport = 443; k.dport = eph;
            L4Info l4; l4.payload = s2c.payload.data(); l4.plen = s2c.payload.size(); l4.seq = s2c.seq;
            g_tls.on_packet(k, l4, ts);
        }
    }
    auto t3 = std::chrono::steady_clock::now();
    const double tls_s = std::chrono::duration<double>(t3 - t2).count();
    sink[0] ^= (uint8_t)ts;

    const double pf = packets / parse_s / 1e6;
    const double tf = packets / tls_s / 1e6;
    printf("key-only  : %lld frames in %.4f s = %.2f Mframe/s (%.1f ns/frame)\n",
           packets, parse_s, pf, parse_s * 1e9 / (double)packets);
    printf("probe A   : ClientHello 解析+指纹+摘要 %d 次 in %.4f s = %.1f ns/次\n",
           reps, probe_s, probe_s * 1e9 / (double)reps);
    printf("probe A2  : 同上但不开 -R（不生成原始串） %d 次 in %.4f s = %.1f ns/次\n",
           reps, probe_noraw_s, probe_noraw_s * 1e9 / (double)reps);
    printf("probe B   : 跟踪表插入/清空 %d 次 in %.4f s = %.1f ns/次\n",
           reps, map_s, map_s * 1e9 / (double)reps);
    printf("parse+TLS : %lld frames in %.4f s = %.2f Mframe/s (%.1f ns/frame)\n",
           packets, tls_s, tf, tls_s * 1e9 / (double)packets);
    printf("TLS engine cost: %.1f ns/frame (%.2fx of key-only)\n",
           (tls_s - parse_s) * 1e9 / (double)packets, tf > 0 ? (1.0 / tf) / (1.0 / pf) : 0.0);
    printf("sink=%u\n", (unsigned)sink[0]);
    g_tls.print_report();
    return 0;
}
