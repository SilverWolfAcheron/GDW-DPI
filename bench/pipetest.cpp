// pipetest.cpp —— 把 main.cpp 的处理逻辑原样引入（只把它的 main 改名），
// 用内存里的合成帧打满处理路径，把“读包 I/O”从测量里彻底剔除。
// 目的：单独量出 DPI 处理（解析 + 哈希 + 流表 + 分片流水线）的吞吐与多线程扩展性，
//       因为离线回放时 libpcap 读文件本身就是瓶颈（约 5.7 Mpps），盖住了处理侧。
//
// 用法：pipetest.exe [packets]      默认 5000000

#define main dpi_main_disabled
#include "../main.cpp"
#undef main

static const int kNFrames = 8192;
static u_char    g_frame[kNFrames][1514];
static uint32_t  g_flen[kNFrames];

// 合成以太网帧：IPv4+TCP 小包为主，4% 1514B 大包，约 1.5% ARP（非 IP 路径）
static void build_frames(uint32_t flows) {
    for (int i = 0; i < kNFrames; ++i) {
        const uint32_t f   = (uint32_t)i % flows;
        const bool     big = (i % 25) == 0;
        const bool     arp = (i % 64) == 3;
        u_char* p = g_frame[i];
        memset(p, 0, 64);

        if (arp) {
            p[12] = 0x08; p[13] = 0x06;                 // ARP：走非 IP 分支
            g_flen[i] = 64;
            continue;
        }

        p[12] = 0x08; p[13] = 0x00;                     // IPv4
        p[14] = 0x45;                                   // version 4 / IHL 5
        p[16] = 0x00; p[17] = 0x28;                     // tot_len = 40
        p[22] = 64;                                     // TTL
        p[23] = 6;                                      // TCP
        p[26] = 10; p[27] = (u_char)((f >> 16) & 0xff);
        p[28] = (u_char)((f >> 8) & 0xff); p[29] = (u_char)(f & 0xff);
        p[30] = 93; p[31] = 184; p[32] = 216; p[33] = 34;
        const uint16_t sp = (uint16_t)(1024 + (f * 7) % 60000);
        const uint16_t dp = (i % 8) == 0 ? 53 : 443;
        p[34] = (u_char)(sp >> 8); p[35] = (u_char)(sp & 0xff);
        p[36] = (u_char)(dp >> 8); p[37] = (u_char)(dp & 0xff);
        p[46] = 0x50; p[47] = 0x02;                     // data offset 5 / SYN
        if (big) { p[16] = 0x05; p[17] = 0xdc; g_flen[i] = 1514; }  // tot_len = 1500
        else       g_flen[i] = 64;
    }
}

// ① 只做解析 + 哈希，不进流表、不分片：量解析本身的成本
static double bench_parse(unsigned long long n, uint64_t* sink) {
    uint64_t acc = 0;
    const auto t0 = std::chrono::steady_clock::now();
    for (unsigned long long i = 0; i < n; ++i) {
        const int idx = (int)(i & (kNFrames - 1));
        PktKey k;
        memset(&k, 0, sizeof k);
        parse_packet(g_frame[idx], g_flen[idx], 1, k);
        acc += hash_key(k);
    }
    const auto t1 = std::chrono::steady_clock::now();
    *sink = acc;
    return std::chrono::duration<double>(t1 - t0).count();
}

// ② 完整处理路径：解析 + 哈希 + 流表（可选分片到 N 个工作线程）
struct PipeResult {
    double   sec = 0;
    uint64_t packets = 0, drops = 0, waited = 0, nonip = 0;
    size_t   flows = 0;
    bool     consistent = true;
};

static PipeResult bench_pipeline(int threads, unsigned long long n, size_t expect_flows) {
    PipeResult R;
    std::vector<std::unique_ptr<WorkerCtx>> ws;
    for (int i = 0; i < threads; ++i) ws.push_back(std::make_unique<WorkerCtx>(1u << 16));
    Pipeline pipe;
    const bool multi = threads > 1;
    if (multi) start_workers(ws, pipe);

    const auto t0 = std::chrono::steady_clock::now();
    for (unsigned long long i = 0; i < n; ++i) {
        const int idx = (int)(i & (kNFrames - 1));
        const u_char* d = g_frame[idx];
        const uint32_t len = g_flen[idx];
        if (multi) {                                     // 抓包线程解析 → 按哈希分片
            PktKey k;
            memset(&k, 0, sizeof k);
            parse_packet(d, len, 1, k);
            pipe.push(k, hash_key(k), len, 0, (uint32_t)(i & 0xfffff));
        } else {
            process_key(*ws[0], d, len, len, 0, (uint32_t)(i & 0xfffff), 1);
        }
    }
    if (multi) stop_workers(ws, pipe);                   // flush + join
    const auto t1 = std::chrono::steady_clock::now();
    R.sec = std::chrono::duration<double>(t1 - t0).count();

    for (auto& w : ws) {
        R.packets += w->local_packets;
        R.nonip   += w->local_nonip;
        R.flows   += w->table.count();
    }
    R.drops  = pipe.dropped.load();
    R.waited = pipe.waited.load();
    R.consistent = (R.flows == expect_flows);
    return R;
}

int main(int argc, char** argv) {
    const unsigned long long n = argc > 1 ? _strtoui64(argv[1], nullptr, 10) : 5000000ull;
    const uint32_t flows = 4096;

    build_frames(flows);
    printf("synthetic frames: %d (flow span %u), packets per run: %llu\n",
           kNFrames, flows, n);

    // 先算出单线程的期望流数（4096 个 TCP 流 + 1 个 ARP 键 = 4097）
    uint64_t sink = 0;
    const double pt = bench_parse(n, &sink);
    printf("parse+hash only (no table, 1 thread): %.3f s = %.2f Mpps  [sink=%llu]\n",
           pt, n / pt / 1e6, (unsigned long long)sink);

    size_t expect = 0;
    for (int j = 1; j <= 8; j = j * 2) {
        PipeResult R = bench_pipeline(j, n, expect == 0 ? (size_t)-1 : expect);
        if (j == 1) { expect = R.flows; R.consistent = true; }
        printf("-j %d: %.3f s = %.2f Mpps | flows=%zu (single-thread %zu, %s) "
               "drops=%llu waited=%llu nonip=%llu | handled=%llu\n",
               j, R.sec, n / R.sec / 1e6, R.flows, expect,
               R.consistent ? "match" : "MISMATCH",
               (unsigned long long)R.drops, (unsigned long long)R.waited,
               (unsigned long long)R.nonip, (unsigned long long)R.packets);
    }
    return 0;
}
