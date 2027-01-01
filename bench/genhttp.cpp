// genhttp.cpp - synthetic HTTP/1.1 request pcap generator (JA4H benchmarks)
//
//   genhttp.exe <count> <out.pcap> [uniq|serial|interleave]
//
// `uniq` 让每个请求多带一个名字唯一的头（X-Trace-00000001…），用于测最坏情况：
// 摘要缓存必然不命中（真实流量里重复头集是常态，唯一头集是上界）。
// serial 将请求行和头部相邻发送，interleave 先发全部请求行，再发全部头部。
#define _CRT_SECURE_NO_WARNINGS
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>

// pcap file headers are host(little)-endian; protocol fields are big-endian.
static void w16be(std::vector<uint8_t>& v, uint16_t x) { v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)(x & 0xff)); }
static void w32be(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((uint8_t)(x >> 24)); v.push_back((uint8_t)(x >> 16)); v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x);
}

int main(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "usage: genhttp <count> <out.pcap> [uniq|serial|interleave]\n"); return 2; }
    const uint32_t count = (uint32_t)strtoul(argv[1], nullptr, 10);
    FILE* f = fopen(argv[2], "wb");
    if (!f) { fprintf(stderr, "cannot open %s\n", argv[2]); return 1; }

    uint8_t gh[24];
    uint32_t magic = 0xa1b2c3d4; memcpy(gh, &magic, 4);
    uint16_t vmaj = 2, vmin = 4; memcpy(gh + 4, &vmaj, 2); memcpy(gh + 6, &vmin, 2);
    int32_t tz = 0; memcpy(gh + 8, &tz, 4);
    uint32_t sig = 0; memcpy(gh + 12, &sig, 4);
    uint32_t snap = 65535; memcpy(gh + 16, &snap, 4);
    uint32_t lt = 1; memcpy(gh + 20, &lt, 4);
    fwrite(gh, 1, sizeof gh, f);

    const char* reqs[] = {
        "GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n",
        "GET /api/v1/items?page=2 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n",
        "POST /submit HTTP/1.1\r\nHost: forms.example.com\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
        "HEAD / HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: probe/1.0\r\nConnection: close\r\n\r\n"
    };

    std::vector<uint8_t> pkt;
    const bool uniq = (argc > 3 && strcmp(argv[3], "uniq") == 0);
    const bool serial = argc > 3 && strcmp(argv[3], "serial") == 0;
    const bool interleave = argc > 3 && strcmp(argv[3], "interleave") == 0;
    const bool split = serial || interleave;
    for (uint64_t n = 0; n < uint64_t(count) * (split ? 2 : 1); ++n) {
        const auto i = uint32_t(serial ? n / 2 : interleave ? n % count : n);
        std::string req = reqs[i & 3u];
        uint32_t seq = 1000u + i * 7u;
        if (split) {
            const size_t cut = req.find("\r\n") + 2;
            if (serial ? n % 2 != 0 : n >= count) {
                seq += (uint32_t)cut;
                req.erase(0, cut);
            } else req.resize(cut);
        }
        if (uniq) {
            char extra[48];
            snprintf(extra, sizeof extra, "X-Trace-%08u: 1\r\n", i);
            req.insert(req.size() - 2, extra);                    // 插在结尾 CRLFCRLF 之前
        }
        const uint32_t sport = 1024u + (i % 60000u);
        const uint32_t dport = 80u;
        const uint32_t sip = 0x0a000001u + (i % 64u);
        const uint32_t dip = 0x5db8d822u;

        pkt.clear();
        for (int k = 0; k < 6; ++k) pkt.push_back(0x02);          // dst MAC
        for (int k = 0; k < 6; ++k) pkt.push_back(0x03);          // src MAC
        w16be(pkt, 0x0800);                                       // IPv4
        pkt.push_back(0x45); pkt.push_back(0x00);                 // v4, ihl 5
        w16be(pkt, (uint16_t)(20 + 20 + req.size()));
        w16be(pkt, (uint16_t)(i & 0xffff));                       // id
        w16be(pkt, 0x4000);                                       // DF
        pkt.push_back(64); pkt.push_back(6);                      // ttl, TCP
        w16be(pkt, 0);                                            // checksum (not validated)
        w32be(pkt, sip); w32be(pkt, dip);
        w16be(pkt, (uint16_t)sport); w16be(pkt, (uint16_t)dport);
        w32be(pkt, seq);
        w32be(pkt, 0);                                            // ack
        pkt.push_back(0x50); pkt.push_back(0x18);                 // data offset 5, PSH|ACK
        w16be(pkt, 0xffff); w16be(pkt, 0);                        // window, checksum
        w16be(pkt, 0);                                            // urgent
        pkt.insert(pkt.end(), req.begin(), req.end());

        uint8_t ph[16];
        const uint64_t us = n * (split ? 10 : 1000);
        uint32_t ts = 1700000000u + uint32_t(us / 1000000), tus = uint32_t(us % 1000000);
        memcpy(ph, &ts, 4); memcpy(ph + 4, &tus, 4);
        uint32_t incl = (uint32_t)pkt.size(), orig = (uint32_t)pkt.size();
        memcpy(ph + 8, &incl, 4); memcpy(ph + 12, &orig, 4);
        fwrite(ph, 1, sizeof ph, f);
        fwrite(pkt.data(), 1, pkt.size(), f);
    }
    const bool failed = ferror(f) != 0;
    if (fclose(f) || failed) { perror("pcap write"); return 1; }
    printf("generated %u HTTP requests%s -> %s\n", count, uniq ? " (uniq headers)" : "", argv[2]);
    return 0;
}
