// 生成合成 pcap 文件，用于离线回放压测（DPI 处理吞吐基准）
//   用法: genpcap.exe <包数> <输出文件>
// 流量构成（接近真实链路的"头重脚轻"混合）：
//   78% IPv4 TCP/UDP（小包，含双向）  12% IPv6 TCP
//    4% IPv4 TCP 满载 1514B           4% IPv6 UDP 512B
//    1.5% ARP                        0.5% 802.3 STP BPDU
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>

static uint8_t g_buf[2048];

static void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static void eth(uint8_t* p, uint16_t et) {
    memset(p, 0, 14);
    for (int i = 0; i < 6; ++i) p[i] = 0xAA;          // 目的 MAC
    for (int i = 0; i < 6; ++i) p[6 + i] = 0xBB;      // 源 MAC
    put16(p + 12, et);
}

static size_t build_ipv4(uint32_t flow, uint16_t sport, uint16_t dport, uint8_t proto, size_t total) {
    eth(g_buf, 0x0800);
    uint8_t* ip = g_buf + 14;
    const size_t iplen = total - 14;
    memset(ip, 0, iplen);
    ip[0] = 0x45;                                     // version 4, IHL 5
    put16(ip + 2, (uint16_t)iplen);
    put16(ip + 4, (uint16_t)(flow & 0xFFFF));         // ID
    ip[8] = 64;                                       // TTL
    ip[9] = proto;
    const bool rev = (flow & 1) != 0;                 // 奇偶决定方向，制造双向流
    const uint8_t a = (uint8_t)(1 + (flow >> 8) % 200);
    const uint8_t b = (uint8_t)(1 + flow % 250);
    uint8_t sip[4], dip[4];
    sip[0] = rev ? 93 : 10;  sip[1] = rev ? 184 : 1;  sip[2] = rev ? 216 : a; sip[3] = rev ? 34 : b;
    dip[0] = rev ? 10 : 93;  dip[1] = rev ? 1 : 184;  dip[2] = rev ? a : 216; dip[3] = rev ? b : 34;
    memcpy(ip + 12, sip, 4);
    memcpy(ip + 16, dip, 4);
    uint8_t* l4 = ip + 20;
    if (proto == 6) {                                 // TCP
        put16(l4, sport); put16(l4 + 2, dport);
        put32(l4 + 4, flow);
        l4[12] = 0x50;                                // data offset 5
        l4[13] = 0x18;                                // PSH|ACK
        put16(l4 + 14, 65535);
    } else {                                          // UDP
        put16(l4, sport); put16(l4 + 2, dport);
        put16(l4 + 4, (uint16_t)(iplen - 20));
    }
    return total;
}

static size_t build_ipv6(uint32_t flow, uint16_t sport, uint16_t dport, uint8_t proto, size_t total) {
    eth(g_buf, 0x86DD);
    uint8_t* ip = g_buf + 14;
    const size_t iplen = total - 14;
    memset(ip, 0, iplen);
    ip[0] = 0x60;                                     // version 6
    put16(ip + 4, (uint16_t)(iplen - 40));            // payload length
    ip[6] = proto;                                    // next header
    ip[7] = 64;                                       // hop limit
    const uint8_t b = (uint8_t)(1 + flow % 250);
    ip[8] = 0x20; ip[9] = 0x01; ip[10] = 0x0d; ip[11] = 0xb8;   // 2001:db8::
    ip[16] = 0x00; ip[17] = 0x00; ip[18] = (uint8_t)(flow >> 8); ip[19] = b;
    ip[24] = 0x20; ip[25] = 0x01; ip[26] = 0x0d; ip[27] = 0xb8;
    ip[32] = 0x00; ip[33] = 0x01; ip[34] = 0x00; ip[35] = (uint8_t)(flow >> 8);
    uint8_t* l4 = ip + 40;
    if (proto == 6) {
        put16(l4, sport); put16(l4 + 2, dport);
        put32(l4 + 4, flow);
        l4[12] = 0x50;
        l4[13] = 0x18;
        put16(l4 + 14, 65535);
    } else {
        put16(l4, sport); put16(l4 + 2, dport);
        put16(l4 + 4, (uint16_t)(iplen - 40));
    }
    return total;
}

static size_t build_arp(uint32_t flow) {
    memset(g_buf, 0, 60);
    eth(g_buf, 0x0806);
    uint8_t* a = g_buf + 14;
    put16(a, 1); put16(a + 2, 0x0800);
    a[4] = 6; a[5] = 4; put16(a + 6, 1);
    a[8] = 0xBB; a[14] = 10; a[15] = 0; a[16] = 0; a[17] = (uint8_t)(1 + flow % 250);
    return 60;
}

static size_t build_stp(void) {
    memset(g_buf, 0, 60);
    eth(g_buf, 38);                                   // 802.3 长度字段（不是 ethertype）
    uint8_t* p = g_buf + 14;
    p[0] = 0x42; p[1] = 0x42; p[2] = 0x03;            // LLC: STP BPDU
    return 60;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        printf("usage: genpcap.exe <count> <out.pcap>\n");
        return 1;
    }
    const unsigned long long count = _strtoui64(argv[1], nullptr, 10);
    FILE* f = fopen(argv[2], "wb");
    if (f == nullptr) {
        printf("cannot open %s\n", argv[2]);
        return 1;
    }
    static char obuf[1 << 20];
    setvbuf(f, obuf, _IOFBF, sizeof obuf);

    // pcap 全局头：little-endian, v2.4, snaplen 65535, DLT_EN10MB
    uint8_t gh[24];
    put32(gh, 0xa1b2c3d4); put16(gh + 4, 2); put16(gh + 6, 4);
    put32(gh + 8, 0); put32(gh + 12, 0);
    put32(gh + 16, 65535); put32(gh + 20, 1);
    fwrite(gh, 1, sizeof gh, f);

    const uint32_t kFlows = 4096;
    uint8_t rec[16];
    for (unsigned long long i = 0; i < count; ++i) {
        const uint32_t flow = (uint32_t)(i % kFlows);
        const uint16_t sport = (uint16_t)(1024 + (flow * 7) % 60000);
        const uint16_t dport = (uint16_t)((i % 8 == 0) ? 53 : 443);
        size_t len = 60;
        const unsigned r = (unsigned)(i % 200);
        if (r < 156) {                                 // 78% IPv4 TCP/UDP 小包
            const uint8_t proto = (r % 5 == 0) ? 17 : 6;
            len = 60 + (i % 5) * 10;
            len = build_ipv4(flow, sport, dport, proto, len);
        } else if (r < 180) {                          // 12% IPv6 TCP
            len = 74 + (i % 4) * 8;
            len = build_ipv6(flow, sport, dport, 6, len);
        } else if (r < 188) {                          // 4% IPv4 TCP 满载
            len = build_ipv4(flow, sport, dport, 6, 1514);
        } else if (r < 196) {                          // 4% IPv6 UDP 512B
            len = build_ipv6(flow, sport, dport, 17, 512);
        } else if (r < 199) {                          // 1.5% ARP
            len = build_arp(flow);
        } else {                                       // 0.5% STP
            len = build_stp();
        }

        const uint32_t sec = 1700000000u + (uint32_t)(i / 100000);
        const uint32_t usec = (uint32_t)((i * 10) % 1000000);
        put32(rec, sec); put32(rec + 4, usec);
        put32(rec + 8, (uint32_t)len); put32(rec + 12, (uint32_t)len);
        fwrite(rec, 1, sizeof rec, f);
        fwrite(g_buf, 1, len, f);
    }
    fclose(f);
    printf("generated %llu packets -> %s\n", count, argv[2]);
    return 0;
}
