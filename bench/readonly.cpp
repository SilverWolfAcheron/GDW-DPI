// readonly.cpp —— 只做 pcap_next_ex 读取，不做任何解析/统计。
// 目的：测出“读包”这一层的地板速度，用来判断 main.cpp 的处理开销占比。
// 用法：readonly.exe <pcap> [count] [block]，缺省仍测 Npcap

#include "../offline_reader.h"
#include <cstdio>
#include <cstdlib>
#include <chrono>

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("usage: readonly.exe <pcap> [count] [block]\n");
        return 1;
    }
    const unsigned long long limit = argc > 2 ? _strtoui64(argv[2], nullptr, 10) : 0;

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(argv[1], errbuf);
    if (handle == nullptr) {
        printf("pcap_open_offline failed: %s\n", errbuf);
        return 1;
    }

    struct pcap_pkthdr* header = nullptr;
    const u_char* packet = nullptr;
    unsigned long long count = 0, bytes = 0;
    volatile unsigned long long sink = 0;      // 防止被优化掉

    OfflineReader reader(handle, argc > 3 && strcmp(argv[3], "block") == 0 ? argv[1] : nullptr);
    printf("Reader: %s\n", reader.mode());
    bool failed = false;
    const auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        const int rc = reader.next(&header, &packet);
        if (rc == 1) {
            ++count;
            bytes += header->len;
            sink += header->caplen;
            if (limit != 0 && count >= limit) break;
        } else if (rc == 0) {
            continue;
        } else {
            if (rc != PCAP_ERROR_BREAK) {
                fprintf(stderr, "offline read: %s\n", reader.error());
                failed = true;
            }
            break;
        }
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();

    printf("read-only: %llu packets, %llu bytes in %.3f s = %.3f Mpps, %.0f Mbps\n",
           count, bytes, sec, sec > 0 ? count / sec / 1e6 : 0.0,
           sec > 0 ? bytes * 8.0 / sec / 1e6 : 0.0);
    (void)sink;
    pcap_close(handle);
    return failed ? 1 : 0;
}
