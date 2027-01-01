// flowview.cpp —— profile 层：把抓到的数据按五元组整理，并可对任意元 / 指纹排序筛选
//
// 用法：
//   flowview -r <pcap文件> [选项]        离线回放一个 pcap
//   flowview -i <设备名|编号> [选项]      实时抓包（Ctrl+C 结束）
//
// 选项：
//   -f <BPF>            抓包过滤器（实时模式）
//   -W, --where <表达式> 筛选条件，可重复；例：--where "proto=tcp" --where "dport=443"
//                        运算符 = != > >= < <= ~（包含），值里含 * ? 则为通配
//   --sort <字段[:asc|desc]>  排序字段（默认 bytes:desc）
//   --limit <n>         只输出前 n 条
//   --only-fp           只输出带指纹的流
//   --format <fmt>      text（默认，对齐表格）/ csv / tsv / json（JSONL）
//   --cols <列表>       输出列，例：--cols proto,srcip,sport,dstip,dport,sni,ja4,packets
//   --bidir             把一来一回合并成一条会话（JA4 与 JA4S 会出现在同一行）
//   --no-fp             关闭指纹识别（只做五元组统计，跑得最快）
//   -c <n>              五元组表上限（默认 262144）
//   -s <n>              snaplen（默认 1536，够装完整 TLS ClientHello）
//   -b <MB>             内核缓冲（默认 32MB）
//   -v                  逐包打印识别出的指纹
//   -h                  帮助
//
// 字段名（排序 / 筛选 / --cols 通用）：
//   五元组 : srcip dstip sport dport proto ipver
//   统计   : packets bytes duration first last
//   指纹   : ja3 ja4 ja4s ja3s ja4h sni alpn tlsver cipher httphost httpmethod httpver anyfp
//
// 例：
//   flowview -r bench\ref\tls12.pcap --only-fp --format text
//   flowview -r cap.pcap --where "proto=tcp" --where "dport=443" --sort sni --limit 20
//   flowview -r cap.pcap --bidir --where "ja4=t13d*" --cols proto,srcip,sport,dstip,dport,sni,ja4,ja3,ja4s,packets

#define main dpi_main_disabled          // 复用 main.cpp 的全部解析器 / 指纹引擎，屏蔽它自带的 main
#include "../main.cpp"
#undef main

#include "flowdb.h"

#include <csignal>

// ====================== 选项 ======================

struct ViewOpt {
    std::string dev;                    // -i
    std::string file;                   // -r
    std::string filter;                 // -f
    std::vector<std::string> wheres;    // --where
    std::string sort = "bytes";         // --sort
    bool   sort_desc = true;
    size_t limit = 0;
    uint64_t pkt_limit = 0;             // -n：抓够这么多包就停（实时模式方便做冒烟测试）
    gdw::Format fmt = gdw::Format::Text;
    std::vector<gdw::Column> cols;
    bool   bidir   = false;
    bool   no_fp   = false;
    bool   only_fp = false;
    bool   verbose = false;
    size_t max_flows = 262144;
    int    snaplen = 1536;
    int    buf_mb  = 32;
};

static void view_usage() {
    std::printf(
        "flowview —— 五元组数据的整理 / 筛选 / 排序（含 TLS·HTTP 指纹）\n"
        "\n"
        "用法:\n"
        "  flowview -r <pcap文件> [选项]      离线回放\n"
        "  flowview -i <设备名|编号> [选项]   实时抓包（Ctrl+C 结束）\n"
        "\n"
        "选项:\n"
        "  -f <BPF>              抓包过滤器\n"
        "  -W, --where <表达式>  筛选，可重复（例 --where \"dport=443\" --where \"sni~example\"）\n"
        "  --sort <字段[:asc|desc]>  排序（默认 bytes:desc）\n"
        "  --limit <n>           只输出前 n 条\n"
        "  --only-fp             只输出带指纹的流\n"
        "  --format <fmt>        text / csv / tsv / json（默认 text）\n"
        "  --cols <列表>         输出列（默认 14 列，见下）\n"
        "  --bidir               合并一来一回为一条会话\n"
        "  --no-fp               关闭指纹识别（只统计五元组）\n"
        "  -c <n>                五元组表上限（默认 262144）\n"
        "  -n <n>                抓够 n 个包就停\n"
        "  -s <n>                snaplen（默认 1536）\n"
        "  -b <MB>               内核缓冲（默认 32）\n"
        "  -v                    逐包打印识别出的指纹\n"
        "  -h                    帮助\n"
        "\n"
        "字段（排序 / 筛选 / --cols）:\n"
        "  五元组 srcip dstip sport dport proto ipver\n"
        "  统计   packets bytes duration first last\n"
        "  指纹   ja3 ja4 ja4s ja3s ja4h sni alpn tlsver cipher httphost httpmethod httpver anyfp\n");
}

static bool view_parse_args(int argc, char** argv, ViewOpt& o) {
    auto need = [&](int& i, const char* what) -> const char* {
        if (i + 1 >= argc) { std::fprintf(stderr, "%s 需要一个参数\n", what); return nullptr; }
        return argv[++i];
    };
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-h" || a == "--help") { view_usage(); std::exit(0); }
        else if (a == "-r") { const char* v = need(i, "-r"); if (!v) return false; o.file = v; }
        else if (a == "-i") { const char* v = need(i, "-i"); if (!v) return false; o.dev = v; }
        else if (a == "-f") { const char* v = need(i, "-f"); if (!v) return false; o.filter = v; }
        else if (a == "-W" || a == "--where") { const char* v = need(i, a.c_str()); if (!v) return false; o.wheres.push_back(v); }
        else if (a == "--sort") { const char* v = need(i, "--sort"); if (!v) return false; o.sort = v; }
        else if (a == "--limit") { const char* v = need(i, "--limit"); if (!v) return false; o.limit = (size_t)std::strtoull(v, nullptr, 10); }
        else if (a == "--only-fp") { o.only_fp = true; }
        else if (a == "--no-fp") { o.no_fp = true; }
        else if (a == "--bidir") { o.bidir = true; }
        else if (a == "-v") { o.verbose = true; }
        else if (a == "--format") {
            const char* v = need(i, "--format"); if (!v) return false;
            const std::string s = v;
            if (s == "text") o.fmt = gdw::Format::Text;
            else if (s == "csv") o.fmt = gdw::Format::Csv;
            else if (s == "tsv") o.fmt = gdw::Format::Tsv;
            else if (s == "json") o.fmt = gdw::Format::Json;
            else { std::fprintf(stderr, "未知输出格式: %s\n", v); return false; }
        }
        else if (a == "--cols") {
            const char* v = need(i, "--cols"); if (!v) return false;
            std::string list = v;
            size_t p = 0;
            while (p <= list.size()) {
                const size_t c = list.find(',', p);
                const std::string name = list.substr(p, (c == std::string::npos) ? std::string::npos : c - p);
                if (!name.empty()) {
                    gdw::Field f;
                    if (!gdw::parse_field(name, f)) { std::fprintf(stderr, "未知列名: %s\n", name.c_str()); return false; }
                    o.cols.push_back(gdw::Column{ f });
                }
                if (c == std::string::npos) break;
                p = c + 1;
            }
        }
        else if (a == "-c") { const char* v = need(i, "-c"); if (!v) return false; o.max_flows = (size_t)std::strtoull(v, nullptr, 10); }
        else if (a == "-n") { const char* v = need(i, "-n"); if (!v) return false; o.pkt_limit = std::strtoull(v, nullptr, 10); }
        else if (a == "-s") { const char* v = need(i, "-s"); if (!v) return false; o.snaplen = std::atoi(v); }
        else if (a == "-b") { const char* v = need(i, "-b"); if (!v) return false; o.buf_mb = std::atoi(v); }
        else { std::fprintf(stderr, "未知参数: %s（-h 看帮助）\n", a.c_str()); return false; }
    }
    if (o.file.empty() && o.dev.empty()) { std::fprintf(stderr, "必须给 -r <pcap> 或 -i <设备>\n"); return false; }
    if (o.cols.empty()) o.cols = gdw::default_columns();
    if (o.limit == 0 && o.sort.empty()) o.sort = "bytes";
    return true;
}

// ====================== 五元组整理 ======================

static gdw::FlowKey fv_key(const PktKey& k) {
    gdw::FlowKey f;
    f.ver = k.ver; f.proto = k.proto; f.sport = k.sport; f.dport = k.dport;
    std::memcpy(f.src, k.src, 16);
    std::memcpy(f.dst, k.dst, 16);
    return f;
}

struct ViewAgg {
    gdw::FlowMap db;
    size_t   max_flows = 262144;
    uint64_t captured = 0, cap_bytes = 0;
    uint64_t non_ip = 0, new_flows = 0, fp_events = 0, unregistered = 0, unattached = 0;
};

// 取（必要时新建）一条流的记录；表满则返回 nullptr。
static gdw::FlowRecord* fv_touch(ViewAgg& a, const PktKey& k, int64_t ts_ms) {
    const gdw::FlowKey fk = fv_key(k);
    auto it = a.db.find(fk);
    if (it != a.db.end()) { it->second.last_ms = ts_ms; return &it->second; }
    if (a.db.size() >= a.max_flows) { ++a.unregistered; return nullptr; }
    gdw::FlowRecord r;
    r.key = fk; r.first_ms = ts_ms; r.last_ms = ts_ms;
    ++a.new_flows;
    return &a.db.emplace(fk, std::move(r)).first->second;
}

// 指纹回调：把引擎识别出的指纹挂到对应的五元组记录上
static void fv_on_fp(void* ctx, const PktKey& key, const TlsFpEvent& ev) {
    ViewAgg* a = (ViewAgg*)ctx;
    // 当前包已由 fv_packet 记账。缺少流记录时只统计未挂接事件，不能再次计作丢包。
    auto it = a->db.find(fv_key(key));
    if (it == a->db.end()) { ++a->unattached; return; }
    gdw::FlowRecord* r = &it->second;
    ++a->fp_events;
    r->seen = true;
    switch (ev.kind) {
    case 1:                                            // ClientHello
        if (ev.ja4[0]) r->ja4 = ev.ja4;
        if (ev.ja3[0]) r->ja3 = ev.ja3;
        if (ev.ver[0] && r->tls_ver.empty()) r->tls_ver = ev.ver;
        if (ev.sni[0]  && r->sni.empty())  r->sni = ev.sni;
        if (ev.alpn[0] && r->alpn.empty()) r->alpn = ev.alpn;
        break;
    case 2:                                            // ServerHello
        if (ev.ja4[0]) r->ja4s = ev.ja4;
        if (ev.ja3[0]) r->ja3s = ev.ja3;
        if (ev.cipher[0]) r->cipher = ev.cipher;
        if (ev.ver[0] && r->tls_ver.empty()) r->tls_ver = ev.ver;
        if (ev.sni[0]  && r->sni.empty())  r->sni = ev.sni;
        if (ev.alpn[0] && r->alpn.empty()) r->alpn = ev.alpn;
        break;
    case 3:                                            // HTTP 请求
        if (ev.ja4[0]) r->ja4h = ev.ja4;
        if (ev.method[0]) r->http_method = ev.method;
        if (ev.ver[0]) r->http_ver = ev.ver;
        if (ev.host[0]) r->http_host = ev.host;
        break;
    default:
        break;
    }
}

static void fv_packet(ViewAgg& a, const u_char* pkt, uint32_t caplen, uint32_t len,
                      uint32_t sec, uint32_t usec, int linktype, bool do_fp, bool verbose) {
    ++a.captured; a.cap_bytes += len;
    PktKey k;
    std::memset(&k, 0, sizeof k);
    L4Info l4;
    parse_packet(pkt, caplen, linktype, k, &l4);
    if (k.ver == 0) { ++a.non_ip; return; }                  // 非 IP 包不进五元组表
    const int64_t ts_ms = (int64_t)sec * 1000 + (int64_t)(usec / 1000);
    if (gdw::FlowRecord* r = fv_touch(a, k, ts_ms)) { ++r->packets; r->bytes += len; }
    if (!do_fp) return;
    g_tls.on_packet(k, l4, (uint64_t)sec * 1000000ull + usec);
    if (verbose) {
        char note[512];
        if (tls_hook_take_note(note, sizeof note)) std::printf("      %s\n", note);
    }
}

// ====================== 一来一回合并（--bidir） ======================

static gdw::FlowKey fv_reverse(gdw::FlowKey k) {
    for (int i = 0; i < 16; ++i) std::swap(k.src[i], k.dst[i]);
    std::swap(k.sport, k.dport);
    return k;
}

static bool fv_key_less(const gdw::FlowKey& a, const gdw::FlowKey& b) {
    int c = std::memcmp(a.src, b.src, 16);  if (c) return c < 0;
    if (a.sport != b.sport) return a.sport < b.sport;
    c = std::memcmp(a.dst, b.dst, 16);      if (c) return c < 0;
    if (a.dport != b.dport) return a.dport < b.dport;
    if (a.proto != b.proto) return a.proto < b.proto;
    return a.ver < b.ver;
}

// 把（客户端→服务端 / 服务端→客户端）两条流并成一条；
// 行方向优先保留带客户端指纹（ja4/ja4h）的那一侧，便于一眼看出是谁在连谁。
static void fv_merge_one(gdw::FlowMap& out, const gdw::FlowRecord& r) {
    const gdw::FlowKey rev = fv_reverse(r.key);
    const gdw::FlowKey canon = fv_key_less(rev, r.key) ? rev : r.key;
    auto it = out.find(canon);
    if (it == out.end()) { out.emplace(canon, r); return; }
    gdw::FlowRecord& d = it->second;
    const bool d_client = !d.ja4.empty() || !d.ja4h.empty();
    const bool r_client = !r.ja4.empty() || !r.ja4h.empty();
    if (!d_client && r_client) d.key = r.key;                 // 换成客户端方向作为显示方向
    d.packets += r.packets;
    d.bytes   += r.bytes;
    if (r.first_ms && (!d.first_ms || r.first_ms < d.first_ms)) d.first_ms = r.first_ms;
    if (r.last_ms > d.last_ms) d.last_ms = r.last_ms;
    d.seen = d.seen || r.seen;
#define FV_TAKE(field) if (d.field.empty()) d.field = r.field
    FV_TAKE(tls_ver); FV_TAKE(sni); FV_TAKE(alpn); FV_TAKE(cipher);
    FV_TAKE(ja3); FV_TAKE(ja4); FV_TAKE(ja4s); FV_TAKE(ja3s); FV_TAKE(ja4h);
    FV_TAKE(http_method); FV_TAKE(http_ver); FV_TAKE(http_host);
#undef FV_TAKE
}

static void fv_merge_bidir(const gdw::FlowMap& in, gdw::FlowMap& out) {
    out.reserve(in.size());
    for (const auto& kv : in) fv_merge_one(out, kv.second);
}

// ====================== 抓包 ======================

static int fv_run_offline(const ViewOpt& o, ViewAgg& a) {
    char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
    pcap_t* h = pcap_open_offline(o.file.c_str(), errbuf);
    if (h == nullptr) { std::fprintf(stderr, "pcap_open_offline(%s): %s\n", o.file.c_str(), errbuf); return 1; }
    const int linktype = pcap_datalink(h);
    std::printf("flowview: 回放 %s  (linktype=%d, %s)\n", o.file.c_str(), linktype, pcap_datalink_val_to_name(linktype));
    struct pcap_pkthdr* hdr = nullptr;
    const u_char* pkt = nullptr;
    OfflineReader reader(h, o.file.c_str());
    int rc;
    while ((rc = reader.next(&hdr, &pkt)) == 1) {
        fv_packet(a, pkt, hdr->caplen, hdr->len, (uint32_t)hdr->ts.tv_sec, (uint32_t)hdr->ts.tv_usec,
                  linktype, !o.no_fp, o.verbose);
        if (o.pkt_limit && a.captured >= o.pkt_limit) break;
    }
    if (rc == -1) std::fprintf(stderr, "offline read: %s\n", reader.error());
    pcap_close(h);
    return rc == -1 ? 1 : 0;
}

static int fv_run_live(const ViewOpt& o, ViewAgg& a) {
    char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
    std::string dev = o.dev;
    bool numeric = !dev.empty();
    for (char c : dev) if (c < '0' || c > '9') { numeric = false; break; }
    pcap_if_t* alldevs = nullptr;
    if (numeric || dev.find("\\Device\\") == std::string::npos) {
        if (pcap_findalldevs(&alldevs, errbuf) == 0 && alldevs != nullptr) {
            bool matched = false;
            int idx = 1;
            if (numeric) {
                const int want = std::atoi(dev.c_str());
                for (pcap_if_t* d = alldevs; d; d = d->next, ++idx) {
                    if (idx == want) { dev = d->name ? d->name : ""; matched = true; break; }
                }
            } else {
                for (pcap_if_t* d = alldevs; d; d = d->next, ++idx) {
                    if (d->name && dev == d->name) { matched = true; break; }
                }
            }
            if (!matched && numeric) {
                std::fprintf(stderr, "没有编号为 %s 的设备，可用设备：\n", o.dev.c_str());
                idx = 1;
                for (pcap_if_t* d = alldevs; d; d = d->next, ++idx)
                    std::fprintf(stderr, "  [%d] %s\n", idx, d->name ? d->name : "(null)");
                pcap_freealldevs(alldevs);
                return 1;
            }
            pcap_freealldevs(alldevs);
        }
    }

    pcap_t* h = pcap_create(dev.c_str(), errbuf);
    if (h == nullptr) { std::fprintf(stderr, "pcap_create(%s): %s\n", dev.c_str(), errbuf); return 1; }
    pcap_set_snaplen(h, o.snaplen);
    pcap_set_promisc(h, 1);
    pcap_set_timeout(h, 100);
    pcap_set_buffer_size(h, o.buf_mb * 1024 * 1024);
    const int arc = pcap_activate(h);
    if (arc != 0) {
        std::fprintf(stderr, "pcap_activate(%s): %s\n", dev.c_str(), pcap_geterr(h));
        pcap_close(h);
        return 1;
    }
    if (!o.filter.empty()) {
        struct bpf_program prog;
        if (pcap_compile(h, &prog, o.filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
            std::fprintf(stderr, "BPF 编译失败 (%s): %s\n", o.filter.c_str(), pcap_geterr(h));
            pcap_close(h);
            return 1;
        }
        if (pcap_setfilter(h, &prog) != 0) {
            std::fprintf(stderr, "BPF 安装失败: %s\n", pcap_geterr(h));
            pcap_freecode(&prog);
            pcap_close(h);
            return 1;
        }
        pcap_freecode(&prog);
    }
    const int linktype = pcap_datalink(h);
    std::printf("flowview: 抓包 %s  (linktype=%d, BPF=%s, 指纹=%s)\n",
                dev.c_str(), linktype, o.filter.empty() ? "(无)" : o.filter.c_str(),
                o.no_fp ? "off" : "on");
    std::fflush(stdout);

    struct pcap_pkthdr* hdr = nullptr;
    const u_char* pkt = nullptr;
    bool failed = false;
    auto t_prog = std::chrono::steady_clock::now();
    while (g_running) {
        const int rc = pcap_next_ex(h, &hdr, &pkt);
        if (rc == 1) {
            fv_packet(a, pkt, hdr->caplen, hdr->len, (uint32_t)hdr->ts.tv_sec, (uint32_t)hdr->ts.tv_usec,
                      linktype, !o.no_fp, o.verbose);
            if (o.pkt_limit && a.captured >= o.pkt_limit) break;
        } else if (rc == 0) {
            // 超时（默认 100ms）：每 5 秒报一次进度，方便长时间实时观察（-n 到量会自动停）
            const auto now = std::chrono::steady_clock::now();
            if (now - t_prog >= std::chrono::seconds(5)) {
                t_prog = now;
                std::fprintf(stderr, "[flowview] 已抓 %llu 包，%zu 条五元组（Ctrl+C 结束）\n",
                             (unsigned long long)a.captured, a.db.size());
                std::fflush(stderr);
            }
        } else {
            failed = true;
            std::fprintf(stderr, "pcap_next_ex: %s\n", pcap_geterr(h));
            break;
        }
    }
    struct pcap_stat st;
    if (pcap_stats(h, &st) == 0)
        std::fprintf(stderr, "driver stats: recv=%u drop=%u ifdrop=%u\n", st.ps_recv, st.ps_drop, st.ps_ifdrop);
    else std::fprintf(stderr, "driver stats: unavailable (%s)\n", pcap_geterr(h));
    pcap_close(h);
    return failed ? 1 : 0;
}

// ====================== main ======================

int main(int argc, char** argv) {
    ViewOpt o;
    if (!view_parse_args(argc, argv, o)) { view_usage(); return 2; }

    ViewAgg a;
    a.max_flows = o.max_flows;

    g_tls.enabled = !o.no_fp;
    g_tls.http    = !o.no_fp;
    g_tls.verbose = o.verbose;
    g_tls.top_n   = 0;

    static char outbuf[1 << 20];
    std::setvbuf(stdout, outbuf, _IOFBF, sizeof outbuf);

    std::signal(SIGINT, on_sigint);

    // 把指纹挂到五元组记录上
    ViewAgg* actx = &a;
    g_tls.fp_ctx = actx;
    g_tls.fp_fn = fv_on_fp;

    const int rc = o.file.empty() ? fv_run_live(o, a) : fv_run_offline(o, a);

    // 筛选条件
    gdw::Query q;
    q.only_fp = o.only_fp;
    q.limit = o.limit;
    for (const std::string& expr : o.wheres) {
        gdw::Filter f;
        std::string err;
        if (!gdw::parse_filter(expr, f, err)) {
            std::fprintf(stderr, "筛选条件错误: %s\n", err.c_str());
            return 2;
        }
        q.filters.push_back(f);
    }
    // 排序字段（可以写成 字段:asc / 字段:desc）
    {
        std::string name = o.sort;
        bool desc = o.sort_desc;
        const size_t c = name.find(':');
        if (c != std::string::npos) {
            const std::string dir = name.substr(c + 1);
            name = name.substr(0, c);
            if (dir == "asc" || dir == "ASC") desc = false;
            else if (dir == "desc" || dir == "DESC") desc = true;
        }
        gdw::Field f;
        if (!gdw::parse_field(name, f)) { std::fprintf(stderr, "未知排序字段: %s\n", name.c_str()); return 2; }
        q.sort_field = f;
        q.sort_desc = desc;
    }

    gdw::FlowMap merged;
    const gdw::FlowMap* db = &a.db;
    if (o.bidir) {
        fv_merge_bidir(a.db, merged);
        db = &merged;
    }

    const std::vector<const gdw::FlowRecord*> rows = gdw::select(*db, q);

    std::printf("\n");
    if (o.fmt == gdw::Format::Text) {
        std::printf("# 方向: %s    排序: %s:%s    筛选: %s\n",
                    o.bidir ? "合并一来一回" : "按单向五元组",
                    gdw::field_name(q.sort_field), q.sort_desc ? "desc" : "asc",
                    o.wheres.empty() ? "(无)" : "");
        for (const std::string& w : o.wheres) std::printf("#   where %s\n", w.c_str());
    }
    gdw::render(stdout, rows, o.fmt, o.cols);
    gdw::print_summary(stdout, *db, rows);
    if (a.unregistered) std::fprintf(stdout, "# 注意: 五元组表已满，%llu 个包未登记（可调大 -c）\n", a.unregistered);
    std::fprintf(stderr, "accounting: captured=%llu nonip=%llu registered=%llu unregistered=%llu "
                         "attached=%llu unattached=%llu\n", a.captured, a.non_ip,
                 a.captured - a.non_ip - a.unregistered, a.unregistered, a.fp_events, a.unattached);
    if (!o.no_fp) g_tls.print_tracking(stderr);
    std::fflush(stdout);
    return rc;
}
