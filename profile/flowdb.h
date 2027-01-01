// flowdb.h —— 五元组数据的整理 / 筛选 / 排序 / 输出（profile 层）
//
// 设计目标（对应用户需求）：
//   1) 先按五元组把数据整理成"流"：源IP + 源端口 + 目的IP + 目的端口 + 协议，
//      每条流累计包数/字节数/首末时间，并挂上识别出的各种指纹；
//   2) 五元组的任意一个元素都能排序、筛选（srcip/dstip/sport/dport/proto），
//      另外指纹与统计字段（ja3/ja4/ja4s/ja3s/ja4h/sni/alpn/packets/bytes/duration…）
//      同样可排序、可筛选；
//   3) 输出支持 text（对齐表格）/ csv / tsv / json（JSONL）。
//
// 本文件不依赖 main.cpp，可单独复用；driver 见 profile/flowview.cpp。
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <algorithm>
#include <unordered_map>

namespace gdw {

// ====================== 五元组键 ======================

struct alignas(8) FlowKey {
    uint8_t  ver   = 0;          // 4 / 6
    uint8_t  proto = 0;          // 6 TCP / 17 UDP / 1 ICMP / 58 ICMPv6 …
    uint16_t sport = 0;
    uint16_t dport = 0;
    uint8_t  src[16] = { 0 };
    uint8_t  dst[16] = { 0 };
};
static_assert(sizeof(FlowKey) % 8 == 0, "FlowKey 需 8 字节对齐以便整字哈希");

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const {
        const uint64_t* w = reinterpret_cast<const uint64_t*>(&k);
        uint64_t h = 0xcbf29ce484222325ull;
        for (int i = 0; i < (int)(sizeof(FlowKey) / 8); ++i) { h ^= w[i]; h *= 0x100000001b3ull; }
        h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
        return (size_t)h;
    }
};
struct FlowKeyEq {
    bool operator()(const FlowKey& a, const FlowKey& b) const {
        return std::memcmp(&a, &b, sizeof(FlowKey)) == 0;
    }
};

// ====================== 一条流 ======================

struct FlowRecord {
    FlowKey  key;
    uint64_t packets  = 0;
    uint64_t bytes    = 0;
    int64_t  first_ms = 0;
    int64_t  last_ms  = 0;
    bool     seen     = false;      // 是否被标记为关注（例如带指纹）

    // ---- 各种指纹 / 元数据（按需填充）----
    std::string tls_ver;            // "13" / "12"
    std::string sni;                // TLS SNI
    std::string alpn;               // ALPN（展示用）
    std::string cipher;             // ServerHello 选中套件，如 "1301"
    std::string ja3, ja4;           // ClientHello 指纹
    std::string ja4s, ja3s;         // ServerHello 指纹
    std::string ja4h;               // HTTP 请求头指纹
    std::string http_method;        // GET / POST / CONNECT …
    std::string http_ver;           // "11" / "10"
    std::string http_host;          // Host 头

    double duration_ms() const { return (double)(last_ms - first_ms); }
    bool has_any_fp() const {
        return !ja3.empty() || !ja4.empty() || !ja4s.empty() || !ja3s.empty() || !ja4h.empty();
    }
};

using FlowMap = std::unordered_map<FlowKey, FlowRecord, FlowKeyHash, FlowKeyEq>;

// ====================== 字段（排序 / 筛选 / 输出共用） ======================

enum class Field {
    SrcIP, DstIP, Sport, Dport, Proto, Ver,
    Packets, Bytes, Duration, First, Last,
    Sni, Alpn, TlsVer, Cipher, Ja3, Ja4, Ja4s, Ja3s, Ja4h,
    HttpHost, HttpMethod, HttpVer, AnyFp
};

inline const char* field_name(Field f) {
    switch (f) {
    case Field::SrcIP:      return "srcip";
    case Field::DstIP:      return "dstip";
    case Field::Sport:      return "sport";
    case Field::Dport:      return "dport";
    case Field::Proto:      return "proto";
    case Field::Ver:        return "ipver";
    case Field::Packets:    return "packets";
    case Field::Bytes:      return "bytes";
    case Field::Duration:   return "duration";
    case Field::First:      return "first";
    case Field::Last:       return "last";
    case Field::Sni:        return "sni";
    case Field::Alpn:       return "alpn";
    case Field::TlsVer:     return "tlsver";
    case Field::Cipher:     return "cipher";
    case Field::Ja3:        return "ja3";
    case Field::Ja4:        return "ja4";
    case Field::Ja4s:       return "ja4s";
    case Field::Ja3s:       return "ja3s";
    case Field::Ja4h:       return "ja4h";
    case Field::HttpHost:   return "httphost";
    case Field::HttpMethod: return "httpmethod";
    case Field::HttpVer:    return "httpver";
    case Field::AnyFp:      return "anyfp";
    }
    return "?";
}

inline bool field_is_numeric(Field f) {
    switch (f) {
    case Field::Sport: case Field::Dport: case Field::Proto: case Field::Ver:
    case Field::Packets: case Field::Bytes: case Field::Duration:
    case Field::First: case Field::Last: case Field::AnyFp:
        return true;
    default:
        return false;
    }
}

// 字段别名解析：大小写不敏感，支持常见缩写
inline bool parse_field(const std::string& in, Field& out) {
    std::string s;
    s.reserve(in.size());
    for (char c : in) s.push_back((c >= 'A' && c <= 'Z') ? (char)(c + 32) : c);
    for (int i = 0; i < 24; ++i) {
        const Field f = (Field)i;
        if (s == field_name(f)) { out = f; return true; }
    }
    if (s == "src" || s == "sip" || s == "saddr" || s == "source")        { out = Field::SrcIP; return true; }
    if (s == "dst" || s == "dip" || s == "daddr" || s == "destination")  { out = Field::DstIP; return true; }
    if (s == "sp"  || s == "srcport")                                    { out = Field::Sport; return true; }
    if (s == "dp"  || s == "dstport" || s == "port")                     { out = Field::Dport; return true; }
    if (s == "ip"  || s == "ipversion")                                  { out = Field::Ver; return true; }
    if (s == "pkts" || s == "pkt")                                       { out = Field::Packets; return true; }
    if (s == "byt" || s == "octets")                                     { out = Field::Bytes; return true; }
    if (s == "ms" || s == "dur")                                         { out = Field::Duration; return true; }
    if (s == "host")                                                     { out = Field::HttpHost; return true; }
    if (s == "method")                                                   { out = Field::HttpMethod; return true; }
    if (s == "fingerprint" || s == "fp" || s == "hasfp")                 { out = Field::AnyFp; return true; }
    return false;
}

inline std::string format_ip(uint8_t ver, const uint8_t* a) {
    char b[64];
    if (ver == 4) {
        std::snprintf(b, sizeof b, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    } else if (ver == 6) {
        std::snprintf(b, sizeof b, "%x:%x:%x:%x:%x:%x:%x:%x",
                      (unsigned)((a[0] << 8) | a[1]), (unsigned)((a[2] << 8) | a[3]),
                      (unsigned)((a[4] << 8) | a[5]), (unsigned)((a[6] << 8) | a[7]),
                      (unsigned)((a[8] << 8) | a[9]), (unsigned)((a[10] << 8) | a[11]),
                      (unsigned)((a[12] << 8) | a[13]), (unsigned)((a[14] << 8) | a[15]));
    } else {
        std::snprintf(b, sizeof b, "non-ip");
    }
    return std::string(b);
}

inline std::string proto_name(uint8_t p) {
    switch (p) {
    case 6:   return "TCP";
    case 17:  return "UDP";
    case 1:   return "ICMP";
    case 58:  return "ICMPv6";
    case 132: return "SCTP";
    default:  return std::to_string((unsigned)p);
    }
}

inline std::string field_text(const FlowRecord& r, Field f) {
    switch (f) {
    case Field::SrcIP:      return format_ip(r.key.ver, r.key.src);
    case Field::DstIP:      return format_ip(r.key.ver, r.key.dst);
    case Field::Sport:      return std::to_string(r.key.sport);
    case Field::Dport:      return std::to_string(r.key.dport);
    case Field::Proto:      return proto_name(r.key.proto);
    case Field::Ver:        return std::to_string((unsigned)r.key.ver);
    case Field::Packets:    return std::to_string(r.packets);
    case Field::Bytes:      return std::to_string(r.bytes);
    case Field::Duration:   return std::to_string((long long)r.duration_ms());
    case Field::First:      return std::to_string((long long)r.first_ms);
    case Field::Last:       return std::to_string((long long)r.last_ms);
    case Field::Sni:        return r.sni;
    case Field::Alpn:       return r.alpn;
    case Field::TlsVer:     return r.tls_ver;
    case Field::Cipher:     return r.cipher;
    case Field::Ja3:        return r.ja3;
    case Field::Ja4:        return r.ja4;
    case Field::Ja4s:       return r.ja4s;
    case Field::Ja3s:       return r.ja3s;
    case Field::Ja4h:       return r.ja4h;
    case Field::HttpHost:   return r.http_host;
    case Field::HttpMethod: return r.http_method;
    case Field::HttpVer:    return r.http_ver;
    case Field::AnyFp:      return r.has_any_fp() ? "1" : "0";
    }
    return std::string();
}

inline int64_t field_num(const FlowRecord& r, Field f) {
    switch (f) {
    case Field::Sport:    return r.key.sport;
    case Field::Dport:    return r.key.dport;
    case Field::Proto:    return r.key.proto;
    case Field::Ver:      return r.key.ver;
    case Field::Packets:  return (int64_t)r.packets;
    case Field::Bytes:    return (int64_t)r.bytes;
    case Field::Duration: return (int64_t)r.duration_ms();
    case Field::First:    return r.first_ms;
    case Field::Last:     return r.last_ms;
    case Field::AnyFp:    return r.has_any_fp() ? 1 : 0;
    default:              return 0;
    }
}

// ====================== 筛选 ======================

enum class Op { Eq, Ne, Gt, Ge, Lt, Le, Contains, Glob };

struct Filter {
    Field       field   = Field::Dport;
    Op          op      = Op::Eq;
    std::string text;             // 文本比较值（小写化后保存）
    int64_t     num     = 0;      // 数值比较值
    bool        numeric = false;
};

inline std::string lower_ascii(const std::string& s) {
    std::string o;
    o.reserve(s.size());
    for (char c : s) o.push_back((c >= 'A' && c <= 'Z') ? (char)(c + 32) : c);
    return o;
}

// 通配匹配：'*' 任意长度、'?' 单字符，大小写不敏感
inline bool glob_match(const std::string& pat, const std::string& text) {
    size_t p = 0, t = 0, star = std::string::npos, mark = 0;
    while (t < text.size()) {
        if (p < pat.size() && (pat[p] == '?' || pat[p] == text[t])) { ++p; ++t; }
        else if (p < pat.size() && pat[p] == '*') { star = p++; mark = t; }
        else if (star != std::string::npos) { p = star + 1; t = ++mark; }
        else return false;
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

// 表达式： "<字段><运算符><值>"
//   运算符 = != > >= < <= ~（包含，大小写不敏感） 以及含 * 或 ? 时的通配
//   例：srcip=10.0.0.1   dport>=1024   proto=tcp   sni~example   ja4=t13d*   anyfp=1
inline bool parse_filter(const std::string& expr, Filter& f, std::string& err) {
    static const char* ops[] = { "!=", ">=", "<=", "=", ">", "<", "~" };
    static const Op    opv[] = { Op::Ne, Op::Ge, Op::Le, Op::Eq, Op::Gt, Op::Lt, Op::Contains };
    size_t pos = std::string::npos;
    size_t olen = 0;
    Op     op = Op::Eq;
    for (int i = 0; i < 7; ++i) {
        const size_t at = expr.find(ops[i]);
        if (at != std::string::npos && (pos == std::string::npos || at < pos)) { pos = at; olen = std::strlen(ops[i]); op = opv[i]; }
    }
    if (pos == std::string::npos || pos == 0) { err = "筛选表达式缺少运算符: " + expr; return false; }
    const std::string fname = expr.substr(0, pos);
    std::string value = expr.substr(pos + olen);
    while (!value.empty() && (value.front() == ' ' || value.front() == '"')) value.erase(value.begin());
    while (!value.empty() && (value.back()  == ' ' || value.back()  == '"')) value.pop_back();

    if (!parse_field(fname, f.field)) { err = "未知字段: " + fname; return false; }
    f.op = op;
    // 只有"值本身写成数字"时才走数值比较：于是 proto=tcp / ipver=4 里的 proto=tcp 按文本比较，
    // 而 dport=443、bytes>1000 仍走数值比较（否则 proto=tcp 会被 strtoll 成 0，静默不匹配）。
    const bool looks_numeric = !value.empty() &&
        (value[0] == '-' || (value[0] >= '0' && value[0] <= '9'));
    f.numeric = field_is_numeric(f.field) && op != Op::Contains && looks_numeric &&
                value.find('*') == std::string::npos && value.find('?') == std::string::npos;
    f.text = lower_ascii(value);
    if (f.numeric) f.num = (int64_t)std::strtoll(value.c_str(), nullptr, 10);
    if (!f.numeric && (value.find('*') != std::string::npos || value.find('?') != std::string::npos)) f.op = Op::Glob;
    return true;
}

inline bool match_filter(const FlowRecord& r, const Filter& f) {
    if (f.numeric) {
        const int64_t v = field_num(r, f.field);
        switch (f.op) {
        case Op::Eq: return v == f.num;
        case Op::Ne: return v != f.num;
        case Op::Gt: return v >  f.num;
        case Op::Ge: return v >= f.num;
        case Op::Lt: return v <  f.num;
        case Op::Le: return v <= f.num;
        default:     return true;
        }
    }
    const std::string v = lower_ascii(field_text(r, f.field));
    switch (f.op) {
    case Op::Eq:       return v == f.text;
    case Op::Ne:       return v != f.text;
    case Op::Contains: return v.find(f.text) != std::string::npos;
    case Op::Glob:     return (f.text == "*") ? !v.empty() : glob_match(f.text, v);
    default:           return v == f.text;
    }
}

// ====================== 查询 ======================

struct Query {
    std::vector<Filter> filters;
    Field  sort_field = Field::Bytes;
    bool   sort_desc  = true;
    size_t limit      = 0;        // 0 = 不限
    bool   only_fp    = false;    // 只输出带指纹的流
};

inline std::vector<const FlowRecord*> select(const FlowMap& db, const Query& q) {
    std::vector<const FlowRecord*> rows;
    rows.reserve(db.size());
    for (const auto& kv : db) {
        const FlowRecord& r = kv.second;
        if (q.only_fp && !r.has_any_fp()) continue;
        bool ok = true;
        for (const auto& f : q.filters) { if (!match_filter(r, f)) { ok = false; break; } }
        if (ok) rows.push_back(&r);
    }
    const Field sf = q.sort_field;
    std::stable_sort(rows.begin(), rows.end(), [sf, q](const FlowRecord* a, const FlowRecord* b) {
        int cmp;
        if (sf == Field::SrcIP || sf == Field::DstIP) {            // 地址按原始字节比较（v4/v6 均可）
            const uint8_t* x = (sf == Field::SrcIP) ? a->key.src : a->key.dst;
            const uint8_t* y = (sf == Field::SrcIP) ? b->key.src : b->key.dst;
            cmp = std::memcmp(x, y, 16);
        } else if (field_is_numeric(sf)) {
            const int64_t x = field_num(*a, sf), y = field_num(*b, sf);
            cmp = (x < y) ? -1 : (x > y ? 1 : 0);
        } else {
            const int x = lower_ascii(field_text(*a, sf)).compare(lower_ascii(field_text(*b, sf)));
            cmp = (x < 0) ? -1 : (x > 0 ? 1 : 0);
        }
        if (cmp == 0) {                                            // 同值时按字节数兜底，输出稳定
            cmp = (a->bytes < b->bytes) ? -1 : (a->bytes > b->bytes ? 1 : 0);
        }
        return q.sort_desc ? (cmp > 0) : (cmp < 0);
    });
    if (q.limit != 0 && rows.size() > q.limit) rows.resize(q.limit);
    return rows;
}

// ====================== 输出 ======================

enum class Format { Text, Csv, Tsv, Json };

struct Column { Field field; };

inline std::vector<Column> default_columns() {
    return { { Field::Proto }, { Field::SrcIP }, { Field::Sport }, { Field::DstIP }, { Field::Dport },
             { Field::Packets }, { Field::Bytes }, { Field::Duration },
             { Field::Sni }, { Field::Alpn }, { Field::Ja3 }, { Field::Ja4 }, { Field::Ja4s }, { Field::Ja4h } };
}

inline std::string json_escape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"':  o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n";  break;
        case '\r': o += "\\r";  break;
        case '\t': o += "\\t";  break;
        default:
            if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
            else o.push_back((char)c);
        }
    }
    return o;
}

inline void render(std::FILE* out, const std::vector<const FlowRecord*>& rows,
                   Format fmt, const std::vector<Column>& cols) {
    if (fmt == Format::Json) {
        for (const FlowRecord* r : rows) {
            std::string line = "{";
            bool first = true;
            for (const Column& c : cols) {
                if (!first) line += ",";
                first = false;
                line += "\"";
                line += field_name(c.field);
                line += "\":\"";
                line += json_escape(field_text(*r, c.field));
                line += "\"";
            }
            line += "}";
            std::fprintf(out, "%s\n", line.c_str());
        }
        return;
    }
    const char* sep = (fmt == Format::Csv) ? "," : "\t";
    for (size_t i = 0; i < cols.size(); ++i) {
        if (i) std::fputs(sep, out);
        std::fputs(field_name(cols[i].field), out);
    }
    std::fputs("\n", out);
    for (const FlowRecord* r : rows) {
        for (size_t i = 0; i < cols.size(); ++i) {
            if (i) std::fputs(sep, out);
            std::string v = field_text(*r, cols[i].field);
            if (fmt == Format::Csv && (v.find(',') != std::string::npos || v.find('"') != std::string::npos)) {
                std::string e = "\"";
                for (char ch : v) { if (ch == '"') e += "\"\""; else e.push_back(ch); }
                e += "\"";
                v = e;
            }
            std::fputs(v.c_str(), out);
        }
        std::fputs("\n", out);
    }
}

// 汇总：给用户一个"整理后"的总体画像
inline void print_summary(std::FILE* out, const FlowMap& db,
                          const std::vector<const FlowRecord*>& shown) {
    uint64_t pkts = 0, byts = 0, fp = 0;
    size_t tcp = 0, udp = 0, other = 0;
    for (const auto& kv : db) {
        const FlowRecord& r = kv.second;
        pkts += r.packets; byts += r.bytes;
        if (r.has_any_fp()) ++fp;
        if (r.key.proto == 6) ++tcp; else if (r.key.proto == 17) ++udp; else ++other;
    }
    std::fprintf(out, "\n# summary: flows=%llu (tcp=%llu udp=%llu other=%llu, with-fingerprint=%llu)"
                      "  packets=%llu bytes=%llu  shown=%llu\n",
                 (unsigned long long)db.size(), (unsigned long long)tcp, (unsigned long long)udp,
                 (unsigned long long)other, (unsigned long long)fp,
                 (unsigned long long)pkts, (unsigned long long)byts,
                 (unsigned long long)shown.size());
}

}  // namespace gdw
