#pragma once

#include <pcap.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <sys/stat.h>

// Npcap 负责打开、校验全局头并确定 DLT。只有普通文件中的微秒级 Ethernet
// PCAP 2.4 才使用连续块读取，其余（包括 PCAPNG、标准输入）保持原读法。
class OfflineReader {
    static constexpr size_t block_size = 1u << 20;
    pcap_t* handle_;
    std::unique_ptr<FILE, decltype(&fclose)> file_{nullptr, fclose};
    std::unique_ptr<u_char[]> block_;
    size_t pos_ = 0, end_ = 0;
    uint64_t delivered_ = 0;
    uint32_t snap_ = 0;
    bool swapped_ = false;
    pcap_pkthdr header_{};
    const char* error_ = nullptr;

    uint32_t word(const u_char* p) const {
        uint32_t x;
        memcpy(&x, p, 4);
        return swapped_ ? ((x << 24) | ((x << 8) & 0xff0000u) |
                           ((x >> 8) & 0xff00u) | (x >> 24)) : x;
    }

    bool ensure(size_t n) {
        if (end_ - pos_ >= n) return true;
        end_ -= pos_;
        if (end_) memmove(block_.get(), block_.get() + pos_, end_);
        pos_ = 0;
        end_ += fread(block_.get() + end_, 1, block_size - end_, file_.get());
        if (ferror(file_.get())) { error_ = "PCAP read error"; return false; }
        return end_ >= n;
    }

    // 不常见的长度组合仍交给 Npcap 处理。原句柄尚未读包，只在切换时追上一次。
    int resume_pcap(pcap_pkthdr** h, const u_char** data) {
        file_.reset();
        block_.reset();
        for (uint64_t i = 0; i < delivered_; ++i) {
            int rc = pcap_next_ex(handle_, h, data);
            if (rc != 1) {
                if (rc == PCAP_ERROR_BREAK) error_ = "PCAP changed during replay";
                return PCAP_ERROR;
            }
        }
        return pcap_next_ex(handle_, h, data);
    }

public:
    explicit OfflineReader(pcap_t* handle, const char* path) : handle_(handle) {
        if (!path || !strcmp(path, "-") || pcap_datalink(handle) != DLT_EN10MB) return;
        struct _stat64 info{};
        if (_stat64(path, &info) || (info.st_mode & _S_IFMT) != _S_IFREG) return;
        FILE* f = nullptr;
        if (fopen_s(&f, path, "rb")) return;
        std::unique_ptr<FILE, decltype(&fclose)> file(f, fclose);
        u_char gh[24];
        if (fread(gh, 1, sizeof gh, f) != sizeof gh) return;
        swapped_ = word(gh) == 0xd4c3b2a1u;
        if (word(gh) != 0xa1b2c3d4u || word(gh + 20) != 1 ||
            word(gh + 4) != (swapped_ ? 0x00020004u : 0x00040002u)) return;
        snap_ = word(gh + 16);
        if (!snap_ || snap_ != uint32_t(pcap_snapshot(handle)) || snap_ > block_size) return;
        block_.reset(new u_char[block_size]);
        file_ = std::move(file);
    }

    const char* error() const { return error_ ? error_ : pcap_geterr(handle_); }
    const char* mode() const { return file_ ? "pcap-block" : "npcap"; }

    int next(pcap_pkthdr** h, const u_char** data) {
        if (!file_) return pcap_next_ex(handle_, h, data);
        if (!ensure(16)) {
            if (!error_ && !end_) return PCAP_ERROR_BREAK;
            if (!error_) error_ = "truncated PCAP record header";
            return PCAP_ERROR;
        }
        const u_char* rec = block_.get() + pos_;
        header_.ts.tv_sec = (long)word(rec);
        header_.ts.tv_usec = (long)word(rec + 4);
        header_.caplen = word(rec + 8);
        header_.len = word(rec + 12);
        if (header_.caplen > snap_ || header_.caplen > header_.len)
            return resume_pcap(h, data);
        pos_ += 16;
        if (!ensure(header_.caplen)) {
            if (!error_) error_ = "truncated PCAP packet data";
            return PCAP_ERROR;
        }
        *h = &header_;
        *data = block_.get() + pos_;
        pos_ += header_.caplen;
        ++delivered_;
        return 1;
    }
};
