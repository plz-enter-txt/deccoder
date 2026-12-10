// ===================== src/compress.cpp =====================
// 内置 raw DEFLATE（RFC 1951）。
//
// 编码：只产固定 Huffman 块（BTYPE=01）+ 贪心 LZ77。
//       动态 Huffman 能把体积再压小几个百分点，但需要写码长表与
//       规范 Huffman 构造，收益不足以抵消出错风险，故不实现。
// 解码：三种块全支持。浏览器端 fflate 默认产出动态 Huffman 块，
//       只解固定块会导致网页端产物在 CLI 侧解不开。
#include "compress.h"
#include <cstring>
#include <vector>
#include <algorithm>

namespace dec {

    namespace {

        // ---------------------------------------------------------- 位流 ----
        struct BitWriter {
            Bytes& out;
            uint64_t buf = 0;
            int nbits = 0;
            explicit BitWriter(Bytes& o) : out(o) {}

            // 低位先入（DEFLATE 的数据位序）
            void put(uint32_t v, int n) {
                buf |= (uint64_t)(v & ((n == 32) ? 0xffffffffu : ((1u << n) - 1))) << nbits;
                nbits += n;
                while (nbits >= 8) {
                    out.push_back((uint8_t)(buf & 0xff));
                    buf >>= 8;
                    nbits -= 8;
                }
            }

            // Huffman 码在流里按「码字 MSB 先」出现，因此先反转再低位先写
            void putCode(uint32_t code, int n) {
                uint32_t r = 0;
                for (int i = 0; i < n; i++) { r = (r << 1) | (code & 1); code >>= 1; }
                put(r, n);
            }

            void alignByte() {
                if (nbits & 7) put(0, 8 - (nbits & 7));
            }

            void flush() {
                if (nbits > 0) {
                    out.push_back((uint8_t)(buf & 0xff));
                    buf = 0;
                    nbits = 0;
                }
            }
        };

        struct BitReader {
            const uint8_t* p;
            size_t len;
            size_t pos = 0;
            uint64_t buf = 0;
            int nbits = 0;
            bool err = false;

            BitReader(const uint8_t* d, size_t l) : p(d), len(l) {}

            uint32_t get(int n) {
                while (nbits < n) {
                    if (pos >= len) { err = true; return 0; }
                    buf |= (uint64_t)p[pos++] << nbits;
                    nbits += 8;
                }
                uint32_t v = (uint32_t)(buf & ((n == 32) ? 0xffffffffu : ((1u << n) - 1)));
                buf >>= n;
                nbits -= n;
                return v;
            }

            void alignByte() {
                int drop = nbits & 7;
                buf >>= drop;
                nbits -= drop;
            }

            // 直接按字节取（stored 块用），需先对齐
            bool getBytes(uint8_t* dst, size_t n) {
                // 先把缓冲区里残留的整字节吐出去
                while (n > 0 && nbits >= 8) {
                    *dst++ = (uint8_t)(buf & 0xff);
                    buf >>= 8;
                    nbits -= 8;
                    n--;
                }
                if (n == 0) return true;
                if (pos + n > len) { err = true; return false; }
                std::memcpy(dst, p + pos, n);
                pos += n;
                return true;
            }
        };

        // ---------------------------------------------------- 码表常量 ----
        // 长度码 257..285：基础长度与额外位数
        const uint16_t kLenBase[29] = {
            3,4,5,6,7,8,9,10, 11,13,15,17, 19,23,27,31,
            35,43,51,59, 67,83,99,115, 131,163,195,227, 258
        };
        const uint8_t kLenExtra[29] = {
            0,0,0,0,0,0,0,0, 1,1,1,1, 2,2,2,2,
            3,3,3,3, 4,4,4,4, 5,5,5,5, 0
        };
        // 距离码 0..29
        const uint16_t kDistBase[30] = {
            1,2,3,4, 5,7, 9,13, 17,25, 33,49, 65,97,
            129,193, 257,385, 513,769, 1025,1537,
            2049,3073, 4097,6145, 8193,12289, 16385,24577
        };
        const uint8_t kDistExtra[30] = {
            0,0,0,0, 1,1, 2,2, 3,3, 4,4, 5,5, 6,6,
            7,7, 8,8, 9,9, 10,10, 11,11, 12,12, 13,13
        };

        // 固定 Huffman 的码字（已经是 MSB-first 的整数值）
        inline void fixedLitCode(int sym, uint32_t& code, int& bits) {
            if (sym < 144)        { code = 0x30 + sym;        bits = 8; }
            else if (sym < 256)   { code = 0x190 + (sym - 144); bits = 9; }
            else if (sym < 280)   { code = sym - 256;          bits = 7; }
            else                  { code = 0xC0 + (sym - 280); bits = 8; }
        }

        const int kCodeLenOrder[19] = {
            16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
        };

        // ------------------------------------------------- Huffman 解码 ----
        struct HuffTable {
            uint16_t counts[16];
            uint16_t symbols[288];
            bool ok = false;

            bool build(const uint8_t* lengths, int n) {
                std::memset(counts, 0, sizeof(counts));
                for (int i = 0; i < n; i++) counts[lengths[i]]++;
                counts[0] = 0;
                // 检查是否超订/不完整（单符号表允许不完整）
                int left = 1;
                for (int len = 1; len <= 15; len++) {
                    left <<= 1;
                    left -= counts[len];
                    if (left < 0) { ok = false; return false; }
                }
                uint16_t offs[16];
                offs[1] = 0;
                for (int i = 1; i < 15; i++) offs[i + 1] = offs[i] + counts[i];
                for (int i = 0; i < n; i++) {
                    if (lengths[i]) symbols[offs[lengths[i]]++] = (uint16_t)i;
                }
                ok = true;
                return true;
            }

            int decode(BitReader& br) const {
                int code = 0, first = 0, index = 0;
                for (int len = 1; len <= 15; len++) {
                    code |= (int)br.get(1);
                    if (br.err) return -1;
                    int count = counts[len];
                    if (code - count < first) return symbols[index + (code - first)];
                    index += count;
                    first += count;
                    first <<= 1;
                    code <<= 1;
                }
                return -1;
            }
        };

        // 固定 Huffman 表（延迟构建一次）
        struct FixedTables {
            HuffTable lit, dist;
            FixedTables() {
                uint8_t l[288];
                for (int i = 0; i < 144; i++) l[i] = 8;
                for (int i = 144; i < 256; i++) l[i] = 9;
                for (int i = 256; i < 280; i++) l[i] = 7;
                for (int i = 280; i < 288; i++) l[i] = 8;
                lit.build(l, 288);
                uint8_t d[30];
                for (int i = 0; i < 30; i++) d[i] = 5;
                dist.build(d, 30);
            }
        };

        const FixedTables& fixedTables() {
            static FixedTables t;
            return t;
        }

        // 由长度查长度码索引（返回 0..28）
        inline int lenToCode(int len) {
            // 线性即可，29 项
            for (int i = 28; i >= 0; i--) if (len >= kLenBase[i]) return i;
            return 0;
        }
        inline int distToCode(int dist) {
            for (int i = 29; i >= 0; i--) if (dist >= kDistBase[i]) return i;
            return 0;
        }

    } // namespace

    // ============================================================ 编码 ====
    bool deflateRaw(const uint8_t* data, size_t len, Bytes& out, int level) {
        out.clear();
        if (len == 0) {
            // 空输入：一个只含 EOB 的固定块
            BitWriter bw(out);
            bw.put(1, 1);      // BFINAL
            bw.put(1, 2);      // BTYPE = 01 固定
            uint32_t c; int b;
            fixedLitCode(256, c, b);
            bw.putCode(c, b);
            bw.flush();
            return true;
        }

        BitWriter bw(out);
        bw.put(1, 1);
        bw.put(1, 2);

        // LZ77：用 hash 链找重复串
        const int kMaxMatch = 258;
        const int kMinMatch = 3;
        const int kWindow = 32768;
        int maxChain;
        if (level <= 3)      maxChain = 16;
        else if (level <= 6) maxChain = 64;
        else if (level <= 8) maxChain = 256;
        else                 maxChain = 1024;

        const int kHashBits = 15;
        const size_t kHashSize = (size_t)1 << kHashBits;
        std::vector<int32_t> head(kHashSize, -1);
        std::vector<int32_t> prev(len > 0 ? len : 1, -1);

        auto hashAt = [&](size_t i) -> size_t {
            uint32_t v = (uint32_t)data[i] | ((uint32_t)data[i + 1] << 8) | ((uint32_t)data[i + 2] << 16);
            v *= 2654435761u;
            return (v >> (32 - kHashBits)) & (kHashSize - 1);
        };

        size_t i = 0;
        while (i < len) {
            int bestLen = 0, bestDist = 0;

            if (i + kMinMatch <= len) {
                size_t h = hashAt(i);
                int32_t cand = head[h];
                int chain = maxChain;
                int maxLen = (int)std::min((size_t)kMaxMatch, len - i);
                while (cand >= 0 && chain-- > 0) {
                    size_t dist = i - (size_t)cand;
                    if (dist > (size_t)kWindow) break;
                    if (data[cand + bestLen] == data[i + bestLen]) {
                        int l = 0;
                        while (l < maxLen && data[cand + l] == data[i + l]) l++;
                        if (l > bestLen) {
                            bestLen = l;
                            bestDist = (int)dist;
                            if (l >= maxLen) break;
                        }
                    }
                    cand = prev[(size_t)cand];
                }
                // 把当前位置插入 hash 链
                prev[i] = head[h];
                head[h] = (int32_t)i;
            }

            uint32_t c; int b;
            if (bestLen >= kMinMatch) {
                int lc = lenToCode(bestLen);
                fixedLitCode(257 + lc, c, b);
                bw.putCode(c, b);
                if (kLenExtra[lc]) bw.put((uint32_t)(bestLen - kLenBase[lc]), kLenExtra[lc]);

                int dc = distToCode(bestDist);
                bw.putCode((uint32_t)dc, 5);   // 固定距离码：5 位，码字即索引
                if (kDistExtra[dc]) bw.put((uint32_t)(bestDist - kDistBase[dc]), kDistExtra[dc]);

                // 匹配区间内的位置也要进 hash 链，否则后续匹配质量骤降
                for (int k = 1; k < bestLen; k++) {
                    size_t j = i + (size_t)k;
                    if (j + kMinMatch <= len) {
                        size_t h2 = hashAt(j);
                        prev[j] = head[h2];
                        head[h2] = (int32_t)j;
                    }
                }
                i += (size_t)bestLen;
            } else {
                fixedLitCode(data[i], c, b);
                bw.putCode(c, b);
                i++;
            }
        }

        {   // EOB
            uint32_t c; int b;
            fixedLitCode(256, c, b);
            bw.putCode(c, b);
        }
        bw.flush();
        return true;
    }

    // ============================================================ 解码 ====
    bool inflateRaw(const uint8_t* data, size_t len, Bytes& out, size_t maxOut) {
        out.clear();
        BitReader br(data, len);
        const FixedTables& fx = fixedTables();

        bool final = false;
        while (!final && !br.err) {
            final = br.get(1) != 0;
            uint32_t type = br.get(2);
            if (br.err) return false;

            if (type == 0) {
                // stored
                br.alignByte();
                uint32_t ln = br.get(16);
                uint32_t nln = br.get(16);
                if (br.err) return false;
                if ((ln ^ 0xffff) != nln) return false;
                size_t old = out.size();
                if (maxOut && old + ln > maxOut) return false;
                out.resize(old + ln);
                if (!br.getBytes(out.data() + old, ln)) return false;
            } else if (type == 1 || type == 2) {
                HuffTable lit, dist;
                if (type == 1) {
                    lit = fx.lit;
                    dist = fx.dist;
                } else {
                    // 动态 Huffman：先读码长表
                    int hlit = (int)br.get(5) + 257;
                    int hdist = (int)br.get(5) + 1;
                    int hclen = (int)br.get(4) + 4;
                    if (br.err) return false;
                    if (hlit > 286 || hdist > 30) return false;

                    uint8_t cl[19];
                    std::memset(cl, 0, sizeof(cl));
                    for (int i = 0; i < hclen; i++) cl[kCodeLenOrder[i]] = (uint8_t)br.get(3);
                    if (br.err) return false;
                    HuffTable clTable;
                    if (!clTable.build(cl, 19)) return false;

                    uint8_t lengths[286 + 30];
                    std::memset(lengths, 0, sizeof(lengths));
                    int total = hlit + hdist;
                    int n = 0;
                    while (n < total) {
                        int sym = clTable.decode(br);
                        if (sym < 0 || br.err) return false;
                        if (sym < 16) {
                            lengths[n++] = (uint8_t)sym;
                        } else if (sym == 16) {
                            if (n == 0) return false;
                            uint8_t rep = lengths[n - 1];
                            int cnt = 3 + (int)br.get(2);
                            if (n + cnt > total) return false;
                            while (cnt--) lengths[n++] = rep;
                        } else if (sym == 17) {
                            int cnt = 3 + (int)br.get(3);
                            if (n + cnt > total) return false;
                            n += cnt;
                        } else if (sym == 18) {
                            int cnt = 11 + (int)br.get(7);
                            if (n + cnt > total) return false;
                            n += cnt;
                        } else {
                            return false;
                        }
                        if (br.err) return false;
                    }
                    if (!lit.build(lengths, hlit)) return false;
                    if (!dist.build(lengths + hlit, hdist)) return false;
                    // 距离表可能为空（全 0 码长），此时不允许出现长度符号
                    if (dist.counts[0] == 0 && hdist == 0) return false;
                }

                for (;;) {
                    int sym = lit.decode(br);
                    if (sym < 0 || br.err) return false;
                    if (sym < 256) {
                        if (maxOut && out.size() >= maxOut) return false;
                        out.push_back((uint8_t)sym);
                    } else if (sym == 256) {
                        break;
                    } else {
                        int lc = sym - 257;
                        if (lc >= 29) return false;
                        int length = kLenBase[lc] + (int)br.get(kLenExtra[lc]);
                        int dc = dist.decode(br);
                        if (dc < 0 || dc >= 30 || br.err) return false;
                        int d = kDistBase[dc] + (int)br.get(kDistExtra[dc]);
                        if (br.err) return false;
                        if (d <= 0 || (size_t)d > out.size()) return false;
                        if (maxOut && out.size() + (size_t)length > maxOut) return false;
                        size_t src = out.size() - (size_t)d;
                        for (int k = 0; k < length; k++) out.push_back(out[src + (size_t)k]);
                    }
                }
            } else {
                return false;   // BTYPE=11 非法
            }
        }
        return !br.err;
    }

} // namespace dec
