// 内置 DEFLATE 的正确性验证：
//   1. 我方压缩 -> 我方解压，必须原样还原（自洽）
//   2. 我方压缩 -> zlib(Python) 解压，必须原样还原（格式正确）
//   3. zlib 压缩 -> 我方解压，必须原样还原（能读别人的动态 Huffman 块）
// 第 2、3 条是关键：只自洽不能证明写出的是合法 DEFLATE。
#include "compress.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

using namespace dec;

static int fails = 0;
static void check(bool ok, const char* what) {
    printf("[%s] %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) fails++;
}

static Bytes makeSample(int kind, size_t n) {
    Bytes b(n);
    switch (kind) {
        case 0: // 全零
            std::memset(b.data(), 0, n);
            break;
        case 1: // 递增字节
            for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(i & 0xff);
            break;
        case 2: { // 重复文本
            const char* s = "The quick brown fox jumps over the lazy dog. ";
            size_t sl = std::strlen(s);
            for (size_t i = 0; i < n; i++) b[i] = (uint8_t)s[i % sl];
            break;
        }
        case 3: // 伪随机（几乎不可压缩）
            for (size_t i = 0; i < n; i++) b[i] = (uint8_t)((i * 2654435761u) >> 13);
            break;
        default: // 长距离重复
            for (size_t i = 0; i < n; i++) b[i] = (uint8_t)((i / 5000) * 37 + (i % 7));
            break;
    }
    return b;
}

int main(int argc, char** argv) {
    const char* dir = argc > 1 ? argv[1] : ".";

    // ---- 1. 自洽 ----
    struct { int kind; size_t n; const char* name; } cases[] = {
        {0, 100000, "全零 100KB"},
        {1, 100000, "递增 100KB"},
        {2, 50000,  "重复文本 50KB"},
        {3, 20000,  "伪随机 20KB"},
        {4, 200000, "长距离重复 200KB"},
        {0, 0,      "空输入"},
        {0, 1,      "单字节"},
    };
    for (auto& c : cases) {
        Bytes in = makeSample(c.kind, c.n);
        Bytes comp, back;
        bool okc = deflateRaw(in.data(), in.size(), comp, 6);
        bool okd = okc && inflateRaw(comp.data(), comp.size(), back);
        bool same = okd && back.size() == in.size() &&
                    (in.empty() || std::memcmp(back.data(), in.data(), in.size()) == 0);
        char buf[128];
        std::snprintf(buf, sizeof buf, "自洽 %s：压缩 %zu -> %zu", c.name, in.size(), comp.size());
        check(okc && same, buf);
    }

    // ---- 2/3. 与 zlib 交叉（文件交互，由 Python 侧完成）----
    // 我方压缩写文件，供 Python 解
    for (int kind = 0; kind <= 4; kind++) {
        Bytes in = makeSample(kind, 80000);
        Bytes comp;
        if (!deflateRaw(in.data(), in.size(), comp, 9)) { check(false, "压缩失败"); continue; }
        char p1[512], p2[512];
        std::snprintf(p1, sizeof p1, "%s/ours_%d.raw", dir, kind);
        std::snprintf(p2, sizeof p2, "%s/orig_%d.bin", dir, kind);
        std::ofstream(p1, std::ios::binary).write((const char*)comp.data(), (std::streamsize)comp.size());
        std::ofstream(p2, std::ios::binary).write((const char*)in.data(), (std::streamsize)in.size());
    }
    // 读 Python zlib 产的流，我方解
    for (int kind = 0; kind <= 4; kind++) {
        char pz[512], po[512], pb[512];
        std::snprintf(pz, sizeof pz, "%s/zlib_%d.raw", dir, kind);
        std::snprintf(po, sizeof po, "%s/orig_%d.bin", dir, kind);
        std::snprintf(pb, sizeof pb, "%s/out_%d.bin", dir, kind);

        std::ifstream fz(pz, std::ios::binary);
        std::ifstream fo(po, std::ios::binary);
        if (!fz || !fo) { printf("[SKIP] zlib 对照文件不存在（需先跑 test_zlib.py）\n"); continue; }
        Bytes comp((std::istreambuf_iterator<char>(fz)), std::istreambuf_iterator<char>());
        Bytes orig((std::istreambuf_iterator<char>(fo)), std::istreambuf_iterator<char>());
        Bytes back;
        bool okd = inflateRaw(comp.data(), comp.size(), back);
        bool same = okd && back.size() == orig.size() &&
                    (orig.empty() || std::memcmp(back.data(), orig.data(), orig.size()) == 0);
        char buf[128];
        std::snprintf(buf, sizeof buf, "解 zlib 动态块 (kind=%d): %zu -> %zu", kind, comp.size(), back.size());
        check(same, buf);
        if (same) {
            std::ofstream(pb, std::ios::binary).write((const char*)back.data(), (std::streamsize)back.size());
        }
    }

    // ---- 压缩炸弹防护 ----
    {
        Bytes in = makeSample(0, 1000000);
        Bytes comp;
        deflateRaw(in.data(), in.size(), comp, 9);
        Bytes back;
        bool guard = !inflateRaw(comp.data(), comp.size(), back, 1000);
        check(guard, "解压上限生效（防压缩炸弹）");
    }

    printf("\n%s\n", fails ? "有失败项" : "全部通过");
    return fails ? 1 : 0;
}
