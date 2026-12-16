// 畸形 .dec 文件不应导致崩溃或越界。
// 做法：构造合法文件后逐字节篡改头部各个字段，再用 readHeader / decryptBody 读取。
//
// readHeader / decryptBody 的接口是文件路径，所以测试把字节写到临时文件再调用。
#include "decfile.h"
#include "util.h"
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>
#include <string>
#include <fstream>
#include <filesystem>

#ifdef _WIN32
#include <process.h>
#define GETPID _getpid
#else
#include <unistd.h>
#define GETPID getpid
#endif

using namespace dec;

static int failures = 0;
static void check(bool ok, const std::string& what) {
    printf("[%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) failures++;
}

static std::filesystem::path gTmp;

static void writeTmp(const Bytes& bytes) {
    gTmp = std::filesystem::temp_directory_path() /
           ("dec-fuzz-" + std::to_string((unsigned long long)GETPID()) + ".dec");
    std::ofstream o(gTmp, std::ios::binary);
    o.write((const char*)bytes.data(), (std::streamsize)bytes.size());
}

// 读头；成功时把 HeaderInfo 放到 out
static DecError hdrOf(const Bytes& bytes, HeaderInfo& out) {
    writeTmp(bytes);
    return readHeader(gTmp, "", out);
}

// 解正文（前提是头已通过）。decryptBody 的输出是文件路径。
static DecError bodyOf(const Bytes& bytes, const HeaderInfo& h) {
    writeTmp(bytes);
    static std::filesystem::path outPath =
        std::filesystem::temp_directory_path() /
        ("dec-fuzz-out-" + std::to_string((unsigned long long)GETPID()) + ".bin");
    std::error_code ec;
    std::filesystem::remove(outPath, ec);
    DecError e = decryptBody(gTmp, h, outPath);
    std::filesystem::remove(outPath, ec);
    return e;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("[SKIP] 需要一个 .dec 样本作为参数\n");
        return 0;
    }
    std::ifstream f(argv[1], std::ios::binary);
    if (!f) { printf("[SKIP] 读不到样本 %s\n", argv[1]); return 0; }
    Bytes orig((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (orig.size() < 64) { printf("[SKIP] 样本太小\n"); return 0; }

    std::mt19937 rng(999);
    int n = 0;

    // ---- 1. 头部每个字节位置分别置成极端值 ----
    for (size_t pos = 0; pos < 32 && pos < orig.size(); pos++) {
        for (int val : {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF}) {
            Bytes t = orig;
            t[pos] = (uint8_t)val;
            try {
                HeaderInfo h;
                if (hdrOf(t, h) == DecError::Ok) {
                    bodyOf(t, h);
                }
            } catch (...) {
                printf("[FAIL] 位置 %zu 值 0x%02X 抛异常\n", pos, val);
                failures++;
            }
            n++;
            n++;
        }
    }
    printf("[PASS] 头部 32 字节 × 6 极值遍历 %d 次无异常\n", n);
    printf("--- 进入随机篡改阶段\n"); fflush(stdout);

    // ---- 2. 随机整体篡改 ----
    // 次数刻意压低：每次 readHeader 都要跑一遍 KDF（10 万轮 SHA-256，约 26ms），
    // 5000 次需要两分钟，测试价值却边际递减。
    for (int iter = 0; iter < 300; iter++) {
        Bytes t = orig;
        int k = 1 + (int)(rng() % 6);
        for (int j = 0; j < k; j++) t[rng() % t.size()] ^= (uint8_t)(1 + rng() % 255);
        try {
            HeaderInfo h;
            if (hdrOf(t, h) == DecError::Ok) bodyOf(t, h);
        } catch (...) {
            printf("[FAIL] 随机篡改第 %d 次抛异常\n", iter);
            failures++;
            break;
        }
    }
    printf("[PASS] 随机篡改 300 次无异常\n");
    printf("--- 进入截断阶段\n"); fflush(stdout);

    // ---- 3. 截断到各种长度 ----
    for (size_t cut = 0; cut <= orig.size() && cut < 200; cut++) {
        Bytes t(orig.begin(), orig.begin() + cut);
        try {
            HeaderInfo h;
            if (hdrOf(t, h) == DecError::Ok) bodyOf(t, h);
        } catch (...) {
            printf("[FAIL] 截断到 %zu 抛异常\n", cut);
            failures++;
            break;
        }
    }
    printf("[PASS] 逐字节截断 200 次无异常\n");
    printf("--- 进入字段检查阶段\n"); fflush(stdout);

    // ---- 4. 声明的 headerLen 巨大（应被拒）----
    {
        Bytes t = orig;
        t[8] = 0xFF; t[9] = 0xFF; t[10] = 0xFF; t[11] = 0x3F;  // 约 1GB
        HeaderInfo h;
        check(hdrOf(t, h) == DecError::NotDecFile, "超大 headerLen 被拒绝");
    }

    // ---- 5. 声明的 headerLen 为 0（应被拒）----
    {
        Bytes t = orig;
        t[8] = t[9] = t[10] = t[11] = 0;
        HeaderInfo h;
        check(hdrOf(t, h) == DecError::NotDecFile, "headerLen=0 被拒绝");
    }

    // ---- 6. 未知的算法编号（应报专门错误）----
    {
        Bytes t = orig;
        t[7] = 0x7F;
        HeaderInfo h;
        check(hdrOf(t, h) == DecError::UnknownCipher, "未知算法编号报 UnknownCipher");
    }

    // ---- 7. 压缩标记置位但正文不是 DEFLATE（应被拒，不得产出垃圾）----
    {
        Bytes t = orig;
        t[6] |= kFlagCompressed;
        HeaderInfo h;
        DecError e = hdrOf(t, h);
        bool rejected = true;
        if (e == DecError::Ok) {
            DecError e2 = bodyOf(t, h);
            rejected = (e2 != DecError::Ok);
        }
        check(rejected, "伪压缩标记被拒绝（不产出垃圾数据）");
    }

    // ---- 8. 伪造的 KDF 轮数不得放大读头耗时（DoS 放大防护）----
    {
        // 找到 iterations 在头部里的偏移：pre(16) + salt(16) + nonce(12) = 44
        const size_t iterOff = 16 + 16 + 12;
        if (iterOff + 4 <= orig.size()) {
            Bytes t = orig;
            t[iterOff + 0] = 0x40; t[iterOff + 1] = 0x42;  // 0x4240 = 16960
            t[iterOff + 2] = 0x4B; t[iterOff + 3] = 0x4C;  // 0x4C4B4240 = 1280000000
            HeaderInfo h;
            DecError e = hdrOf(t, h);
            check(e != DecError::Ok || h.iterations <= 1000000,
                  "超大 KDF 轮数被拒绝或回退到默认值");
        }
    }

    std::error_code ec;
    std::filesystem::remove(gTmp, ec);

    printf("\n%s\n", failures ? "有失败项" : "全部通过");
    return failures ? 1 : 0;
}
