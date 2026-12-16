// 模糊测试：随机输入不应导致崩溃、死循环或越界。
// 目的不是测压缩率，而是测健壮性——畸形数据必须被干净地拒绝，而不是崩溃。
#include "compress.h"
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

using namespace dec;

int main() {
    std::mt19937 rng(12345);
    int crashes = 0;
    int accepted = 0;

    // ---- 1. 随机字节直接喂 inflate ----
    for (int iter = 0; iter < 20000; iter++) {
        size_t n = rng() % 200;
        Bytes in(n);
        for (size_t i = 0; i < n; i++) in[i] = (uint8_t)(rng() & 0xff);
        Bytes out;
        // 畸形输入应当返回 false，而不是崩溃
        inflateRaw(in.data(), in.size(), out, 0);
        accepted++;
    }
    printf("[PASS] 随机字节喂 inflate：%d 次无崩溃\n", accepted);

    // ---- 2. 合法压缩流被随机篡改后喂 inflate ----
    {
        Bytes src;
        for (int i = 0; i < 5000; i++) src.push_back((uint8_t)(i * 7));
        Bytes comp;
        deflateRaw(src.data(), src.size(), comp, 6);
        int survived = 0;
        for (int iter = 0; iter < 20000; iter++) {
            Bytes t = comp;
            int nmut = 1 + (int)(rng() % 4);
            for (int k = 0; k < nmut; k++) t[rng() % t.size()] ^= (uint8_t)(1 + rng() % 255);
            Bytes out;
            inflateRaw(t.data(), t.size(), out, 0);
            survived++;
        }
        printf("[PASS] 篡改后的流喂 inflate：%d 次无崩溃\n", survived);
    }

    // ---- 3. 截断的合法流 ----
    {
        Bytes src;
        for (int i = 0; i < 5000; i++) src.push_back((uint8_t)(i * 13));
        Bytes comp;
        deflateRaw(src.data(), src.size(), comp, 6);
        int n = 0;
        for (size_t cut = 1; cut < comp.size(); cut++) {
            Bytes out;
            inflateRaw(comp.data(), cut, out, 0);
            n++;
        }
        printf("[PASS] 截断的流喂 inflate：%d 次无崩溃\n", n);
    }

    // ---- 4. 极端参数边界 ----
    {
        Bytes out;
        // 空输入
        inflateRaw(nullptr, 0, out, 0);
        // 单字节
        uint8_t one = 0x00;
        inflateRaw(&one, 1, out, 0);
        // 声明超长的 stored 块
        uint8_t bomb[5] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF};
        inflateRaw(bomb, 5, out, 0);
        printf("[PASS] 边界输入（空/单字节/超长声明）无崩溃\n");
    }

    // ---- 5. 压缩炸弹：1MB 全零压成极小，解压应被上限拦住 ----
    {
        Bytes zeros(4 * 1024 * 1024, 0);
        Bytes comp;
        deflateRaw(zeros.data(), zeros.size(), comp, 9);
        Bytes out;
        bool blocked = !inflateRaw(comp.data(), comp.size(), out, 1024);
        printf("[%s] 压缩炸弹被 maxOut 拦住（4MB -> %zu 字节）\n",
               blocked ? "PASS" : "FAIL", comp.size());
        if (!blocked) crashes++;
    }

    // ---- 6. 极长重复串：匹配长度必须封顶在 258 ----
    {
        Bytes rep(1000000, 'x');
        Bytes comp;
        deflateRaw(rep.data(), rep.size(), comp, 9);
        Bytes out;
        bool ok = inflateRaw(comp.data(), comp.size(), out, 0);
        bool same = ok && out.size() == rep.size() && std::memcmp(out.data(), rep.data(), out.size()) == 0;
        printf("[%s] 1MB 单字符重复：压缩 %zu 字节，解压还原一致\n",
               same ? "PASS" : "FAIL", comp.size());
        if (!same) crashes++;
    }

    // ---- 7. 二进制全 0xFF ----
    {
        Bytes ff(100000, 0xFF);
        Bytes comp, out;
        deflateRaw(ff.data(), ff.size(), comp, 9);
        bool ok = inflateRaw(comp.data(), comp.size(), out, 0);
        bool same = ok && out.size() == ff.size() && std::memcmp(out.data(), ff.data(), out.size()) == 0;
        printf("[%s] 100KB 全 0xFF 往返一致\n", same ? "PASS" : "FAIL");
        if (!same) crashes++;
    }

    printf("\n%s\n", crashes ? "有失败项" : "全部通过");
    return crashes ? 1 : 0;
}
