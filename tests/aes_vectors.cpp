// AES-256 已知向量自检（FIPS-197 C.3 与 NIST SP800-38A F.5.5）
// 放在仓库里而不是 /tmp，避免沙箱清理导致文件丢失。
#include "crypto.h"
#include <cstdio>
#include <cstring>

int main() {
    using namespace dec;
    int fails = 0;

    // ---- FIPS-197 Appendix C.3：AES-256 单块 ----
    {
        Key32 k;
        for (int i = 0; i < 32; i++) k[i] = (uint8_t)i;
        uint8_t in[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                          0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
        const uint8_t want[16] = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
                                  0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
        uint8_t out[16];
        Aes256(k).encryptBlock(in, out);
        bool ok = std::memcmp(out, want, 16) == 0;
        printf("[%s] FIPS-197 C.3 AES-256 单块\n", ok ? "PASS" : "FAIL");
        if (!ok) {
            fails++;
            printf("   got  "); for (int i=0;i<16;i++) printf("%02x", out[i]);
            printf("\n   want "); for (int i=0;i<16;i++) printf("%02x", want[i]);
            printf("\n");
        }
    }

    // ---- NIST SP800-38A F.5.5：CTR-AES256 第一块 ----
    {
        Key32 k = {0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
                   0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
                   0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
                   0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4};
        Nonce12 n = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,
                     0xf8,0xf9,0xfa,0xfb};
        // 我的 CTR：nonce 占前 12 字节，后 4 字节是大端计数器
        uint8_t pt[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
                          0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
        const uint8_t want[16] = {0x60,0x1e,0xc3,0x13,0x77,0x57,0x89,0xa5,
                                  0xb7,0xa7,0xf5,0x04,0xbb,0xf3,0xd2,0x28};
        Aes256Ctr ctr(k, n, 0xfcfdfeffu);
        ctr.xorData(pt, 16);
        bool ok = std::memcmp(pt, want, 16) == 0;
        printf("[%s] SP800-38A F.5.5 CTR-AES256\n", ok ? "PASS" : "FAIL");
        if (!ok) {
            fails++;
            printf("   got  "); for (int i=0;i<16;i++) printf("%02x", pt[i]);
            printf("\n   want "); for (int i=0;i<16;i++) printf("%02x", want[i]);
            printf("\n");
        }
    }

    // ---- CTR 跨块：8 字节应分两次 keystream ----
    {
        Key32 k;
        for (int i = 0; i < 32; i++) k[i] = 0x11;
        Nonce12 n;
        for (int i = 0; i < 12; i++) n[i] = 0x22;
        Aes256Ctr a(k, n, 1), b(k, n, 1);
        uint8_t buf1[16], buf2[16];
        std::memset(buf1, 0, 16); std::memset(buf2, 0, 16);
        a.xorData(buf1, 8);          // 前半段单独喂
        a.xorData(buf1 + 8, 8);      // 后半段再喂，累计 16 字节
        b.xorData(buf2, 16);         // 一次 16 字节
        bool ok = std::memcmp(buf1, buf2, 16) == 0;
        printf("[%s] CTR 分段调用与一次调用结果一致\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }

    // ---- 算法名/编号映射 ----
    {
        CipherId c;
        bool ok = cipherFromName("aes-256-ctr", c) && c == CipherId::Aes256Ctr
               && cipherFromName("chacha20", c) && c == CipherId::ChaCha20
               && cipherFromId(0, c) && c == CipherId::ChaCha20
               && cipherFromId(1, c) && c == CipherId::Aes256Ctr
               && !cipherFromName("des", c)
               && !cipherFromId(9, c);
        printf("[%s] 算法名/编号映射\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }

    printf("\n%s\n", fails ? "有失败项" : "全部通过");
    return fails ? 1 : 0;
}
