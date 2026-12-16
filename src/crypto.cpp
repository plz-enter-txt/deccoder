// ===================== src/crypto.cpp =====================
#include "crypto.h"
#include <cstring>
#include <cstdio>
#include <random>
#include <stdexcept>

namespace dec {

    // ---------------- SHA-256 ----------------
    static const uint32_t K256[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

        static inline uint32_t rotr32(uint32_t x, int n){ return (x>>n)|(x<<(32-n)); }

        Sha256::Sha256() {
            h_[0]=0x6a09e667; h_[1]=0xbb67ae85; h_[2]=0x3c6ef372; h_[3]=0xa54ff53a;
            h_[4]=0x510e527f; h_[5]=0x9b05688c; h_[6]=0x1f83d9ab; h_[7]=0x5be0cd19;
            total_ = 0; bufLen_ = 0;
        }

        void Sha256::transform(const uint8_t* p) {
            uint32_t w[64];
            for (int i=0;i<16;i++)
                w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|(uint32_t)p[i*4+3];
            for (int i=16;i<64;i++) {
                uint32_t s0 = rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);
                uint32_t s1 = rotr32(w[i-2],17)^rotr32(w[i-2],19)^(w[i-2]>>10);
                w[i] = w[i-16]+s0+w[i-7]+s1;
            }
            uint32_t a=h_[0],b=h_[1],c=h_[2],d=h_[3],e=h_[4],f=h_[5],g=h_[6],h=h_[7];
            for (int i=0;i<64;i++) {
                uint32_t S1 = rotr32(e,6)^rotr32(e,11)^rotr32(e,25);
                uint32_t ch = (e&f)^(~e&g);
                uint32_t t1 = h+S1+ch+K256[i]+w[i];
                uint32_t S0 = rotr32(a,2)^rotr32(a,13)^rotr32(a,22);
                uint32_t maj = (a&b)^(a&c)^(b&c);
                uint32_t t2 = S0+maj;
                h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
            }
            h_[0]+=a; h_[1]+=b; h_[2]+=c; h_[3]+=d;
            h_[4]+=e; h_[5]+=f; h_[6]+=g; h_[7]+=h;
        }

        void Sha256::update(const void* data, size_t len) {
            const uint8_t* p = (const uint8_t*)data;
            total_ += len;
            while (len > 0) {
                size_t take = 64 - bufLen_;
                if (take > len) take = len;
                std::memcpy(buf_ + bufLen_, p, take);
                bufLen_ += take; p += take; len -= take;
                if (bufLen_ == 64) { transform(buf_); bufLen_ = 0; }
            }
        }

        Key32 Sha256::digest() {
            uint64_t bits = total_ * 8;
            uint8_t pad = 0x80; update(&pad, 1);
            uint8_t zero = 0;
            while (bufLen_ != 56) update(&zero, 1);
            uint8_t lenb[8];
            for (int i=0;i<8;i++) lenb[i] = (uint8_t)(bits >> (56 - i*8));
            update(lenb, 8);
            Key32 out;
            for (int i=0;i<8;i++) {
                out[i*4]   = (uint8_t)(h_[i]>>24);
                out[i*4+1] = (uint8_t)(h_[i]>>16);
                out[i*4+2] = (uint8_t)(h_[i]>>8);
                out[i*4+3] = (uint8_t)(h_[i]);
            }
            return out;
        }

        Key32 Sha256::hash(const void* data, size_t len) {
            Sha256 s; s.update(data, len); return s.digest();
        }

        // ---------------- ChaCha20 ----------------
        static inline uint32_t rotl32(uint32_t x, int n){ return (x<<n)|(x>>(32-n)); }

        static void chachaInit(uint32_t st[16], const Key32& key, const Nonce12& nonce, uint32_t counter) {
            st[0]=0x61707865; st[1]=0x3320646e; st[2]=0x79622d32; st[3]=0x6b206574;
            for (int i=0;i<8;i++)
                st[4+i] = (uint32_t)key[i*4] | ((uint32_t)key[i*4+1]<<8) |
                ((uint32_t)key[i*4+2]<<16) | ((uint32_t)key[i*4+3]<<24);
            st[12] = counter;
            for (int i=0;i<3;i++)
                st[13+i] = (uint32_t)nonce[i*4] | ((uint32_t)nonce[i*4+1]<<8) |
                ((uint32_t)nonce[i*4+2]<<16) | ((uint32_t)nonce[i*4+3]<<24);
        }

        #define QR(a,b,c,d) a+=b; d^=a; d=rotl32(d,16); c+=d; b^=c; b=rotl32(b,12); \
        a+=b; d^=a; d=rotl32(d,8);  c+=d; b^=c; b=rotl32(b,7);

        static void chachaBlock(uint32_t out[16], const uint32_t in[16]) {
            uint32_t x[16];
            std::memcpy(x, in, sizeof(x));
            for (int i=0;i<10;i++) {
                QR(x[0],x[4],x[8], x[12]); QR(x[1],x[5],x[9], x[13]);
                QR(x[2],x[6],x[10],x[14]); QR(x[3],x[7],x[11],x[15]);
                QR(x[0],x[5],x[10],x[15]); QR(x[1],x[6],x[11],x[12]);
                QR(x[2],x[7],x[8], x[13]); QR(x[3],x[4],x[9], x[14]);
            }
            for (int i=0;i<16;i++) out[i] = x[i] + in[i];
        }

        ChaCha20::ChaCha20(const Key32& key, const Nonce12& nonce, uint32_t counter) {
            chachaInit(state_, key, nonce, counter);
            pos_ = 64;
        }

        void ChaCha20::refill() {
            uint32_t out[16];
            chachaBlock(out, state_);
            for (int i=0;i<16;i++) {
                ks_[i*4]   = (uint8_t)(out[i]);
                ks_[i*4+1] = (uint8_t)(out[i]>>8);
                ks_[i*4+2] = (uint8_t)(out[i]>>16);
                ks_[i*4+3] = (uint8_t)(out[i]>>24);
            }
            state_[12]++;   // 64 位计数器高位溢出在 <256GB 内不会发生
            pos_ = 0;
        }

        void ChaCha20::xorData(uint8_t* data, size_t len) {
            for (size_t i=0;i<len;i++) {
                if (pos_ == 64) refill();
                data[i] ^= ks_[pos_++];
            }
        }

        // ---------------- Base64 ----------------
        static const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        std::string base64Encode(const uint8_t* p, size_t n) {
            std::string out;
            out.reserve(((n + 2) / 3) * 4);
            size_t i = 0;
            while (i + 2 < n) {
                uint32_t v = (p[i]<<16)|(p[i+1]<<8)|p[i+2];
                out += B64[(v>>18)&63]; out += B64[(v>>12)&63];
                out += B64[(v>>6)&63];  out += B64[v&63];
                i += 3;
            }
            if (i + 1 == n) {
                uint32_t v = (p[i]<<16);
                out += B64[(v>>18)&63]; out += B64[(v>>12)&63]; out += "==";
            } else if (i + 2 == n) {
                uint32_t v = (p[i]<<16)|(p[i+1]<<8);
                out += B64[(v>>18)&63]; out += B64[(v>>12)&63];
                out += B64[(v>>6)&63];  out += '=';
            }
            return out;
        }
        std::string base64Encode(const Bytes& b) { return base64Encode(b.data(), b.size()); }

        bool base64Decode(const std::string& in, Bytes& out) {
            static int rev[256];
            static bool init = false;
            if (!init) {
                for (int i=0;i<256;i++) rev[i] = -1;
                for (int i=0;i<64;i++) rev[(unsigned char)B64[i]] = i;
                init = true;
            }
            out.clear();
            // 用 uint32_t 而不是 int：buf 每次左移 6 位，高位会一直累积。
            // 用 int 会在移位超过 31 位时触发有符号溢出（UB），UBSan 能直接报出来。
            uint32_t buf = 0;
            int bits = 0;
            for (char ch : in) {
                if (ch == '=' || ch == '\n' || ch == '\r' || ch == ' ') continue;
                int v = rev[(unsigned char)ch];
                if (v < 0) return false;
                buf = (buf << 6) | (uint32_t)v;
                bits += 6;
                if (bits >= 8) { bits -= 8; out.push_back((uint8_t)((buf >> bits) & 0xFF)); }
            }
            return true;
        }

        // ---------------- KDF / 随机数 ----------------
        Key32 deriveKey(const std::string& password, const Bytes& salt, uint32_t iterations) {
            std::vector<uint8_t> b;
            b.reserve(32 + salt.size() + 4);
            b.insert(b.end(), password.begin(), password.end());
            b.insert(b.end(), salt.begin(), salt.end());
            Key32 k = Sha256::hash(b.data(), b.size());

            std::vector<uint8_t> b2;
            b2.reserve(32 + salt.size() + 4);
            for (uint32_t i = 1; i < iterations; i++) {
                b2.clear();
                b2.insert(b2.end(), k.begin(), k.end());
                b2.insert(b2.end(), salt.begin(), salt.end());
                b2.push_back((uint8_t)(i));
                b2.push_back((uint8_t)(i>>8));
                b2.push_back((uint8_t)(i>>16));
                b2.push_back((uint8_t)(i>>24));
                k = Sha256::hash(b2.data(), b2.size());
            }
            return k;
        }

        Bytes randomBytes(size_t n) {
            static std::mt19937_64 rng{std::random_device{}()};
            Bytes b(n);
            for (size_t i=0;i<n;i++) b[i] = (uint8_t)(rng() & 0xFF);
            return b;
        }

        Nonce12 randomNonce() {
            Bytes b = randomBytes(12);
            Nonce12 n;
            std::memcpy(n.data(), b.data(), 12);
            return n;
        }
        // ---------------- HMAC-SHA256 ----------------
        HmacSha256::HmacSha256(const Key32& key) {
            uint8_t ipad[64], opad[64];
            for (int i = 0; i < 64; i++) {
                uint8_t k = (i < 32) ? key[i] : 0;
                ipad[i] = k ^ 0x36;
                opad[i] = k ^ 0x5C;
            }
            inner_.update(ipad, 64);
            outer_.update(opad, 64);
        }

        void HmacSha256::update(const void* data, size_t len) {
            inner_.update(data, len);
        }

        Key32 HmacSha256::digest() {
            Key32 innerHash = inner_.digest();
            outer_.update(innerHash.data(), 32);
            return outer_.digest();
        }

        Key32 hmacKeyFromMaster(const Key32& masterKey) {
            static const char tag[] = "DECF-MAC-KEY";
            Bytes b(tag, tag + sizeof(tag) - 1);
            b.insert(b.end(), masterKey.begin(), masterKey.end());
            return Sha256::hash(b.data(), b.size());
        }

    // ---------------- AES-256 ----------------
    // FIPS-197 单块加密。只实现正向变换（CTR 模式只需要加密方向），
    // 因此不写等价逆密码，体积小很多。
    static const uint8_t kSbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };

    static const uint8_t kRcon[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

    static inline uint8_t xtime(uint8_t x) {
        return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
    }
    static inline uint8_t gmul(uint8_t a, uint8_t b) {
        uint8_t p = 0;
        for (int i = 0; i < 8; i++) {
            if (b & 1) p ^= a;
            uint8_t hi = a & 0x80;
            a <<= 1;
            if (hi) a ^= 0x1b;
            b >>= 1;
        }
        return p;
    }

    // 密钥扩展：256 位密钥 -> 15 组轮密钥（60 个 32 位字 = 240 字节）
    void Aes256::expandKey(const uint8_t* key) {
        std::memcpy(rk_, key, 32);
        const int Nk = 8, Nr = 14;
        uint8_t tmp[4];
        for (int i = Nk; i < 4 * (Nr + 1); i++) {
            std::memcpy(tmp, rk_ + 4 * (i - 1), 4);
            if (i % Nk == 0) {
                // RotWord + SubWord + Rcon
                uint8_t t0 = tmp[0];
                tmp[0] = (uint8_t)(kSbox[tmp[1]] ^ kRcon[i / Nk]);
                tmp[1] = kSbox[tmp[2]];
                tmp[2] = kSbox[tmp[3]];
                tmp[3] = kSbox[t0];
            } else if (i % Nk == 4) {
                // AES-256 特有：SubWord
                for (int k = 0; k < 4; k++) tmp[k] = kSbox[tmp[k]];
            }
            for (int k = 0; k < 4; k++)
                rk_[4 * i + k] = (uint8_t)(rk_[4 * (i - Nk) + k] ^ tmp[k]);
        }
    }

    Aes256::Aes256(const Key32& key) {
        expandKey(key.data());
    }

    void Aes256::encryptBlock(const uint8_t in[16], uint8_t out[16]) const {
        uint8_t s[16];
        std::memcpy(s, in, 16);

        // AddRoundKey(0)
        for (int i = 0; i < 16; i++) s[i] ^= rk_[i];

        for (int round = 1; round <= 14; round++) {
            // SubBytes
            for (int i = 0; i < 16; i++) s[i] = kSbox[s[i]];

            // ShiftRows（state 按列优先：s[4*c + r]）
            uint8_t t;
            t = s[1];  s[1]  = s[5];  s[5]  = s[9];  s[9]  = s[13]; s[13] = t;
            t = s[2];  s[2]  = s[10]; s[10] = t;
            t = s[6];  s[6]  = s[14]; s[14] = t;
            t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7]  = s[3];  s[3]  = t;

            // MixColumns（最后一轮不做）
            if (round != 14) {
                for (int c = 0; c < 4; c++) {
                    uint8_t* col = s + 4 * c;
                    uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                    col[0] = (uint8_t)(gmul(a0,2) ^ gmul(a1,3) ^ a2 ^ a3);
                    col[1] = (uint8_t)(a0 ^ gmul(a1,2) ^ gmul(a2,3) ^ a3);
                    col[2] = (uint8_t)(a0 ^ a1 ^ gmul(a2,2) ^ gmul(a3,3));
                    col[3] = (uint8_t)(gmul(a0,3) ^ a1 ^ a2 ^ gmul(a3,2));
                }
            }

            // AddRoundKey(round)
            const uint8_t* rk = rk_ + 16 * round;
            for (int i = 0; i < 16; i++) s[i] ^= rk[i];
        }
        std::memcpy(out, s, 16);
    }

    Aes256Ctr::Aes256Ctr(const Key32& key, const Nonce12& nonce, uint32_t counter)
        : aes_(key) {
        std::memcpy(ctr_, nonce.data(), 12);
        // 计数器用大端，接在 12 字节 nonce 之后
        ctr_[12] = (uint8_t)(counter >> 24);
        ctr_[13] = (uint8_t)(counter >> 16);
        ctr_[14] = (uint8_t)(counter >> 8);
        ctr_[15] = (uint8_t)counter;
        pos_ = 16;
    }

    void Aes256Ctr::refill() {
        aes_.encryptBlock(ctr_, ks_);
        // 计数器按大端 +1（只递增后 4 字节；12 字节 nonce 的用量远小于 2^32 块）
        for (int i = 15; i >= 12; i--) {
            if (++ctr_[i] != 0) break;
        }
        pos_ = 0;
    }

    void Aes256Ctr::xorData(uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; i++) {
            if (pos_ == 16) refill();
            data[i] ^= ks_[pos_++];
        }
    }

    // ---------------- 算法登记 ----------------
    const char* cipherName(CipherId id) {
        switch (id) {
            case CipherId::ChaCha20:  return "chacha20";
            case CipherId::Aes256Ctr: return "aes-256-ctr";
        }
        return "chacha20";
    }

    const char* cipherLabel(CipherId id) {
        switch (id) {
            case CipherId::ChaCha20:  return "ChaCha20";
            case CipherId::Aes256Ctr: return "AES-256-CTR";
        }
        return "ChaCha20";
    }

    bool cipherFromName(const std::string& s, CipherId& out) {
        if (s == "chacha20" || s == "chacha" || s == "cc20") {
            out = CipherId::ChaCha20; return true;
        }
        if (s == "aes" || s == "aes256" || s == "aes-256" || s == "aes-256-ctr" || s == "aes256ctr") {
            out = CipherId::Aes256Ctr; return true;
        }
        return false;
    }

    bool cipherFromId(uint8_t raw, CipherId& out) {
        switch (raw) {
            case 0: out = CipherId::ChaCha20;  return true;
            case 1: out = CipherId::Aes256Ctr; return true;
        }
        return false;
    }

    std::unique_ptr<StreamCipher> makeCipher(CipherId id, const Key32& key,
                                             const Nonce12& nonce, uint32_t counter) {
        switch (id) {
            case CipherId::Aes256Ctr:
                return std::unique_ptr<StreamCipher>(new Aes256Ctr(key, nonce, counter));
            case CipherId::ChaCha20:
            default:
                return std::unique_ptr<StreamCipher>(new ChaCha20(key, nonce, counter));
        }
    }

} // namespace dec
