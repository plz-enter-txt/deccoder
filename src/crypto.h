// ===================== src/crypto.h =====================
#pragma once
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace dec {
    using Bytes  = std::vector<uint8_t>;
    using Key32  = std::array<uint8_t, 32>;
    using Nonce12 = std::array<uint8_t, 12>;

    class Sha256 {
    public:
        Sha256();
        void update(const void* data, size_t len);
        void update(const Bytes& d)      { update(d.data(), d.size()); }
        void update(const std::string& s){ update(s.data(), s.size()); }
        Key32 digest();
        static Key32 hash(const void* data, size_t len);
        static Key32 hash(const std::string& s) { return hash(s.data(), s.size()); }
    private:
        void transform(const uint8_t* p);
        uint32_t h_[8];
        uint64_t total_;
        uint8_t  buf_[64];
        size_t   bufLen_;
    };

    // 分组/流密码的统一接口：调用方只关心"把这段字节就地异或掉"。
    class StreamCipher {
    public:
        virtual ~StreamCipher() = default;
        virtual void xorData(uint8_t* data, size_t len) = 0;
    };

    class ChaCha20 : public StreamCipher {
    public:
        ChaCha20(const Key32& key, const Nonce12& nonce, uint32_t counter = 1);
        void xorData(uint8_t* data, size_t len) override;
    private:
        void refill();
        uint32_t state_[16];
        uint8_t  ks_[64];
        size_t   pos_;
    };

    // AES-256 单块加密（FIPS-197）。仅实现加密方向，供 CTR 模式使用。
    class Aes256 {
    public:
        explicit Aes256(const Key32& key);
        void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
    private:
        void expandKey(const uint8_t* key);
        uint8_t rk_[240];   // 15 组轮密钥 × 16 字节
    };

    // AES-256-CTR：初始计数器块为 nonce(12 字节) || counter(4 字节, 大端)，
    // 每个 16 字节块后计数器按大端 +1，与 SP 800-38A F.5 一致。
    class Aes256Ctr : public StreamCipher {
    public:
        Aes256Ctr(const Key32& key, const Nonce12& nonce, uint32_t counter = 1);
        void xorData(uint8_t* data, size_t len) override;
    private:
        void refill();
        Aes256   aes_;
        uint8_t  ctr_[16];
        uint8_t  ks_[16];
        size_t   pos_;
    };

    // 头部前缀里记录的算法编号。0 必须保持为 chacha20，
    // 因为 v2 早期版本的前缀该字节恒为 0（buildPre 只 memset，未写入）。
    enum class CipherId : uint8_t {
        ChaCha20   = 0,
        Aes256Ctr  = 1,
    };

    const char* cipherName(CipherId id);              // "chacha20" / "aes-256-ctr"
    const char* cipherLabel(CipherId id);             // 展示用，如 "AES-256-CTR"
    bool        cipherFromName(const std::string& s, CipherId& out);
    bool        cipherFromId(uint8_t raw, CipherId& out);

    // 按算法构造流密码。key 传入已派生好的 32 字节密钥。
    std::unique_ptr<StreamCipher> makeCipher(CipherId id, const Key32& key,
                                             const Nonce12& nonce, uint32_t counter = 1);

    std::string base64Encode(const uint8_t* p, size_t n);
    std::string base64Encode(const Bytes& b);
    bool        base64Decode(const std::string& in, Bytes& out);

    Key32 deriveKey(const std::string& password, const Bytes& salt, uint32_t iterations);
    Bytes randomBytes(size_t n);
    Nonce12 randomNonce();

    class HmacSha256 {
    public:
        HmacSha256(const Key32& key);
        void update(const void* data, size_t len);
        void update(const std::vector<uint8_t>& d) { update(d.data(), d.size()); }
        Key32 digest();
    private:
        Sha256 inner_;
        Sha256 outer_;
    };

    Key32 hmacKeyFromMaster(const Key32& masterKey);

} // namespace dec
