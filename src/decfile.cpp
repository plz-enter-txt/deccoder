#include "decfile.h"
#include "compress.h"
#include "util.h"
#include <fstream>
#include <cstring>
#include <cctype>
#include <vector>
#include <algorithm>
#include <iostream>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#include <process.h>
#define DECF_GETPID _getpid
#else
#include <fcntl.h>
#include <unistd.h>
#define DECF_GETPID getpid
#endif

namespace fs = std::filesystem;

namespace dec {

    static constexpr uint32_t kDefaultIterations = 100000;
    static constexpr size_t   kSaltLen = 16;

    // 把文件内容真正刷到磁盘。
    // 关键：std::ofstream::flush()/close() 只把用户态缓冲交给内核，close(2) 也不保证落盘。
    // 如果紧接着 rename() 改名，而数据还在页缓存里，进程异常退出或系统掉电时
    // 就会出现「文件名已就位、内容却是半截」的状态——MAC 校验失败正是这个症状。
    // 因此必须在 close 之后、rename 之前显式 fsync。
    static bool syncToDisk(const fs::path& p) {
#ifdef _WIN32
        HANDLE h = CreateFileW(p.wstring().c_str(), GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        BOOL ok = FlushFileBuffers(h);
        CloseHandle(h);
        return ok != 0;
#else
        int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        // fsync 失败（例如某些网络/伪文件系统不支持）不应让整个操作失败，
        // 但要如实返回 false 由调用方决定是否重试或忽略。
        bool ok = (::fsync(fd) == 0);
        ::close(fd);
        return ok;
#endif
    }

    // fsync 所在目录，让 rename 产生的目录项变更也落盘。
    static void syncParentDir(const fs::path& p) {
#ifndef _WIN32
        fs::path dir = p.parent_path();
        if (dir.empty()) dir = ".";
        int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) return;
        ::fsync(fd);
        ::close(fd);
#else
        (void)p;
#endif
    }

    // 安全替换：先把 tmp 刷盘，再 rename，最后刷目录项。
    // 返回 false 表示最终改名失败。
    static bool durableRename(const fs::path& tmp, const fs::path& dst, std::error_code& ec) {
        if (!syncToDisk(tmp)) {
            // 刷盘失败：宁可报错也不要发布可能不完整的文件
            ec = std::make_error_code(std::errc::io_error);
            return false;
        }
        fs::rename(tmp, dst, ec);
        if (ec) {
            std::error_code e2;
            fs::remove(dst, e2);
            fs::rename(tmp, dst, ec);
        }
        if (!ec) syncParentDir(dst);
        return !ec;
    }

    const char* decErrorText(DecError e) {
        switch (e) {
            case DecError::Ok:
                return tr("成功", "Success");
            case DecError::NotDecFile:
                return tr("这不是一个DEC加密文件",
                          "This is not a DEC encrypted file");
            case DecError::VersionTooNew:
                return tr("dec版本大于当前decoder版本：此版本不支持这个Dec文件",
                          "The .dec version is newer than this deccoder; this version cannot open it");
            case DecError::NeedPassword:
                return tr("此文件需要密码",
                          "This file requires a password");
            case DecError::WrongPassword:
                return tr("密码错误",
                          "Wrong password");
            case DecError::BadHeader:
                return tr("DEC 文件头已损坏",
                          "The DEC header is corrupted");
            case DecError::IoError:
                return tr("文件读写错误",
                          "File I/O error");
            case DecError::IntegrityFailed:
                return tr("文件已被篡改或损坏 (MAC 校验失败)",
                          "File has been tampered with or is corrupted (MAC verification failed)");
            case DecError::UnknownCipher:
                return tr("文件使用的加密算法不被当前版本支持，请升级 deccoder",
                          "The file uses an encryption algorithm this version does not support; please upgrade deccoder");
        }
        return tr("未知错误", "Unknown error");
    }

    static Key32 bodyKey(const Key32& hkey) {
        static const char tag[] = "DECF-BODY-KEY";
        Bytes b(tag, tag + sizeof(tag) - 1);
        b.insert(b.end(), hkey.begin(), hkey.end());
        return Sha256::hash(b.data(), b.size());
    }

    static std::string checkOf(const Key32& key) {
        Key32 k = Sha256::hash(key.data(), key.size());
        return base64Encode(k.data(), 8);
    }

    static void buildPre(uint8_t pre[16], uint8_t flags, uint32_t headerLen,
                         CipherId cipher = CipherId::ChaCha20) {
        std::memset(pre, 0, 16);
        std::memcpy(pre, "DECF", 4);
        pre[4] = kFormatVersion & 0xFF;
        pre[5] = (kFormatVersion >> 8) & 0xFF;
        pre[6] = flags;
        // pre[7] 原本是保留字节且恒为 0；这里复用它记录正文算法编号，
        // 因此 ChaCha20 必须对应 0，才能与旧版本文件完全兼容。
        pre[7] = (uint8_t)cipher;
        pre[8] = headerLen & 0xFF;
        pre[9] = (headerLen >> 8) & 0xFF;
        pre[10] = (headerLen >> 16) & 0xFF;
        pre[11] = (headerLen >> 24) & 0xFF;
    }

    DecError readHeader(const fs::path& p, const std::string& password, HeaderInfo& out) {
        std::ifstream f(p, std::ios::binary);
        if (!f) return DecError::IoError;

        uint8_t pre[16];
        f.read((char*)pre, 16);
        if (f.gcount() != 16) return DecError::NotDecFile;
        if (std::memcmp(pre, "DECF", 4) != 0) return DecError::NotDecFile;

        uint16_t ver = (uint16_t)(pre[4] | (pre[5] << 8));
        if (ver > kFormatVersion) return DecError::VersionTooNew;
        out.version = ver;

        uint8_t flags = pre[6];
        // pre[7] 是算法编号。旧文件该字节恒为 0，正好等于 ChaCha20。
        if (!cipherFromId(pre[7], out.cipher)) {
            // 未知编号：文件用了当前版本不认识的算法
            return DecError::UnknownCipher;
        }
        uint32_t headerLen = (uint32_t)pre[8] | ((uint32_t)pre[9] << 8) |
        ((uint32_t)pre[10] << 16) | ((uint32_t)pre[11] << 24);
        if (headerLen < 32 || headerLen > (64u << 20)) return DecError::NotDecFile;

        Bytes hb(headerLen);
        f.read((char*)hb.data(), (std::streamsize)headerLen);
        if ((size_t)f.gcount() != headerLen) return DecError::NotDecFile;

        out.compressed = (flags & kFlagCompressed) != 0;
        bool hasPwd = (flags & kFlagHasPassword) != 0;
        if (hasPwd && password.empty()) return DecError::NeedPassword;
        std::string pwd = hasPwd ? password : std::string();

        out.salt.assign(hb.begin(), hb.begin() + kSaltLen);
        std::memcpy(out.headerNonce.data(), hb.data() + kSaltLen, 12);
        out.iterations = (uint32_t)hb[28] | ((uint32_t)hb[29] << 8) |
        ((uint32_t)hb[30] << 16) | ((uint32_t)hb[31] << 24);
        // KDF 轮数上限。
        // 原先允许到 500 万，等于让攻击者用一个伪造头部把每次读头
        // 放大到 1.3 秒（正常 0.02 秒）——读个文件就能拖垮批量处理。
        // 我们自己写文件时只用 kDefaultIterations(10 万)，
        // 留出余量到 100 万仍兼容任何未来调高默认值的版本。
        if (out.iterations == 0 || out.iterations > kMaxKdfIterations) {
            out.iterations = kDefaultIterations;
        }

        out.key = deriveKey(pwd, out.salt, out.iterations);
        out.hasPassword = hasPwd;
        out.headerLen = headerLen;
        out.bodyOffset = 16 + (uint64_t)headerLen;

        Bytes plain(hb.begin() + 32, hb.end());
        ChaCha20 cc(out.key, out.headerNonce, 1);
        cc.xorData(plain.data(), plain.size());

        std::string js((const char*)plain.data(), plain.size());
        try {
            out.json = Json::parse(js);
        } catch (...) {
            return DecError::WrongPassword;
        }
        std::string chk = out.json.getString("check");
        if (chk != checkOf(out.key)) return DecError::WrongPassword;

        return DecError::Ok;
    }

    // ---------------- 归档功能实现 ----------------
    // 统计目录下所有普通文件的字节总数，用于打包进度
    static uint64_t dirBytes(const fs::path& p) {
        std::error_code ec;
        uint64_t total = 0;
        if (fs::is_regular_file(p, ec)) {
            uintmax_t s = fs::file_size(p, ec);
            return ec ? 0 : (uint64_t)s;
        }
        if (!fs::is_directory(p, ec)) return 0;
        for (fs::recursive_directory_iterator it(p, fs::directory_options::skip_permission_denied, ec), end;
             it != end; it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            std::error_code fe;
            if (it->is_regular_file(fe)) {
                uintmax_t s = it->file_size(fe);
                if (!fe) total += (uint64_t)s;
            }
        }
        return total;
    }

    static void addToArchive(std::ofstream& out, const fs::path& base, const fs::path& p,
                             uint64_t& processed, uint64_t total, ProgressCb& progressCb) {
        std::string relPath = fs::relative(p, base).string();
        std::replace(relPath.begin(), relPath.end(), '\\', '/');

        // 跳过已经是 .dec 的文件：否则把目录加密一次之后再加密一次，
        // 就会出现「.dec 的 .dec」，而且原来的密文也被卷进去了。
        if (relPath.size() >= 4) {
            std::string ext = relPath.substr(relPath.size() - 4);
            std::transform(ext.begin(), ext.end(), ext.begin(),
                           [](unsigned char c) { return (char)std::tolower(c); });
            if (ext == ".dec") return;
        }

        if (relPath != "." && !relPath.empty()) {
            if (fs::is_directory(p)) {
                uint8_t type = 1;
                uint32_t nameLen = (uint32_t)relPath.size();
                uint64_t size = 0;
                out.write((char*)&type, 1);
                out.write((char*)&nameLen, 4);
                out.write(relPath.data(), nameLen);
                out.write((char*)&size, 8);
            } else if (fs::is_regular_file(p)) {
                uint8_t type = 0;
                uint32_t nameLen = (uint32_t)relPath.size();
                uint64_t size = fs::file_size(p);
                out.write((char*)&type, 1);
                out.write((char*)&nameLen, 4);
                out.write(relPath.data(), nameLen);
                out.write((char*)&size, 8);

                std::ifstream in(p, std::ios::binary);
                std::vector<char> buf(64 * 1024);
                while (in) {
                    in.read(buf.data(), (std::streamsize)buf.size());
                    std::streamsize n = in.gcount();
                    if (n <= 0) break;
                    out.write(buf.data(), n);

                    // 打包进度
                    processed += (uint64_t)n;
                    if (progressCb) progressCb(ProgressPhase::Pack, processed, total);
                }
            }
        }

        if (fs::is_directory(p)) {
            for (auto& entry : fs::directory_iterator(p)) {
                addToArchive(out, base, entry.path(), processed, total, progressCb);
            }
        }
    }

    bool packDirectory(const fs::path& srcDir, const fs::path& outArchive, std::string& err,
                       ProgressCb progressCb) {
        std::ofstream out(outArchive, std::ios::binary);
        if (!out) { err = tr("无法创建临时归档文件", "Cannot create temporary archive file"); return false; }
        try {
            uint64_t total = dirBytes(srcDir);
            uint64_t processed = 0;
            addToArchive(out, srcDir, srcDir, processed, total, progressCb);
        } catch (const std::exception& e) {
            err = tr("打包异常: ", "Packing failed: ") + std::string(e.what());
            return false;
        }
        return true;
    }

    bool unpackArchive(const fs::path& archiveFile, const fs::path& outDir, std::string& err,
                       ProgressCb progressCb) {
        std::ifstream in(archiveFile, std::ios::binary);
        if (!in) { err = tr("无法打开归档文件", "Cannot open archive file"); return false; }

        in.seekg(0, std::ios::end);
        uint64_t archiveSize = (uint64_t)in.tellg();
        in.seekg(0, std::ios::beg);

        fs::create_directories(outDir);

        while (true) {
            uint8_t type;
            in.read((char*)&type, 1);
            if (in.eof() || in.gcount() != 1) break;

            uint32_t nameLen;
            in.read((char*)&nameLen, 4);
            if (in.gcount() != 4) break;

            std::string name(nameLen, '\0');
            in.read(&name[0], nameLen);

            uint64_t size;
            in.read((char*)&size, 8);
            if (in.gcount() != 8) break;

            fs::path dest = outDir / name;

            if (type == 1) {
                fs::create_directories(dest);
            } else if (type == 0) {
                if (dest.has_parent_path()) fs::create_directories(dest.parent_path());
                std::ofstream out(dest, std::ios::binary);
                if (!out) { err = tr("无法写入文件: ", "Cannot write file: ") + dest.string(); return false; }

                uint64_t remain = size;
                std::vector<char> buf(64 * 1024);
                while (remain > 0) {
                    size_t toRead = (size_t)std::min<uint64_t>(remain, buf.size());
                    in.read(buf.data(), (std::streamsize)toRead);
                    std::streamsize n = in.gcount();
                    if (n <= 0) break;
                    out.write(buf.data(), n);
                    remain -= (uint64_t)n;

                    // 解包进度（按整个归档文件的读取位置计算）
                    if (progressCb) {
                        std::streampos pos = in.tellg();
                        if (pos != std::streampos(-1))
                            progressCb(ProgressPhase::Unpack, (uint64_t)pos, archiveSize);
                    }
                }
            }
        }
        return true;
    }

    // ---------------- 写后校验 ----------------
    // 把 dst 解密回内存并与 src 逐字节比对。仅在 --verify 时启用，
    // 代价是额外一次完整读盘 + 解密（约为加密耗时的一倍）。
    static bool verifyOutput(const fs::path& src, const fs::path& dst,
                             const std::string& password, std::string& err) {
        HeaderInfo h;
        DecError e = readHeader(dst, password, h);
        if (e != DecError::Ok) {
            err = tr("重新读取产物头部失败: ", "Cannot re-read the output header: ");
            err += decErrorText(e);
            return false;
        }

        Bytes bn;
        if (!base64Decode(h.json.getString("body_nonce"), bn) || bn.size() != 12) {
            err = tr("产物头部缺少有效的 body_nonce", "The output header has no valid body_nonce");
            return false;
        }

        std::ifstream in(dst, std::ios::binary);
        std::ifstream s(src, std::ios::binary);
        if (!in || !s) {
            err = tr("无法打开文件进行比对", "Cannot open files for comparison");
            return false;
        }

        in.seekg(0, std::ios::end);
        uint64_t fileSize = (uint64_t)in.tellg();
        if (fileSize < h.bodyOffset + kMacLen) {
            err = tr("产物长度不足", "The output is truncated");
            return false;
        }
        uint64_t cipherLen = fileSize - h.bodyOffset - kMacLen;
        in.seekg((std::streamoff)h.bodyOffset, std::ios::beg);

        Nonce12 bn12;
        std::memcpy(bn12.data(), bn.data(), 12);
        std::unique_ptr<StreamCipher> cc =
            makeCipher(h.cipher, bodyKey(h.key), bn12, 1);

        std::vector<char> b1(64 * 1024), b2(64 * 1024);
        uint64_t remain = cipherLen;
        while (remain > 0) {
            size_t want = (size_t)std::min<uint64_t>(remain, b1.size());
            in.read(b1.data(), (std::streamsize)want);
            std::streamsize got = in.gcount();
            if (got <= 0) break;
            s.read(b2.data(), got);
            std::streamsize got2 = s.gcount();
            if (got2 != got) {
                err = tr("源文件与产物长度不一致", "Source and output differ in length");
                return false;
            }
            cc->xorData((uint8_t*)b1.data(), (size_t)got);
            if (std::memcmp(b1.data(), b2.data(), (size_t)got) != 0) {
                err = tr("产物内容与源文件不一致（写入端可能出错）",
                         "Output content does not match the source (the write path is suspect)");
                return false;
            }
            remain -= (uint64_t)got;
        }

        char extra;
        if (s.read(&extra, 1).gcount() > 0) {
            err = tr("源文件比产物长，源文件在加密期间被修改",
                     "The source is longer than the output; it changed during encryption");
            return false;
        }
        return true;
    }

    // ---------------- 加密函数 ----------------
    bool encryptFile(const fs::path& src, const fs::path& dst,
                     const std::string& password, const std::string& remarks,
                     bool is_archive, std::string& err,
                     ProgressCb progressCb, bool verifyAfterWrite, CipherId cipher,
                     int compressLevel) {
        std::error_code ec;
        uintmax_t size = fs::file_size(src, ec);
        if (ec) { err = tr("无法读取源文件大小: ", "Cannot read source file size: ") + ec.message(); return false; }

        // 压缩到临时文件，再对压缩结果加密。
        //
        // 内存策略：按 kChunkSize 分块处理，每块独立压缩成一个 DEFLATE 流，
        // 各块之间不共享匹配窗口。峰值内存是「一块原始数据 + 一块压缩结果」，
        // 与文件大小无关——1 GB 文件也不会把内存撑爆。
        // 代价是跨块边界的重复串匹配不到，压缩率比整体压缩略低；
        // 对文本这类块内重复度高的数据，差异可以忽略。
        fs::path compTmp;
        bool useCompressed = false;
        if (compressLevel > 0) {
            compTmp = fs::temp_directory_path() / (std::string("decfz-") +
                      std::to_string((unsigned long long)DECF_GETPID()) + "-" +
                      std::to_string((unsigned long long)size) + ".bin");
            std::ofstream zf(compTmp, std::ios::binary);
            std::ifstream cf(src, std::ios::binary);
            if (!zf || !cf) {
                fs::remove(compTmp, ec);
                err = tr("无法打开源文件或创建临时文件", "Cannot open the source or create the temp file");
                return false;
            }

            const size_t kChunkSize = 4 * 1024 * 1024;   // 4 MB 一块
            std::vector<uint8_t> raw(kChunkSize);
            std::vector<uint8_t> comp;
            uint64_t rawTotal = 0, compTotal = 0;
            bool ok = true;

            for (;;) {
                cf.read((char*)raw.data(), (std::streamsize)kChunkSize);
                std::streamsize got = cf.gcount();
                if (got <= 0) break;
                rawTotal += (uint64_t)got;

                comp.clear();
                if (!deflateRaw(raw.data(), (size_t)got, comp, compressLevel)) { ok = false; break; }
                // 每块记录两个长度：原始长度、压缩长度。解压时据此精确读取，
                // 不需要「读多少算多少」的试探。
                uint8_t hdr[16];
                for (int i = 0; i < 8; i++) hdr[i] = (uint8_t)((uint64_t)got >> (i * 8));
                for (int i = 0; i < 8; i++) hdr[8 + i] = (uint8_t)(((uint64_t)comp.size()) >> (i * 8));
                zf.write((const char*)hdr, 16);
                zf.write((const char*)comp.data(), (std::streamsize)comp.size());
                compTotal += (uint64_t)comp.size() + 16;
            }

            zf.flush();
            if (!ok || !zf) {
                zf.close();
                fs::remove(compTmp, ec);
                err = tr("压缩失败", "Compression failed");
                return false;
            }
            zf.close();

            // 压缩收益太小就不值得用（多出的块头也算进去）
            if (compTotal + 8 < rawTotal) {
                useCompressed = true;
            } else {
                fs::remove(compTmp, ec);
                compTmp.clear();
            }
        }
        // 后续统一从「实际要加密的源」读取
        fs::path effSrc = useCompressed ? compTmp : src;
        uintmax_t effSize = useCompressed ? fs::file_size(compTmp, ec) : size;
        if (useCompressed && ec) {
            fs::remove(compTmp, ec);
            err = tr("无法读取压缩临时文件大小", "Cannot read the compressed temp file size");
            return false;
        }

        // 保证任何提前返回都能清掉压缩临时文件
        struct CompCleanup {
            const fs::path& p;
            bool active;
            ~CompCleanup() {
                if (active && !p.empty()) { std::error_code e2; fs::remove(p, e2); }
            }
        } compGuard{compTmp, useCompressed};

        Bytes  salt = randomBytes(kSaltLen);
        Nonce12 hNonce = randomNonce();
        Bytes  bNonce = randomBytes(12);
        Key32  key  = deriveKey(password, salt, kDefaultIterations);

        Json h = Json::object();
        h.set("format",        (long long)kFormatVersion);
        h.set("remarks",       remarks);
        h.set("source_ip",     publicIp());
        h.set("original_name", src.filename().string());
        h.set("original_size", (long long)size);
        if (useCompressed) {
            h.set("stored_size", (long long)effSize);
            h.set("compression", "deflate");
        }
        h.set("original_mtime", fileTimeIso(src));
        h.set("encrypted_at",  nowIso());
        h.set("modified_at",   nowIso());
        h.set("cipher",        cipherName(cipher));
        h.set("kdf",           "sha256-iter");
        h.set("body_nonce",    base64Encode(bNonce));
        h.set("check",         checkOf(key));
        if (is_archive) {
            h.set("is_archive", (long long)1);
        }

        std::string js = h.dump(2);
        Bytes plain(js.begin(), js.end());
        ChaCha20 hc(key, hNonce, 1);
        hc.xorData(plain.data(), plain.size());

        Bytes hblock;
        hblock.reserve(32 + plain.size());
        hblock.insert(hblock.end(), salt.begin(), salt.end());
        hblock.insert(hblock.end(), hNonce.begin(), hNonce.end());
        uint32_t it = kDefaultIterations;
        hblock.push_back((uint8_t)it);
        hblock.push_back((uint8_t)(it >> 8));
        hblock.push_back((uint8_t)(it >> 16));
        hblock.push_back((uint8_t)(it >> 24));
        hblock.insert(hblock.end(), plain.begin(), plain.end());

        fs::path tmp = dst;
        tmp += ".part";
        std::ofstream out(tmp, std::ios::binary);
        if (!out) { err = tr("无法创建输出文件", "Cannot create output file"); return false; }

        uint8_t flags = kFlagHeaderEncrypted;
        if (!password.empty()) flags |= kFlagHasPassword;
        if (useCompressed) flags |= kFlagCompressed;
        uint8_t pre[16];
        buildPre(pre, flags, (uint32_t)hblock.size(), cipher);

        out.write((const char*)pre, 16);
        out.write((const char*)hblock.data(), (std::streamsize)hblock.size());

        Key32 macKey = hmacKeyFromMaster(key);
        HmacSha256 hmac(macKey);
        hmac.update(pre, 16);
        hmac.update(hblock);

        Nonce12 bn;
        std::memcpy(bn.data(), bNonce.data(), 12);
        std::unique_ptr<StreamCipher> bc =
            makeCipher(cipher, bodyKey(key), bn, 1);

        std::ifstream in(effSrc, std::ios::binary);
        if (!in) { out.close(); fs::remove(tmp); err = tr("无法打开源文件", "Cannot open source file"); return false; }

        std::vector<char> buf(64 * 1024);
        uint64_t processed = 0;
        while (in) {
            in.read(buf.data(), (std::streamsize)buf.size());
            std::streamsize n = in.gcount();
            if (n <= 0) break;
            bc->xorData((uint8_t*)buf.data(), (size_t)n);
            out.write(buf.data(), n);
            hmac.update(buf.data(), (size_t)n);

            // 进度回调
            processed += n;
            if (progressCb) progressCb(ProgressPhase::Encrypt, processed, effSize);
        }

        Key32 mac = hmac.digest();
        out.write((const char*)mac.data(), kMacLen);

        out.flush();
        if (!out) { out.close(); fs::remove(tmp); err = tr("写入失败", "Write failed"); return false; }
        out.close();

        // 刷盘后再改名，避免出现「文件名就位、内容半截」的损坏文件
        if (!durableRename(tmp, dst, ec)) {
            fs::remove(tmp);
            err = tr("无法写入目标文件（刷盘失败）: ", "Cannot write target file (fsync failed): ") + ec.message();
            return false;
        }

        // 可选：写完立刻把产物读回来解一遍，与源文件逐字节比对。
        // 用来抓住那些「文件系统报告写入成功、实际内容却是错的」的情况
        // （典型如某些 FUSE / 网络挂载点在覆盖大文件时发生的页级数据混合）。
        if (verifyAfterWrite) {
            std::string verr;
            // 比对对象是「正文解密后应当得到的内容」：
            // 未压缩时就是源文件，压缩时则是压缩流临时文件。
            if (!verifyOutput(effSrc, dst, password, verr)) {
                // 产物不可信：删掉它，避免用户以为加密成功
                std::error_code rmec;
                fs::remove(dst, rmec);
                err = tr("校验失败，产物已丢弃: ", "Verification failed, output discarded: ") + verr;
                return false;
            }
        }
        return true;
                     }

                     DecError decryptBody(const fs::path& src, const HeaderInfo& h, const fs::path& dst,
                                          ProgressCb progressCb) {
                         std::string bnStr = h.json.getString("body_nonce");
                         Bytes bNonce;
                         if (!base64Decode(bnStr, bNonce) || bNonce.size() != 12) return DecError::BadHeader;

                         std::ifstream in(src, std::ios::binary);
                         if (!in) return DecError::IoError;

                         in.seekg(0, std::ios::end);
                         uint64_t fileSize = in.tellg();

                         bool hasMac = (h.version >= 2 && fileSize >= h.bodyOffset + kMacLen);
                         uint64_t cipherLen = fileSize - h.bodyOffset - (hasMac ? kMacLen : 0);

                         if (hasMac) {
                             in.seekg(0, std::ios::beg);
                             Key32 macKey = hmacKeyFromMaster(h.key);
                             HmacSha256 hmac(macKey);

                             uint8_t pre[16];
                             in.read((char*)pre, 16);
                             hmac.update(pre, 16);

                             Bytes hb(h.headerLen);
                             in.read((char*)hb.data(), h.headerLen);
                             hmac.update(hb);

                             std::vector<char> buf(64 * 1024);
                             uint64_t remain = cipherLen;
                             uint64_t verified = 0;
                             while (remain > 0) {
                                 size_t toRead = (size_t)std::min<uint64_t>(remain, buf.size());
                                 in.read(buf.data(), toRead);
                                 // 必须检查实际读到的字节数：文件被截断时 read 会短读，
                                 // 若仍按 toRead 更新 HMAC，就会把缓冲区里的残留
                                 // （未初始化内容）喂进摘要，既掩盖了截断错误，
                                 // 也让 MAC 校验结果失去意义。
                                 std::streamsize got = in.gcount();
                                 if (got <= 0) return DecError::IntegrityFailed;
                                 hmac.update(buf.data(), (size_t)got);
                                 remain -= (uint64_t)got;

                                 // 校验进度
                                 verified += (uint64_t)got;
                                 if (progressCb) progressCb(ProgressPhase::Verify, verified, cipherLen);
                             }

                             uint8_t expectedMac[32];
                             in.read((char*)expectedMac, kMacLen);
                             Key32 actualMac = hmac.digest();

                             if (std::memcmp(expectedMac, actualMac.data(), kMacLen) != 0) {
                                 return DecError::IntegrityFailed;
                             }
                         }

                         Nonce12 bn;
                         std::memcpy(bn.data(), bNonce.data(), 12);
                         std::unique_ptr<StreamCipher> cc =
                             makeCipher(h.cipher, bodyKey(h.key), bn, 1);

                         in.clear();
                         in.seekg((std::streamoff)h.bodyOffset, std::ios::beg);

                         fs::path tmp = dst;
                         tmp += ".part";
                         std::ofstream out(tmp, std::ios::binary);
                         if (!out) return DecError::IoError;

                         std::vector<char> buf(64 * 1024);
                         uint64_t remain = cipherLen;
                         uint64_t processed = 0;
                         while (remain > 0) {
                             size_t toRead = (size_t)std::min<uint64_t>(remain, buf.size());
                             in.read(buf.data(), toRead);
                             // 短读说明文件被截断，必须按实际读到的字节数处理，
                             // 否则会把缓冲区残留写进输出文件。
                             std::streamsize got = in.gcount();
                             if (got <= 0) break;
                             cc->xorData((uint8_t*)buf.data(), (size_t)got);
                             out.write(buf.data(), got);
                             remain -= (uint64_t)got;

                             // 进度回调
                             processed += (uint64_t)got;
                             if (progressCb) progressCb(ProgressPhase::Decrypt, processed, cipherLen);
                         }

                         out.flush();
                         if (!out) { out.close(); fs::remove(tmp); return DecError::IoError; }
                         out.close();

                         // 若正文是压缩过的，把解出的压缩流逐块解压到最终目标。
                         // 峰值内存只与单块大小有关，与文件大小无关。
                         if (h.compressed) {
                             // 上限取 original_size；缺失则给个宽松上限防炸弹
                             size_t limit = 0;
                             long long osz = h.json.getInt("original_size", -1);
                             if (osz > 0) limit = (size_t)osz + 1;

                             // tmp 已经是 dst+".part"，这里必须换个名字：
                             // 否则 o2 打开 p2 会把 tmp 截断，刚解出的压缩流
                             // 全部丢失（表现为解压读到 0 字节）。
                             fs::path p2 = dst;
                             p2 += ".plain.part";
                             std::ofstream o2(p2, std::ios::binary);
                             if (!o2) { fs::remove(tmp); return DecError::IoError; }

                             // 分块格式：每块 = 16 字节头(原始长度8 + 压缩长度8, LE)
                             // + 该块的 DEFLATE 流
                             bool ok = true;
                             uint64_t written = 0;
                             {
                                 std::ifstream zf(tmp, std::ios::binary);
                                 if (!zf) { o2.close(); fs::remove(tmp); fs::remove(p2); return DecError::IoError; }
                                 for (;;) {
                                     uint8_t hdr[16];
                                     zf.read((char*)hdr, 16);
                                     if (zf.gcount() != 16) break;   // 正常读完
                                     uint64_t rawLen = 0, compLen = 0;
                                     for (int i = 0; i < 8; i++) rawLen |= (uint64_t)hdr[i] << (i * 8);
                                     for (int i = 0; i < 8; i++) compLen |= (uint64_t)hdr[8 + i] << (i * 8);

                                     // 单块长度上限，防止被伪造的长度撑爆内存
                                     if (rawLen > (64u << 20) || compLen > (64u << 20)) { ok = false; break; }

                                     Bytes comp((size_t)compLen);
                                     if (compLen) {
                                         zf.read((char*)comp.data(), (std::streamsize)compLen);
                                         if ((uint64_t)zf.gcount() != compLen) { ok = false; break; }
                                     }

                                     Bytes raw;
                                     size_t chunkLimit = limit ? (limit - written) : 0;
                                     if (!inflateRaw(comp.data(), comp.size(), raw, chunkLimit)) { ok = false; break; }
                                     if (raw.size() != rawLen) { ok = false; break; }
                                     written += raw.size();
                                     o2.write((const char*)raw.data(), (std::streamsize)raw.size());
                                 }
                             }
                             fs::remove(tmp);
                             o2.flush();
                             if (!ok || !o2) {
                                 o2.close();
                                 fs::remove(p2);
                                 return DecError::BadHeader;
                             }
                             o2.close();

                             std::error_code e3;
                             if (!durableRename(p2, dst, e3)) {
                                 fs::remove(p2);
                                 return DecError::IoError;
                             }
                             return DecError::Ok;
                         }

                         std::error_code ec;
                         if (!durableRename(tmp, dst, ec)) {
                             fs::remove(tmp);
                             return DecError::IoError;
                         }
                         return DecError::Ok;
                                          }

                                          bool rewriteHeader(const fs::path& p, const HeaderInfo& h,
                                                             const Json& newHeader, std::string& err) {
                                              std::string js = newHeader.dump(2);
                                              Bytes plain(js.begin(), js.end());

                                              Nonce12 nonce = randomNonce();
                                              ChaCha20 cc(h.key, nonce, 1);
                                              cc.xorData(plain.data(), plain.size());

                                              Bytes hblock;
                                              hblock.reserve(32 + plain.size());
                                              hblock.insert(hblock.end(), h.salt.begin(), h.salt.end());
                                              hblock.insert(hblock.end(), nonce.begin(), nonce.end());
                                              uint32_t it = h.iterations;
                                              hblock.push_back((uint8_t)it);
                                              hblock.push_back((uint8_t)(it >> 8));
                                              hblock.push_back((uint8_t)(it >> 16));
                                              hblock.push_back((uint8_t)(it >> 24));
                                              hblock.insert(hblock.end(), plain.begin(), plain.end());

                                              std::ifstream in(p, std::ios::binary);
                                              if (!in) { err = tr("无法打开文件", "Cannot open file"); return false; }

                                              in.seekg(0, std::ios::end);
                                              uint64_t oldFileSize = in.tellg();
                                              uint64_t cipherLen = oldFileSize - h.bodyOffset - (h.version >= 2 ? kMacLen : 0);
                                              in.seekg((std::streamoff)h.bodyOffset, std::ios::beg);

                                              fs::path tmp = p;
                                              tmp += ".tmp";
                                              std::ofstream out(tmp, std::ios::binary);
                                              if (!out) { err = tr("无法创建临时文件", "Cannot create temporary file"); return false; }

                                              uint8_t flags = kFlagHeaderEncrypted;
                                              if (h.hasPassword) flags |= kFlagHasPassword;
                                              uint8_t pre[16];
                                              // 改头不改正文，算法必须沿用原文件里的记录
                                              buildPre(pre, flags, (uint32_t)hblock.size(), h.cipher);

                                              out.write((const char*)pre, 16);
                                              out.write((const char*)hblock.data(), (std::streamsize)hblock.size());

                                              Key32 macKey = hmacKeyFromMaster(h.key);
                                              HmacSha256 hmac(macKey);
                                              hmac.update(pre, 16);
                                              hmac.update(hblock);

                                              std::vector<char> buf(64 * 1024);
                                              uint64_t remain = cipherLen;
                                              while (remain > 0) {
                                                  size_t toRead = (size_t)std::min<uint64_t>(remain, buf.size());
                                                  in.read(buf.data(), toRead);
                                                  // 短读要按实际字节数处理，否则写出的正文
                                                  // 会多出缓冲区残留，重算的 MAC 也就对不上了。
                                                  std::streamsize got = in.gcount();
                                                  if (got <= 0) break;
                                                  out.write(buf.data(), got);
                                                  hmac.update(buf.data(), (size_t)got);
                                                  remain -= (uint64_t)got;
                                              }

                                              Key32 mac = hmac.digest();
                                              out.write((const char*)mac.data(), kMacLen);

                                              out.flush();
                                              bool ok = (bool)out;
                                              out.close();
                                              in.close();

                                              if (!ok) { fs::remove(tmp); err = tr("写入失败", "Write failed"); return false; }

                                              std::error_code ec;
                                              if (!durableRename(tmp, p, ec)) {
                                                  fs::remove(tmp);
                                                  err = tr("无法替换原文件（刷盘失败）", "Cannot replace original file (fsync failed)");
                                                  return false;
                                              }
                                              return true;
                                                             }

} // namespace dec
