// ===================== src/compress.h =====================
// 内置的 DEFLATE（RFC 1951）实现，用于加密前的可选压缩。
//
// 为什么是 raw DEFLATE 而不是自定义格式：
//   1. 有 RFC 与 zlib/gzip 可作对照，测试能用第三方实现交叉验证；
//   2. 浏览器端可以直接用已内置的 fflate 互通，不必再写第二套算法；
//   3. 万一需要手工抢救数据，用 zlib-flate / python zlib 就能解。
//
// 编码器只产出「固定 Huffman」块（BTYPE=01），实现简单、易验证；
// 解码器支持全部三种块（stored / 固定 / 动态），因为浏览器端 fflate
// 默认产出动态 Huffman 块，必须能解。
#pragma once
#include "crypto.h"
#include <cstddef>

namespace dec {

    // 压缩。level 1..9 只影响 LZ77 的搜索强度，不影响格式。
    // 返回 false 表示输入无法压缩或内部错误（out 内容无意义）。
    bool deflateRaw(const uint8_t* data, size_t len, Bytes& out, int level = 6);

    // 解压。maxOut > 0 时输出超过该值即判失败，用于防压缩炸弹。
    bool inflateRaw(const uint8_t* data, size_t len, Bytes& out, size_t maxOut = 0);

} // namespace dec
