#!/usr/bin/env bash
# DEFLATE 三向交叉验证：
#   1. C++ 内置实现自洽
#   2. C++ 压缩 -> Python zlib 解（证明写的是合法 DEFLATE）
#   3. Python zlib 压缩 -> C++ 解（证明能读动态 Huffman 块）
#
# 用法：tests/run_deflate_tests.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== 构建测试程序"
g++ -std=c++17 -O2 -I"$ROOT/src" \
    "$ROOT/tests/deflate_test.cpp" \
    "$ROOT/src/compress.cpp" \
    "$ROOT/src/crypto.cpp" \
    -o "$WORK/deflate_test"

echo "== 阶段一：自洽 + 生成对照数据"
"$WORK/deflate_test" "$WORK"

echo "== 阶段二：与 zlib 交叉验证"
python3 "$ROOT/tests/deflate_cross.py" "$WORK"

echo "== 阶段三：反向（C++ 解 zlib 动态块）"
"$WORK/deflate_test" "$WORK" | grep -E "解 zlib|全部通过|有失败"
