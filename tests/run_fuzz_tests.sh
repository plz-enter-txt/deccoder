#!/usr/bin/env bash
# 安全与健壮性测试：畸形输入不得崩溃、不得产出垃圾数据、不得放大耗时。
#
# 覆盖：
#   1. 压缩层模糊测试（随机/篡改/截断/炸弹，ASan+UBSan）
#   2. 格式层模糊测试（头部极值/随机篡改/截断，ASan+UBSan）
#   3. KDF 轮数放大防护（伪造头部不得让读头变慢）
#
# 用法：tests/run_fuzz_tests.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SAN="-fsanitize=address,undefined"
CXX_SRC="src/crypto.cpp src/compress.cpp src/json.cpp src/decfile.cpp src/util.cpp"

echo "== 1. 压缩层模糊测试"
g++ -std=c++17 -O1 -g $SAN -I"$ROOT/src" \
    "$ROOT/tests/fuzz_compress.cpp" "$ROOT/src/compress.cpp" "$ROOT/src/crypto.cpp" \
    -o "$WORK/fuzz_compress"
"$WORK/fuzz_compress"

echo
echo "== 2. 格式层模糊测试"
# 先造一个合法样本
cmake -S "$ROOT" -B "$WORK/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$WORK/build" -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
mkdir -p "$WORK/data"
python3 -c "
import sys
with open('$WORK/data/sample.txt','w') as f:
    for i in range(3000): f.write('sample line %d for fuzzing\n' % i)
"
"$WORK/build/deccoder" -E "$WORK/data/sample.txt" "" n -f >/dev/null

g++ -std=c++17 -O1 -g $SAN -I"$ROOT/src" \
    "$ROOT/tests/fuzz_decfile.cpp" $CXX_SRC \
    -o "$WORK/fuzz_decfile"
"$WORK/fuzz_decfile" "$WORK/data/sample.txt.dec"

echo
echo "== 3. KDF 轮数放大防护"
g++ -std=c++17 -O2 -I"$ROOT/src" \
    "$ROOT/tests/measure_kdf.cpp" $CXX_SRC \
    -o "$WORK/measure"
# 造一个 iterations=5000000 的伪造头部
python3 - "$WORK/data/sample.txt.dec" "$WORK/data/evil.dec" <<'PY'
import struct, sys
b = bytearray(open(sys.argv[1], 'rb').read())
hl = struct.unpack('<I', b[8:12])[0]
off = 16 + 28
b[off:off+4] = struct.pack('<I', 5000000)
open(sys.argv[2], 'wb').write(bytes(b))
PY
"$WORK/measure" "$WORK/data/sample.txt.dec"
"$WORK/measure" "$WORK/data/evil.dec"

echo
echo "全部通过"
