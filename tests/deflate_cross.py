#!/usr/bin/env python3
"""DEFLATE 交叉验证：用 Python 标准库 zlib（经 RFC 1950/1951）对照 C++ 内置实现。

用法：
    python3 tests/deflate_cross.py <workdir>

阶段一（需先跑 C++ 侧生成 ours_*.raw）：
    用 zlib 解压 C++ 产出的流，与 orig_*.bin 比对 —— 证明 C++ 写的是合法 DEFLATE。
阶段二：
    用 zlib 压缩同一批数据产出 zlib_*.raw，供 C++ 侧 inflateRaw 解压。
"""
import sys
import os
import zlib

work = sys.argv[1] if len(sys.argv) > 1 else '.'
fails = 0


def check(ok, msg):
    global fails
    print(f"[{'PASS' if ok else 'FAIL'}] {msg}")
    if not ok:
        fails += 1


for kind in range(5):
    ours = os.path.join(work, f'ours_{kind}.raw')
    orig = os.path.join(work, f'orig_{kind}.bin')
    if not (os.path.exists(ours) and os.path.exists(orig)):
        print(f'[SKIP] kind={kind} 缺文件')
        continue

    raw = open(ours, 'rb').read()
    expect = open(orig, 'rb').read()

    # wbits=-15 表示 raw DEFLATE（无 zlib 头与 adler32）
    try:
        got = zlib.decompress(raw, -15)
        ok = got == expect
        check(ok, f'zlib 解我方压缩 (kind={kind}): {len(raw)} -> {len(got)} '
                  f'{"一致" if ok else "不一致"}')
    except Exception as e:
        check(False, f'zlib 解我方压缩 (kind={kind}) 抛异常: {e}')

    # 生成 zlib 压缩的流给 C++ 侧解（动态 Huffman 块）
    comp = zlib.compress(expect, 9)
    # 转成 raw：跳过 2 字节 zlib 头与 4 字节 adler32
    raw_stream = comp[2:-4]
    open(os.path.join(work, f'zlib_{kind}.raw'), 'wb').write(raw_stream)
    print(f'      已写 zlib_{kind}.raw ({len(raw_stream)} 字节，动态 Huffman)')

print()
print('全部通过' if fails == 0 else f'有 {fails} 项失败')
sys.exit(1 if fails else 0)
