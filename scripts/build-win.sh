#!/usr/bin/env bash
# 交叉编译 Windows 版 deccoder。
#
# 注意：不能用本机的 g++——它是 Linux 原生的编译器，
# 既找不到 Windows 的 -lws2_32，产出的也只会是 ELF 可执行文件而非 PE。
# 必须使用 mingw-w64 的交叉编译器。
#
# 依赖（Arch）：
#   sudo pacman -S mingw-w64-gcc
# 其他发行版：
#   Debian/Ubuntu: sudo apt install g++-mingw-w64-x86-64
#   Fedora:        sudo dnf install mingw64-gcc-c++
#
# 用法：
#   ./scripts/build-win.sh              # 输出到 ./deccoder.exe
#   ./scripts/build-win.sh out.exe      # 指定输出路径
set -euo pipefail

CXX="${CXX:-x86_64-w64-mingw32-g++}"
OUT="${1:-deccoder.exe}"

# 定位仓库根目录（本脚本位于 <root>/scripts/ 下）
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v "$CXX" >/dev/null 2>&1; then
    echo "错误：找不到 $CXX" >&2
    echo "请安装 mingw-w64 交叉编译工具链，例如：" >&2
    echo "  Arch:   sudo pacman -S mingw-w64-gcc" >&2
    echo "  Ubuntu: sudo apt install g++-mingw-w64-x86-64" >&2
    echo "也可以用 CXX=... 指定其他交叉编译器。" >&2
    exit 1
fi

case "$OUT" in
    /*) OUTABS="$OUT" ;;
    *)  OUTABS="$ROOT/$OUT" ;;
esac

echo "编译器: $($CXX --version | head -1)"
echo "输出:   $OUTABS"

# -static：把 libgcc/libstdc++ 一并静态链接，
# 否则目标机器缺少 libstdc++-6.dll / libgcc_s_seh-1.dll 时会启动失败。
"$CXX" -std=c++17 -O2 -Wall -Wextra \
    src/main.cpp src/crypto.cpp src/compress.cpp src/json.cpp src/decfile.cpp src/util.cpp \
    -o "$OUTABS" -lws2_32 -static

# 校验产物确实是 Windows PE，而不是误用原生编译器产出的 ELF
if ! head -c 2 "$OUTABS" | grep -q 'MZ'; then
    echo "错误：$OUTABS 不是有效的 Windows PE 文件" >&2
    exit 1
fi

echo "完成: $OUTABS ($(du -h "$OUTABS" | cut -f1))"
