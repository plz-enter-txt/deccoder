#!/usr/bin/env bash
# ===================================================================
#  deccoder — Linux / macOS 安装脚本
#
#  用法：
#    ./install.sh              # 从源码编译并装到 ~/.local/bin（无需 root）
#    ./install.sh --system     # 装到 /usr/local/bin（需要 sudo）
#    ./install.sh --uninstall  # 卸载
#
#  也可以直接远程执行：
#    curl -fsSL https://raw.githubusercontent.com/plz-enter-txt/deccoder/main/install.sh | bash
# ===================================================================
set -euo pipefail

APP="deccoder"
MODE="user"

for arg in "$@"; do
    case "$arg" in
        --system)    MODE="system" ;;
        --uninstall) MODE="uninstall" ;;
        -h|--help)
            # 打印文件开头的注释块，去掉前导 "# "
            awk 'NR>1 && /^#/ { sub(/^# ?/, ""); print; next } NR>1 && !/^#/ { exit }' "$0"
            exit 0 ;;
        *) echo "未知参数: $arg（用 --help 查看用法）" >&2; exit 1 ;;
    esac
done

# 判断脚本是从本地仓库运行还是通过 curl | bash 运行
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo "")"
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/CMakeLists.txt" ]; then
    SRC_DIR="$SCRIPT_DIR"
    NEED_CLONE=0
else
    NEED_CLONE=1
fi

if [ "$MODE" = "system" ]; then
    BIN_DIR="/usr/local/bin"
    SUDO="sudo"
else
    BIN_DIR="$HOME/.local/bin"
    SUDO=""
fi
TARGET="$BIN_DIR/$APP"

# ---------------------------------------------------------------- 卸载 ----
if [ "$MODE" = "uninstall" ]; then
    # 只删本脚本安装过的那一个路径。
    # 早前的实现会遍历 /usr/bin 等所有候选位置并尝试 sudo 删除，
    # 那是错的：会连带删掉用户通过包管理器独立安装的同一程序。
    if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
        echo "删除 $TARGET"
        if [ -w "$(dirname "$TARGET")" ]; then
            rm -f "$TARGET"
        elif [ -n "$SUDO" ]; then
            $SUDO rm -f "$TARGET"
        else
            echo "错误：没有权限删除 $TARGET，请用 --system 或手动删除" >&2
            exit 1
        fi
        echo "已卸载 $TARGET。PATH 里的目录未改动。"
    else
        echo "没有在 $TARGET 找到已安装的 $APP"
        echo "（本脚本只卸载自己装的那一份；用包管理器装的请用 pacman -R 等命令移除）"
    fi
    exit 0
fi

# ------------------------------------------------------------ 依赖检查 ----
if ! command -v cmake >/dev/null 2>&1; then
    echo "错误：需要 cmake" >&2
    echo "  Arch:   sudo pacman -S cmake" >&2
    echo "  Debian: sudo apt install cmake build-essential" >&2
    echo "  Fedora: sudo dnf install cmake gcc-c++" >&2
    exit 1
fi

CXX="${CXX:-}"
if [ -z "$CXX" ]; then
    for c in g++ clang++; do
        if command -v "$c" >/dev/null 2>&1; then CXX="$c"; break; fi
    done
fi
if [ -z "$CXX" ]; then
    echo "错误：找不到 C++ 编译器（g++ 或 clang++）" >&2
    exit 1
fi

# ---------------------------------------------------------------- 源码 ----
TMPDIR_BUILD=""
cleanup() {
    if [ -n "$TMPDIR_BUILD" ] && [ -d "$TMPDIR_BUILD" ]; then
        rm -rf "$TMPDIR_BUILD"
    fi
}
trap cleanup EXIT

if [ "$NEED_CLONE" = "1" ]; then
    if ! command -v git >/dev/null 2>&1; then
        echo "错误：需要 git 来获取源码" >&2
        exit 1
    fi
    TMPDIR_BUILD="$(mktemp -d)"
    SRC_DIR="$TMPDIR_BUILD/deccoder"
    echo "获取源码…"
    git clone --depth 1 https://github.com/plz-enter-txt/deccoder.git "$SRC_DIR" >/dev/null 2>&1
fi

# ---------------------------------------------------------------- 构建 ----
echo "编译中（$CXX）…"
BUILD_DIR="$(mktemp -d)"
cmake -S "$SRC_DIR" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$BUILD_DIR" -j"$(nproc 2>/dev/null || echo 2)" >/dev/null

BUILT="$BUILD_DIR/$APP"
if [ ! -x "$BUILT" ]; then
    echo "错误：构建失败，没有产出可执行文件" >&2
    exit 1
fi

# ---------------------------------------------------------------- 安装 ----
mkdir -p "$BIN_DIR"
if [ -n "$SUDO" ]; then
    $SUDO install -Dm755 "$BUILT" "$TARGET"
else
    install -Dm755 "$BUILT" "$TARGET"
fi

# man page：装到用户目录时只能装到 ~/.local/share/man，
# 而 man 默认不一定读这个路径，所以只在系统级安装时装。
if [ -n "$SUDO" ] && [ -f "$SRC_DIR/deccoder.1" ]; then
    if command -v mandoc >/dev/null 2>&1; then
        mandoc -T lint "$SRC_DIR/deccoder.1" 2>/dev/null | gzip -9 > "$BUILD_DIR/deccoder.1.gz" \
            && $SUDO install -Dm644 "$BUILD_DIR/deccoder.1.gz" /usr/share/man/man1/deccoder.1.gz \
            && echo "已安装 man page: /usr/share/man/man1/deccoder.1.gz"
    else
        $SUDO install -Dm644 "$SRC_DIR/deccoder.1" /usr/share/man/man1/deccoder.1 \
            && echo "已安装 man page: /usr/share/man/man1/deccoder.1"
    fi
fi

rm -rf "$BUILD_DIR"

echo
echo "已安装到 $TARGET"
"$TARGET" -V

# ------------------------------------------------------------ PATH 提示 ----
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *)
        echo
        echo "注意：$BIN_DIR 不在 PATH 中。"
        SHELL_RC="$HOME/.bashrc"
        [ -n "${ZSH_VERSION:-}" ] && SHELL_RC="$HOME/.zshrc"
        case "${SHELL:-}" in *zsh) SHELL_RC="$HOME/.zshrc" ;; esac
        echo "请在你的 shell 配置（如 $SHELL_RC）里加入："
        echo "    export PATH=\"\$PATH:$BIN_DIR\""
        ;;
esac

echo
echo "用法：deccoder -h"
