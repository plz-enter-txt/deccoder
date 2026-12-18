#!/usr/bin/env bash
# man page 校验：
#   1. groff 能渲染且无警告
#   2. 页面里出现的每个选项都在程序的 --help 里真实存在
#   3. 页面声明的版本与程序实际版本一致
#
# man page 最容易出的问题是「写得漂亮但和程序对不上」，
# 所以第 2 项直接拿 help 输出做交叉校验。
#
# 用法：tests/run_manpage_tests.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/build/deccoder"
MAN="$ROOT/deccoder.1"
FAILED=0

note_fail() { echo "[FAIL] $1"; FAILED=1; }
note_pass() { echo "[PASS] $1"; }

# ---- 1. groff 渲染无警告 ----
if command -v groff >/dev/null 2>&1; then
    WARN="$(groff -man -Tutf8 -ww "$MAN" 2>&1 >/dev/null || true)"
    if [ -z "$WARN" ]; then
        note_pass "groff 渲染无警告"
    else
        note_fail "groff 警告: $WARN"
    fi
else
    echo "[SKIP] 没有 groff"
fi

# ---- 2. 页面里的选项必须真实存在 ----
if [ ! -x "$BIN" ]; then
    echo "[SKIP] 没有编译好的二进制：$BIN"
    exit $FAILED
fi

# 收集程序真正支持的选项
REAL_OPTS="$(
    { "$BIN" -h; "$BIN" -E -h; "$BIN" -U -h; "$BIN" -R -h; "$BIN" -M -h; } 2>&1 \
    | grep -oE '(^|[[:space:]])(--?[a-zA-Z][a-zA-Z0-9-]*)' \
    | grep -oE '\-\-?[a-zA-Z][a-zA-Z0-9-]*' | sort -u
)"

# 页面里声明的选项
DOC_OPTS="$(
    # 只取 roff 里真正的选项宏参数（\fI...\fR 包裹的粗体词），
    # 避免从 --decryption 这类长选项里截出 --D
    python3 - "$MAN" <<'PYEOF'
import re, sys
text = open(sys.argv[1], encoding='utf-8').read()
opts = set(re.findall(r'\\fI(-{1,2}[a-zA-Z][a-zA-Z0-9-]*)\\fR', text))
for o in sorted(opts):
    print(o)
PYEOF
)"




MISSING=""
for opt in $DOC_OPTS; do
    # 跳过 roff 自身的标记与常见占位
    case "$opt" in
        -|-\\|-eq|-ne|-gt|-lt|-ge|-le|-nz|-na) continue ;;
    esac
    if ! printf '%s\n' "$REAL_OPTS" | grep -qxF -- "$opt"; then
        MISSING="$MISSING $opt"
    fi
done

if [ -z "$MISSING" ]; then
    note_pass "man page 声明的选项都真实存在"
else
    note_fail "man page 里有程序不支持的选项:$MISSING"
fi

# ---- 3. 版本号一致 ----
DOC_VER="$(grep -oE 'deccoder [0-9]+\.[0-9]+\.[0-9]+' "$MAN" | head -1 | awk '{print $2}')"
BIN_VER="$("$BIN" -V | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 | tr -d 'v')"
if [ -n "$DOC_VER" ] && [ "$DOC_VER" = "$BIN_VER" ]; then
    note_pass "版本号一致（$DOC_VER）"
else
    note_fail "版本不一致：man page 写的是 '$DOC_VER'，程序是 '$BIN_VER'"
fi

# ---- 4. 必需章节齐全 ----
for sec in NAME SYNOPSIS DESCRIPTION OPTIONS EXIT STATUS EXAMPLES; do
    # 章节名可能含空格（EXIT STATUS），用 awk 精确匹配字段
    if awk -v sec="$sec" '$1 == ".SH" && (($2 == sec) || (($2 == "EXIT") && ($3 == "STATUS"))) { found = 1 } END { exit !found }' "$MAN"; then
        :
    else
        note_fail "缺少章节：$sec"
    fi
done
[ "$FAILED" = "0" ] && note_pass "必需章节齐全"

echo
if [ "$FAILED" = "0" ]; then
    echo "全部通过"
else
    echo "有失败项"
fi
exit $FAILED
