#!/bin/sh
# win32-syntax-check.sh — _WIN32 形态语法检查（Linux 本机桩头）。
#
# 本脚本只验语法/类型：gcc -fsyntax-only
# -D_WIN32 -DCCS_WIN32STUB -DCCS_SELFTEST_BUILD -Werror 配最小
# Win32 桩头（tests/win32stub/）。它不链接、不运行、绝不代表
# MinGW 编译验证通过，也绝不代表 Windows 真机验证通过。桩头用
# Linux 系统头冒充 MinGW 环境：通过可能只是桩头比真实 MinGW
# 宽松（如 glibc 才有的符号被当成可用），失败也可能只是桩头
# 缺口。真实 MinGW 编译与 Windows 真机运行均未验证（deep9
# P0-1 最大残余）；在此之前任何“Windows 构建通过”的说法都是
# 错的。本脚本只是目前唯一的 Windows 门禁，不要删掉它，也
# 不要把它当成构建验证。
#
# 覆盖范围（deep9 P2-44 扩围）：文件表不再手写，而是从 Makefile
# 解析 SRC 字面量 + M1_TEST_SRC 全量（当前 45 + 63 = 108 个唯一
#.c 文件），逐个以 -Werror 跑桩头语法检查。口径澄清：
# - CI windows job 在 MSYS2/MinGW 下 MINGW=1，M1_TEST_SRC 被
# Makefile 条件排除，实际编译 SRC 的 45 个文件；
# - Linux/APE 构建 MINGW 为空，编译全部（当前 108 个）文件。
# deep8 提交 5ba3a34 的“45/45 PASS”只覆盖 SRC 字面量 45 个，
# 未覆盖 M1_TEST_SRC 的 62 个，且树内无复核脚本/日志留存——
# 该口径自 deep9 起更正为本脚本的全量文件复核（超集，
# 同时覆盖 windows job 的 45 与 Linux 构建的全部文件）。deep9 全量
# 复核为 105/107：FAIL 为 src/vendor/linux/checks.c（桩头缺口，
# 见下）与 tests/selftest_fix20261209j_win.c:53（struct stat
# include 缺失，疑似真实 MinGW 同样报错，deep9 已修）。
#
# INFO 集为空（run #20 起）：checks.c 曾因宿主 gcc 预定义宏 unix
# 与局部变量 unix 冲突被 INFO 豁免，结果变量 near 被真实
# windows.h 对象式宏展开的错误漏到 CI 才爆。现编译加 -Uunix
# （真实 MinGW 不预定义 unix），checks.c 回到 GATED；桩头
# windows.h 同步复刻 near/far/min/max 等宏污染。全部文件
# GATED：任一 FAIL 脚本 exit 1。新增.c 文件只要进
# Makefile 的 SRC/M1_TEST_SRC 即自动进门禁，无须改本脚本；
# 若新文件因桩头缺口过不了，先补桩头，确属桩头问题才可加 INFO
# 并在此注明原因。
#
# 用法：sh tests/win32-syntax-check.sh（仓库根目录执行）；
# 或 make win32-syntax-check。
set -eu
cd "$(dirname "$0")/.."

CC="${CC:-gcc}"
INCLUDES="-Itests/win32stub -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd"

# 从 Makefile 解析 SRC + M1_TEST_SRC（唯一事实源，防文件表漂移）。
FILES=$(awk '
/^M1_TEST_SRC =/ { flag=1 }
/^SRC =/ { flag=1 }
flag {
  for (i=1; i<=NF; i++) if ($i ~ /\.c$/) print $i
  if ($0 !~ /\\$/) flag=0
}' Makefile | sort -u)
SRC_N=$(awk '/^SRC =/ {flag=1} flag {for(i=1;i<=NF;i++) if($i ~ /\.c$/) n++; if($0 !~ /\\$/) flag=0} END {print n+0}' Makefile)
M1_N=$(awk '/^M1_TEST_SRC =/ {flag=1} flag {for(i=1;i<=NF;i++) if($i ~ /\.c$/) n++; if($0 !~ /\\$/) flag=0} END {print n+0}' Makefile)
TOTAL_N=$(echo "$FILES" | grep -c '\.c$')
echo "win32-syntax-check: Makefile SRC=$SRC_N M1_TEST_SRC=$M1_N unique=$TOTAL_N"

INFO=""  # run #20 教训：checks.c 曾因 unix 宏被 INFO 豁免，near 宏污染漏到 CI；现 -Uunix 后全门禁

# 回归（CI run #19）：手工重声明 CRT 函数缺 dllimport 会被真实
# MinGW -Werror=attributes 拦下（forensics.c _ftelli64）。src 内
# 下列 CRT 函数的声明行只允许出现在 #ifdef CCS_WIN32STUB 块内
# （桩头补声明）；真实构建一律靠 MinGW 头文件。
CRT_DECL_RE='^[[:space:]]*(extern[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*[[:space:]*]+)+_(fseeki64|ftelli64|stat64|stati64|wstat64|lseeki64|filelengthi64|open|close|read|write|lseek|access|unlink|mkdir|rmdir|getcwd|chdir|stricmp|strnicmp|strdup|fileno|isatty|setmode|commit|getpid|pipe|dup|dup2|popen|pclose|tzset|mkgmtime|gmtime64|localtime64|time64|chsize|chmod|utime|findfirst|findnext)[[:space:]]*\('
export CRT_DECL_RE
crt_bad=$(for f in $(find src -name '*.c' -o -name '*.h' | sort); do
awk -v file="$f" '
  BEGIN { re = ENVIRON["CRT_DECL_RE"] }
  /^#[[:space:]]*ifdef[[:space:]]+CCS_WIN32STUB/ { stub=1; next }
  stub && /^#[[:space:]]*endif/ { stub=0; next }
  !stub && $0 ~ re { print file ":" FNR ": " $0 }
' "$f"
done)
if [ -n "$crt_bad" ]; then
echo "FAIL manual CRT redeclaration outside CCS_WIN32STUB (CI run #19 regression):"
echo "$crt_bad"
exit 1
fi
echo "win32-syntax-check: manual CRT redeclaration gate PASS"

# 回归（CI run #20）：near/far 是 windows.h 对象式空宏，作标识符
# 在真实 MinGW 必炸（checks.c 两处 near）。桩头已复刻宏、含
# windows.h 的文件会被编译门禁抓；此 grep 门禁覆盖暂未 include
# windows.h 的文件，防将来 include 后爆。字符串/注释中的 near
# （forensics 词表）放行：只拦无引号且非注释行的命中。
near_bad=$(grep -rnwE 'near|far' src --include='*.c' --include='*.h' | grep -v '"' | grep -vE ':[[:space:]]*(\*|//|/\*)' || true)
if [ -n "$near_bad" ]; then
echo "FAIL near/far identifier (windows.h macro, CI run #20 regression):"
echo "$near_bad"
exit 1
fi
echo "win32-syntax-check: near/far identifier gate PASS"

# 回归（CI run #21，本地真 MinGW 复现）：PE/MinGW 弱定义跨 TU
# 引用链接不上（ccs_walk 系列/ccs_pkg_installed undefined）。
# src 内禁止裸 __attribute__((weak))，一律 CCS_WEAK（util.h：
# 真实 Windows 强符号、其余 weak）。util.h 本身定义处放行。
weak_bad=$(grep -rn '__attribute__((weak))' src --include='*.c' --include='*.h' | grep -v '^src/util.h:' || true)
if [ -n "$weak_bad" ]; then
echo "FAIL raw weak attribute outside util.h (CI run #21 regression, use CCS_WEAK):"
echo "$weak_bad"
exit 1
fi
echo "win32-syntax-check: raw weak attribute gate PASS"

# 回归（CI run #28/#30，探针 annotation 钉死）：CI MINGW64 链
# msvcrt.dll，其 fopen 不认 C11 'x'/'e' 模式字符、恒 EINVAL；
# Wine msvcrt 支持，故本地 Wine 自检测不出。manifest 摘要经
# ccs_fopen_nofollow("wbx") 打开失败→追加整体失败→34 FAIL。
# src/tests 内禁止 fopen/fdopen 模式串含 x/e，独占创建一律
# open(O_EXCL|_O_BINARY)+fdopen("wb")。注释行放行。
mode_bad=$(grep -rnE '(fopen|fdopen)\([^)]*"[rwa][a-z+]*[xe][a-z+]*"' src tests --include='*.c' --include='*.h' | grep -vE ':[[:space:]]*(\*|//|/\*)' || true)
if [ -n "$mode_bad" ]; then
echo "FAIL fopen mode x/e (msvcrt EINVAL, CI run #30 regression, use open O_EXCL+fdopen):"
echo "$mode_bad"
exit 1
fi
echo "win32-syntax-check: fopen mode x/e gate PASS"

fail=0
gated_total=0
gated_pass=0
info_total=0
# shellcheck disable=SC2086
for f in $FILES; do
case " $INFO " in
*" $f "*)
info_total=$((info_total + 1))
if $CC -fsyntax-only -Uunix -D_WIN32 -DCCS_WIN32STUB -DCCS_SELFTEST_BUILD -Wall -Wextra -Wpedantic -Werror $INCLUDES "$f" > /dev/null 2>&1; then
echo "PASS $f (informational)"
else
echo "FAIL $f (informational; known stub gap, see script header)"
fi
;;
*)
gated_total=$((gated_total + 1))
if $CC -fsyntax-only -Uunix -D_WIN32 -DCCS_WIN32STUB -DCCS_SELFTEST_BUILD -Wall -Wextra -Wpedantic -Werror $INCLUDES "$f" 2>&1; then
echo "PASS $f"
gated_pass=$((gated_pass + 1))
else
echo "FAIL $f"
fail=1
fi
;;
esac
done
# 第二遍（2026-12-12m，CI run #1 教训）：-fsyntax-only 不报
# -Wunused-function，真实 MinGW -Werror 构建在 txn.c 三个
# Windows 未用 static 函数上停住。对 SRC 文件（windows job 实际
# 编译集）加 -c -O2 -Werror 真编译一遍（桩头、只编不链），
# 抓 unused 类；INFO 文件除外。仍非 MinGW/真机验证。
SRC_FILES=$(awk '/^SRC =/ {flag=1} flag {for(i=1;i<=NF;i++) if($i ~ /\.c$/) print $i; if($0 !~ /\\$/) flag=0}' Makefile | sort -u)
obj_total=0
obj_pass=0
for f in $SRC_FILES; do
case " $INFO " in
*" $f "*) continue ;;
esac
obj_total=$((obj_total + 1))
if $CC -c -O2 -Uunix -D_WIN32 -DCCS_WIN32STUB -DCCS_SELFTEST_BUILD -Wall -Wextra -Wpedantic -Werror $INCLUDES "$f" -o /tmp/ccs-win32stub-check.o 2>&1; then
obj_pass=$((obj_pass + 1))
else
echo "FAIL $f (object compile pass)"
fail=1
fi
done
echo "win32-syntax-check: object-compile $obj_pass/$obj_total PASS (SRC set, stub headers)"
echo "win32-syntax-check: gated $gated_pass/$gated_total PASS, informational $info_total file(s) reported only"
echo "win32-syntax-check: NOTE stub syntax check only; NOT a MinGW build, NOT Windows runtime verification (deep9 P0-1)"
if [ "$fail" -ne 0 ]; then
echo "win32-syntax-check: FAILED (gated file failed)"
exit 1
fi
echo "win32-syntax-check: OK (all gated files passed)"
