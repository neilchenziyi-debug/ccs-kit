#!/bin/sh
# CLI 冒烟（二进制级，selftest 之外的退出码/参数契约）。用法：tests/cli-smoke.sh ./ccs-audit
# 在临时目录里运行，不改系统（fix 只用 --dry-run 或必然被拒绝的形态）。
umask 022 # hermetic: 输出目录信任校验与宿主 umask 解耦
BIN=$(cd "$(dirname "${1:-./ccs-audit}")" && pwd)/$(basename "${1:-./ccs-audit}")
T=$(mktemp -d) && cd "$T" || exit 1
# finally 式清理（复审新发现 3 之 5）：唯一临时目录 + trap，脚本中途
# 失败或被信号中断也会删掉 $T，不留 /tmp 残留；末尾仍显式 rm -rf 一次。
# 注意：INT/TERM 的 trap 须带 exit（否则 dash 只在等前台子命令结束后
# 才跑 trap，且跑完会继续执行脚本，不会停下）。
trap 'rm -rf "$T"' EXIT
trap 'rm -rf "$T"; exit 130' INT
trap 'rm -rf "$T"; exit 143' TERM
fail=0
FAILS=""
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; FAILS="$FAILS; $1"; }
# Windows（MSYS2/MinGW/Cygwin）上 root_lock/sysctl 等 Linux 检查项被
# 显式 --only 时合成 FAIL「本平台不适用」（main.c 口径，故意为之），
# scan 退出 2（run #31）；Linux 非 root 读不了 /etc/shadow 时 root_lock
# 报 WARN、scan 退出 3（run #35 sanitizers 冒烟真因：期望写死 0，
# runner 非 root 恒 rc=3，与 ASan 无关）；root 未锁定则 FAIL 退出 2、
# 已锁定 PASS 退出 0。本用例测的是参数解析/profile 解析而非宿主
# root 状态，故不断言写死 rc，改断言 JSON 含 root_lock 条目且 rc 与
# 条目 sev 的映射一致（FAIL→2、WARN/MANUAL→3、其余→0，main.c
# cmd_scan 口径）。--opt=value 解析失败 rc=2 但 stdout 无 JSON，
# 仍被条目断言抓住，不掩盖。CCS_SMOKE_WINDOWS=1 供 Wine 复现时
# 手动声明（uname 仍报 Linux）。
case "$(uname -s 2>/dev/null)" in
    MINGW*|MSYS*|CYGWIN*) SMOKE_WINDOWS=1 ;;
    *) SMOKE_WINDOWS=0 ;;
esac
[ "${CCS_SMOKE_WINDOWS:-}" = 1 ] && SMOKE_WINDOWS=1
expect_root_lock_scan() { # 名称 scan参数...（不含 --json/--quiet）
    name=$1; shift
    out=$("$BIN" "$@" --json --quiet 2>/dev/null </dev/null); rc=$?
    if command -v python3 >/dev/null 2>&1; then
        if printf '%s' "$out" | CCS_SMOKE_RC="$rc" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
sevs = [x["sev"] for x in d if x.get("id") == "root_lock"]
assert sevs, "JSON 无 root_lock 条目"
want = 2 if "FAIL" in sevs else 3 if {"WARN", "MANUAL"} & set(sevs) else 0
assert int(os.environ["CCS_SMOKE_RC"]) == want, (sevs, want)
' 2>/dev/null; then
            ok "$name (rc=$rc)"
        else
            bad "$name (rc=$rc, 期望 JSON 含 root_lock 且 rc 与 sev 映射一致)"
        fi
    elif { [ "$rc" = 0 ] || [ "$rc" = 2 ] || [ "$rc" = 3 ]; } \
        && printf '%s' "$out" | grep -q '"id": "root_lock"'; then
        ok "$name (rc=$rc)"
    else
        bad "$name (rc=$rc, 期望 0/2/3 且 JSON 含 root_lock)"
    fi
}
expect_rc() { # 名称 期望rc 命令...
    name=$1; want=$2; shift 2
    "$@" >/dev/null 2>&1 </dev/null; rc=$?
    [ "$rc" = "$want" ] && ok "$name (rc=$rc)" || bad "$name (rc=$rc, 期望 $want)"
}
expect_rc "未知子命令"              2 "$BIN" bogus
expect_rc "--version"               0 "$BIN" --version
expect_rc "--only 不存在的 id"      1 "$BIN" scan --only nosuch_check_id
expect_rc "--skip 不存在的 id"      1 "$BIN" scan --skip nosuch_check_id
expect_rc "配置文件不存在"          1 "$BIN" scan --config /nonexistent/x.conf
expect_rc "undo 备份目录不存在"     1 "$BIN" undo /nonexistent/backup
expect_rc "list-checks 非法平台"    2 "$BIN" list-checks --platform nosuch
expect_rc "非 TTY 无标志拒绝修复"   1 "$BIN" fix
# --json：stdout 必须是单个纯净 JSON 文档（诊断信息只走 stderr）
"$BIN" scan --json --quiet >out.json 2>/dev/null </dev/null
if command -v python3 >/dev/null 2>&1; then
    python3 -c "import json,sys; d=json.load(open('out.json')); assert isinstance(d,list) and all(set(x)=={'id','sev','msg'} for x in d)" \
        && ok "--json 为 [{id,sev,msg}] 纯净数组" || bad "--json 契约"
fi

# ---- deep11 分片 B：CLI 语义与输出 ----
expect_rc "空 --only 不变全量"      2 "$BIN" scan --only ""
expect_rc "逗号 --only"             2 "$BIN" scan --only ","
expect_rc "空格 --only"             2 "$BIN" scan --only " "
expect_rc "重复空 --only"           2 "$BIN" scan --only root_lock --only ","
expect_rc "空 --profile"            2 "$BIN" scan --profile ""
expect_rc "空 --custom-checks"      2 "$BIN" scan --custom-checks ""
expect_rc "未知选项"                2 "$BIN" scan --bogus
expect_rc "值吞已知选项"            2 "$BIN" scan --config --json
expect_rc "缺值"                    2 "$BIN" scan --only
expect_root_lock_scan "--opt=value" scan --only=root_lock
expect_rc "scan -h"                 0 "$BIN" scan -h
expect_rc "--version 不吞 bogus"    2 "$BIN" scan --version --bogus
expect_rc "--version 带多余参数"    2 "$BIN" --version extra
expect_rc "undo 无参"               2 "$BIN" undo
expect_rc "undo 后 --bogus"         2 "$BIN" undo /tmp --bogus
expect_rc "ff -- -foo"              0 "$BIN" ff -- -foo
expect_rc "pack 无参用法错误"       2 "$BIN" pack
expect_rc "pack validate 忽略 -o"   2 "$BIN" pack x.conf --validate-only -o out.com
expect_rc "list-checks 坏 config"   1 "$BIN" list-checks --config /nonexistent/x.conf
expect_rc "list-checks all 坏 custom" 1 "$BIN" list-checks --platform all --custom-checks /nonexistent/c.txt
expect_rc "forensics 不适用选项"    2 "$BIN" forensics users --output x
expect_rc "forensics 多余参数"      2 "$BIN" forensics users extra
expect_rc "forensics limit 溢出"    2 "$BIN" forensics users --limit 99999999999999999999
expect_rc "guesser limit 0"         2 "$BIN" guesser --limit 0
expect_rc "recent 24abc"            2 "$BIN" recent 24abc
expect_rc "recent 0"                2 "$BIN" recent 0 .
expect_root_lock_scan "子目录显式 profile" scan --profile cp-debian --only root_lock
# 重复 --only 取并集（两项都扫）
"$BIN" scan --json --quiet --only sysctl --only root_lock >union.json 2>/dev/null </dev/null
if command -v python3 >/dev/null 2>&1; then
    python3 -c "import json; d=json.load(open('union.json')); ids={x['id'] for x in d}; assert {'sysctl','root_lock'} <= ids, ids" \
        && ok "重复 --only 并集" || bad "重复 --only 并集"
    # guesser --json 预算耗尽仍为单 JSON 文档
    "$BIN" guesser --json --time-budget 0.001 --pattern unauthorized_user >g.json 2>/dev/null </dev/null
    python3 -c "import json; d=json.load(open('g.json')); assert d['budget_exceeded'] is True" \
        && ok "guesser --json 预算字段" || bad "guesser --json 预算字段"
    # forensics --json 单文档
    "$BIN" forensics decode --json aGVsbG8= >f.json 2>/dev/null </dev/null
    python3 -c "import json; d=json.load(open('f.json')); assert d['subcommand']=='decode'" \
        && ok "forensics --json" || bad "forensics --json"
fi
# fix/auto 跳过 FAIL 退出 2；dry-run 不建输出目录
mkdir dryb && cd dryb
"$BIN" fix --dry-run --only sysctl --override sysctl >/dev/null 2>&1 </dev/null; rc=$?
[ "$rc" = 2 ] && ok "fix 跳过 FAIL rc=2" || bad "fix 跳过 FAIL rc=$rc"
[ ! -e ccs-audit-out ] && ok "dry-run 不建输出目录" || bad "dry-run 建了输出目录"
"$BIN" auto --dry-run --only sysctl --override sysctl >/dev/null 2>&1 </dev/null; rc=$?
[ "$rc" = 2 ] && ok "auto 跳过 FAIL rc=2" || bad "auto 跳过 FAIL rc=$rc"
cd "$T"
# forensics report：空 NDJSON 不崩；同路径拒绝；写失败非零
mkdir frb && cd frb
"$BIN" forensics report --time-budget 5 --ndjson-output nd.txt >/dev/null 2>&1 </dev/null; rc=$?
[ "$rc" = 0 ] && ok "report 空 NDJSON rc=0" || bad "report 空 NDJSON rc=$rc"
expect_rc "report 三输出同路径"     1 "$BIN" forensics report --force --output same.txt --json-output same.txt
echo old > exist.json
"$BIN" forensics report --time-budget 0.001 --output rep.txt --json-output exist.json >fr.out 2>&1 </dev/null; rc=$?
[ "$rc" = 1 ] && ! grep -q "机读 JSON 已写入" fr.out \
    && ok "report 写失败 rc=1 且不报已写入" || bad "report 写失败 rc=$rc"
cd "$T"
# stdout 写失败不假成功。MSYS2 的 /dev/full 无 ENOSPC 设备语义
#（重定向写成功、rc=0，run #32 实测），Windows 上无等价满盘设备，
# 跳过并明示；fflush/ferror 检查为跨平台同一代码路径，Linux job
# 的本用例继续覆盖，不假装 Windows 测过。
if [ "$SMOKE_WINDOWS" = 1 ]; then
    ok "--help 写 /dev/full 跳过（MSYS2 无 ENOSPC 语义，Linux 覆盖）"
else
    "$BIN" --help > /dev/full 2>/dev/null; rc=$?
    [ "$rc" != 0 ] && ok "--help 写 /dev/full 非零 (rc=$rc)" || bad "--help 写 /dev/full rc=0"
fi
# diff-scan 比 msg
printf '[{"id":"a","sev":"FAIL","msg":"x"}]' > d1.json
printf '[{"id":"a","sev":"FAIL","msg":"y"}]' > d2.json
expect_rc "diff-scan msg 变化"      1 "$BIN" diff-scan d1.json d2.json
# 输出目录被符号链接劫持时必须拒绝（不得跟随）。MSYS2 默认
# winsymlinks 为复制语义，ln -s 建出的是真目录副本而非链接，
# 产品无从拒绝、scan 正常跑完 rc=2（run #32 实测）；Windows 上
# 改用 mklink /J 建真 junction（重解析点，免特权），产品
# ensure_out_dir 的 FILE_ATTRIBUTE_REPARSE_POINT 检查应拒绝。
# MSYS2_ARG_CONV_EXCL 防 MSYS2 把 /c、/J 转成 Windows 路径。
mkdir hij hij-target && cd hij
if [ "$SMOKE_WINDOWS" = 1 ] && command -v cmd.exe >/dev/null 2>&1 \
        && command -v cygpath >/dev/null 2>&1; then
    MSYS2_ARG_CONV_EXCL='*' cmd.exe /c mklink /J ccs-audit-out \
        "$(cygpath -w "$T/hij-target")" >/dev/null 2>&1
fi
# mklink 不可用/失败时退回 ln -s（Wine 复现环境无 cmd.exe/cygpath，
# Wine 把 Unix 符号链接映射为重解析点，产品同样拒绝）；真 Windows
# 上若 mklink 失败且 ln -s 只建副本，下面的 rc 断言仍会 FAIL，不掩盖。
[ -e ccs-audit-out ] || ln -s "$T/hij-target" ccs-audit-out
"$BIN" scan --only sysctl --quiet >/dev/null 2>&1 </dev/null; rc=$?
[ "$rc" != 0 ] && [ "$rc" != 2 ] && ok "输出目录为符号链接 → 拒绝 (rc=$rc)" || bad "输出目录符号链接未被拒绝 (rc=$rc)"
cd "$T"
rm -rf "$T"
# CI 日志正文公开不可读：失败名单经 ::error 注解带出（同 selftest
# 探针口径），下轮红可直接读 annotations，不靠 exit code 猜。
if [ "$fail" != 0 ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
    printf '::error title=cli-smoke::FAIL:%s\n' "$FAILS"
fi
exit $fail
