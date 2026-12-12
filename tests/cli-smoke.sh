#!/bin/sh
# CLI 冒烟（二进制级，selftest 之外的退出码/参数契约）。用法：tests/cli-smoke.sh ./ccs-audit
# 在临时目录里运行，不改系统（fix 只用 --dry-run 或必然被拒绝的形态）。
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
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
expect_rc() { # 名称 期望rc 命令...
    name=$1; want=$2; shift 2
    "$@" >/dev/null 2>&1 </dev/null; rc=$?
    [ "$rc" = "$want" ] && ok "$name (rc=$rc)" || bad "$name (rc=$rc, 期望 $want)"
}
expect_rc "未知子命令"              1 "$BIN" bogus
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
# 输出目录被符号链接劫持时必须拒绝（不得跟随）
mkdir hij && cd hij && ln -s /tmp ccs-audit-out
"$BIN" scan --only sysctl --quiet >/dev/null 2>&1 </dev/null; rc=$?
[ "$rc" != 0 ] && [ "$rc" != 2 ] && ok "输出目录为符号链接 → 拒绝 (rc=$rc)" || bad "输出目录符号链接未被拒绝 (rc=$rc)"
cd "$T"
rm -rf "$T"
exit $fail
