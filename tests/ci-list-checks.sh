#!/bin/sh
# ci-list-checks.sh — list-checks 的 CI 端到端断言（P0-1，2026-12-05）。
#
# 背景：CI 曾硬编码精确总数（linux 99 / windows 20 / bsd 10），注册表长到
# 118 / 61 / 10 后断言必然失败。精确总数是脆弱断言，改为断言：
#   (A) 关键 id 集合存在（删/改名任一核心检查即失败）；
#   (B) 每平台输出的 id 无重复（首列去重计数）；
#   (C) 每平台至少 1 项（数量本身只打印，不做精确断言；数量下限与字段
#       完备由进程内自检组 tests/selftest_fix20251205c_p01.c 锁定，
#       linux >= 100、windows >= 50、bsd >= 10）。
# 关键 id 清单与自检组、ci.yml 注释三处同步（见自检组文件头）。
#
# 用法：tests/ci-list-checks.sh [./ccs-audit]
#   BIN 默认为 ./ccs-audit；退出 0=全部通过，非 0=任一断言失败。
set -e
BIN="${1:-./ccs-audit}"

fail=0
FAILS=""
check_platform() {
    plat="$1"; shift
    out="$("$BIN" list-checks --platform "$plat")"
    n="$(printf '%s\n' "$out" | tail -1)"
    echo "ci-list-checks: $plat: $n"
    # (B) 首列 id 去重：表头行(ID)与汇总行(共 N 项)不在 id 列，须排除。
    dups="$(printf '%s\n' "$out" | awk 'NR>1 && $1 != "共" {print $1}' | sort | uniq -d)"
    if [ -n "$dups" ]; then
        echo "ci-list-checks: FAIL $plat 重复 id: $dups" >&2
        fail=1; FAILS="$FAILS; $plat 重复 id: $dups"
    fi
    # (A) 关键 id 集合。
    for id in "$@"; do
        if ! printf '%s\n' "$out" | grep -q "^$id "; then
            echo "ci-list-checks: FAIL $plat 缺关键 id $id" >&2
            fail=1; FAILS="$FAILS; $plat 缺关键 id $id"
        fi
    done
}

check_platform linux users sshd firewall passwd_policy sudoers_hardening required_software
check_platform windows win_eventlog_cleared win_defender_exclusions win_uac win_firewall_profiles win_required_software
check_platform bsd bsd_sysctl bsd_cron_persistence bsd_sshd_baseline

if [ "$fail" -ne 0 ]; then
    echo "ci-list-checks: FAIL" >&2
    # CI 日志正文公开不可读：失败名单经 ::error 注解带出。
    if [ "${GITHUB_ACTIONS:-}" = true ]; then
        printf '::error title=ci-list-checks::FAIL:%s\n' "$FAILS"
    fi
    exit 1
fi
echo "ci-list-checks: PASS"
