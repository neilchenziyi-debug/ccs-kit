#!/usr/bin/env bash
# test-snapshot-fixtures.sh — snapshot.sh qemu 后端契约测试（B3）
#
# 本机没有 qemu-img（不要安装）：用 PATH 里的假 qemu-img 垫片灌入
# QEMU 11.0.2 样式的 `snapshot -l` 输出，验证 snapshot.sh 按 TAG 列
# （第 2 列）判读快照存在性，而不是按行尾匹配（行尾是 ICOUNT 数值）。
#
# 夹具输出样式（QEMU 11.0.2 实测格式；TAG 列为快照名，行尾为 ICOUNT）：
#   Snapshot list:
#   ID        TAG                     VM SIZE                DATE       VM CLOCK  ICOUNT
#   1         clean                   1.0M 2026-12-10 17:00:00   00:00:00.000           0
#
# 契约：
#   list    → 只输出 TAG 列（clean、before-fix），不含表头/ICOUNT；
#   verify  --name clean       → 0（存在；修前因行尾匹配返回 1，B3）；
#   verify  --name missing     → 1（缺失）；
#   verify  --name clean2      → 1（前缀/子串不得误判为存在）；
#   verify  --name 0           → 1（ICOUNT 列的 0 不得误判为快照名）；
#   verify  --name 2026-12-10 → 1（DATE 列不得误判为快照名）；
#   list/verify 在输出前多一行告警时仍正确（不依赖 NR>2 行号）。
#
# 用法：bash tests/m7/test-snapshot-fixtures.sh（工作树根运行亦可）
# 退出码：0 = 全部契约通过；非 0 = 有契约失败。

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SNAPSHOT_SH="$SCRIPT_DIR/snapshot.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/img"
IMG="$TMP/img/test.qcow2"
: > "$IMG"  # snapshot.sh 只要求镜像文件存在（-f）

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }
check() { # $1=描述 $2=期望退出码 $3=实际退出码
    if [ "$2" = "$3" ]; then ok "$1（rc=$3）"; else bad "$1（期望 rc=$2，实际 rc=$3）"; fi
}

# ---- 假 qemu-img 垫片：按 $QEMU_IMG_LISTING_FILE 灌入 snapshot -l 输出 ----
cat > "$TMP/bin/qemu-img" <<'SHIM'
#!/usr/bin/env bash
# 垫片只模拟 snapshot -l 与 check；其余子命令直接失败（防误用）。
if [ "${1:-}" = "snapshot" ] && [ "${2:-}" = "-l" ]; then
    cat "$QEMU_IMG_LISTING_FILE"
    exit 0
fi
if [ "${1:-}" = "check" ]; then
    exit "${QEMU_IMG_CHECK_RC:-0}"
fi
echo "fake qemu-img：不支持的子命令：$*" >&2
exit 2
SHIM
chmod +x "$TMP/bin/qemu-img"
export PATH="$TMP/bin:$PATH"

# ---- 夹具 1：两个快照（clean、before-fix），ICOUNT 列分别为 0 与 42 ----
cat > "$TMP/listing-two.txt" <<'EOF'
Snapshot list:
ID        TAG                     VM SIZE                DATE       VM CLOCK  ICOUNT
1         clean                   1.0M 2026-12-10 17:00:00   00:00:00.000           0
2         before-fix              1.0M 2026-12-10 17:05:00   00:00:01.234          42
EOF
export QEMU_IMG_LISTING_FILE="$TMP/listing-two.txt"

out="$("$SNAPSHOT_SH" list --image "$IMG" 2>/dev/null)"
[ "$out" = "$(printf 'clean\nbefore-fix')" ] \
    && ok "list 输出 TAG 列（clean/before-fix）" \
    || bad "list 输出 TAG 列，实际：$(echo "$out" | tr '\n' '|')"

"$SNAPSHOT_SH" verify --image "$IMG" --name clean >/dev/null 2>&1
check "verify 存在的 clean 快照" 0 $?
"$SNAPSHOT_SH" verify --image "$IMG" --name before-fix >/dev/null 2>&1
check "verify 存在的 before-fix 快照" 0 $?
"$SNAPSHOT_SH" verify --image "$IMG" --name missing >/dev/null 2>&1
check "verify 缺失的 missing 快照" 1 $?
"$SNAPSHOT_SH" verify --image "$IMG" --name clean2 >/dev/null 2>&1
check "verify clean2（clean 的前缀扩展）不得误判" 1 $?
"$SNAPSHOT_SH" verify --image "$IMG" --name 0 >/dev/null 2>&1
check "verify 名字 0（ICOUNT 列值）不得误判" 1 $?
"$SNAPSHOT_SH" verify --image "$IMG" --name 2026-12-10 >/dev/null 2>&1
check "verify 名字 2026-12-10（DATE 列值）不得误判" 1 $?

# ---- 夹具 2：输出前多一行告警（行号漂移），仍只认 TAG 列 ----
cat > "$TMP/listing-warn.txt" <<'EOF'
WARNING: Image format was not specified for 'test.qcow2' and probing guessed raw.
Snapshot list:
ID        TAG                     VM SIZE                DATE       VM CLOCK  ICOUNT
1         clean                   1.0M 2026-12-10 17:00:00   00:00:00.000           0
EOF
export QEMU_IMG_LISTING_FILE="$TMP/listing-warn.txt"
out="$("$SNAPSHOT_SH" list --image "$IMG" 2>/dev/null)"
[ "$out" = "clean" ] \
    && ok "list 在告警行后仍只输出 clean" \
    || bad "list 在告警行后输出异常，实际：$(echo "$out" | tr '\n' '|')"
"$SNAPSHOT_SH" verify --image "$IMG" --name clean >/dev/null 2>&1
check "verify 告警行后仍认出 clean" 0 $?

# ---- 夹具 3：无快照（只有表头），verify 必须失败 ----
cat > "$TMP/listing-empty.txt" <<'EOF'
Snapshot list:
ID        TAG                     VM SIZE                DATE       VM CLOCK  ICOUNT
EOF
export QEMU_IMG_LISTING_FILE="$TMP/listing-empty.txt"
out="$("$SNAPSHOT_SH" list --image "$IMG" 2>/dev/null)"
[ -z "$out" ] \
    && ok "list 无快照时输出为空" \
    || bad "list 无快照时应为空，实际：$(echo "$out" | tr '\n' '|')"
"$SNAPSHOT_SH" verify --image "$IMG" --name clean >/dev/null 2>&1
check "verify 无快照时 clean 不存在" 1 $?

echo "snapshot fixtures：PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
