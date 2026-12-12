#!/usr/bin/env bash
# b2-check-coverage.sh — B2 Answer Key 覆盖对照校验（tests/m7/b2-answer-key-coverage.csv）
#
# 逐行核对：状态为 COVERED / PARTIAL 的行，其 registry_id（逗号分隔，
# 可多项）必须全部存在于对应平台的 list-checks 输出中；FORENSICS /
# GAP / PROCEDURE 行不校验 id（前者是取证子命令，后两者是已知缺口）。
# 另汇总各来源、各状态的计数，打印缺口清单供 SUMMARY 引用。
#
# 用法：bash tests/m7/b2-check-coverage.sh [./ccs-audit]
#   BIN 默认为 ./ccs-audit。退出 0 = 全部 COVERED/PARTIAL 的 id 均已注册；
#   非 0 = 有应注册的 id 缺失（B2 未完成）或 CSV 格式错误。

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CSV="$SCRIPT_DIR/b2-answer-key-coverage.csv"
BIN="${1:-./ccs-audit}"

[ -f "$CSV" ] || { echo "b2-check-coverage：找不到 $CSV" >&2; exit 2; }
[ -x "$BIN" ] || { echo "b2-check-coverage：二进制不存在或不可执行：$BIN" >&2; exit 2; }

LINUX_IDS="$("$BIN" list-checks --platform linux 2>/dev/null | awk 'NR>1 && $1 != "共" {print $1}')"
WIN_IDS="$("$BIN" list-checks --platform windows 2>/dev/null | awk 'NR>1 && $1 != "共" {print $1}')"
[ -n "$LINUX_IDS" ] && [ -n "$WIN_IDS" ] || { echo "b2-check-coverage：list-checks 无输出" >&2; exit 2; }

# 简易 CSV 解析：本表字段内逗号只出现在双引号内（registry_id 多项）。
# 用 python3 做稳健解析（无第三方依赖）。
python3 - "$CSV" "$LINUX_IDS" "$WIN_IDS" <<'PYEOF'
import csv, sys
csv_path, linux_ids, win_ids = sys.argv[1], set(sys.argv[2].split()), set(sys.argv[3].split())
missing = []
counts = {}
gaps = []
with open(csv_path, newline='', encoding='utf-8') as f:
    rows = [r for r in csv.DictReader((l for l in f if not l.startswith('#')), )
            if r.get('source')]
for r in rows:
    src, status = r['source'], r['status']
    counts.setdefault(src, {}).setdefault(status, 0)
    counts[src][status] += 1
    if status in ('COVERED', 'PARTIAL'):
        ids = [i.strip() for i in (r.get('registry_id') or '').split(',') if i.strip()]
        if not ids:
            missing.append((r['item'], 'registry_id 为空却标 %s' % status))
            continue
        pool = linux_ids if r['platform'] == 'linux' else win_ids
        for i in ids:
            if i == 'forensics':
                continue
            if i not in pool:
                missing.append((r['item'], 'id %s 不在 %s 注册表' % (i, r['platform'])))
    elif status == 'GAP':
        gaps.append((r['source'], r['item'], r['checkpoint']))
print("b2-check-coverage：对照行 %d 行" % len(rows))
for src in sorted(counts):
    parts = ', '.join('%s=%d' % (k, counts[src][k]) for k in sorted(counts[src]))
    print("  %s：%s" % (src, parts))
if gaps:
    print("缺口（GAP，共 %d 项）：" % len(gaps))
    for src, item, cp in gaps:
        print("  - [%s %s] %s" % (src, item, cp))
if missing:
    print("缺失（应注册却未注册，共 %d 项）：" % len(missing))
    for item, why in missing:
        print("  - [%s] %s" % (item, why))
    sys.exit(1)
print("b2-check-coverage：全部 COVERED/PARTIAL 的检查 ID 均已注册")
PYEOF
