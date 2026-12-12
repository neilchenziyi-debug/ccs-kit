#!/bin/sh
# release.sh — CP artifact 发布入口（M6-A）。
#
# 走新流程：make cp-artifact（selftest 门禁 → APE build → schema validate
# → pack/bake → 回读/show-config smoke → sha256/manifest），产物进 dist/。
# cosmocc 缺失时诚实失败（make check-cosmocc 报错退出），绝不用原生
# binary 冒充 universal artifact，也不在此做任何回落。
#
# 用法：
#   tool/release.sh                        # 默认 bake configs/profiles/cp-debian.conf
#   tool/release.sh CP_CONFIG=<conf> CP_ARTIFACT=<out.com> CP_MANIFEST=<manifest.json>
set -e
cd "$(dirname "$0")/.."

make cp-artifact "$@"

echo "release: 产物："
ls -la dist/
if [ -f dist/manifest.json ]; then
  echo "release: manifest："
  cat dist/manifest.json
fi
