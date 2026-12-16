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

# deep50 B-P2-6: parse CP_ARTIFACT/CP_MANIFEST first,
# snapshot exactly those files (mtime ns + size +
# inode + sha, tab-separated so spaces cannot collide);
# manifest and artifact must each be updated
# deep51 B-P2-5: environment overrides count (make
# ?= takes them), command line overrides environment,
# empty values fail closed
_manifest="dist/manifest.json"
_artifact="dist/ccs-audit-cp-debian.com"
if [ "${CP_MANIFEST+x}" = "x" ]; then _manifest="$CP_MANIFEST"; fi
if [ "${CP_ARTIFACT+x}" = "x" ]; then _artifact="$CP_ARTIFACT"; fi
for _a in "$@"; do
  case "$_a" in
    CP_MANIFEST=*) _manifest="${_a#CP_MANIFEST=}" ;;
    CP_ARTIFACT=*) _artifact="${_a#CP_ARTIFACT=}" ;;
  esac
done
if [ -z "$_manifest" ] || [ -z "$_artifact" ]; then
  echo "release: 错误：CP_MANIFEST/CP_ARTIFACT 为空值，拒绝发布" >&2
  exit 1
fi
_snap_one() {
  if [ -f "$1" ]; then
    printf '%s\t%s\t%s\n' \
      "$(stat -c '%Y.%y %s %i' "$1" 2>/dev/null || stat -f '%m %z %i' "$1")" \
      "$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1)" "$1"
  else
    printf 'absent\t\t%s\n' "$1"
  fi
}
_snap() {
  _snap_one "$_manifest"
  _snap_one "$_artifact"
}
_before="$(_snap)"

make cp-artifact "$@"

_after="$(_snap)"
if [ "$_before" = "$_after" ]; then
  echo "release: 错误：make 后 manifest/artifact 未更新（stale 发布拒绝）" >&2
  exit 1
fi
# each of manifest/artifact must change when it existed
_bm="$(printf '%s\n' "$_before" | head -n 1)"
_am="$(printf '%s\n' "$_after" | head -n 1)"
if [ "$_bm" = "$_am" ]; then
  echo "release: 错误：manifest 未更新（stale 发布拒绝）" >&2
  exit 1
fi
_ba="$(printf '%s\n' "$_before" | tail -n 1)"
_aa="$(printf '%s\n' "$_after" | tail -n 1)"
if [ "$_ba" = "$_aa" ]; then
  echo "release: 错误：artifact 未更新（stale 发布拒绝）" >&2
  exit 1
fi

echo "release: 产物："
ls -la "$_artifact"
# deep48 B-P2: missing manifest/artifact is a release
# failure, never a silent success
if [ ! -f "$_artifact" ]; then
  echo "release: 错误：产物缺失：$_artifact" >&2
  exit 1
fi
if [ ! -f "$_manifest" ]; then
  echo "release: 错误：manifest 缺失：$_manifest" >&2
  exit 1
fi
echo "release: manifest：$_manifest"
cat "$_manifest"
