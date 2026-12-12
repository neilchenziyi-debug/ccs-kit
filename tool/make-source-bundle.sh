#!/bin/sh
# make-source-bundle.sh — 生成只读 git bundle，供 release 溯源（L4，2026-12-06）
#
# 背景：交付包目录本身不是 git 仓库时，manifest 里的 source_commit 无法
# 用本地 .git 验证（审查 deep3 §四 L4）。本脚本用 `git bundle` 把完整
# 提交历史（含全部 ref）打成一个只读文件，随 release artifact 一起交付；
# 收到方无需原仓库即可 `git clone <bundle>` 恢复源码树并核对 commit。
#
# 用法：
#   tool/make-source-bundle.sh [--manifest <manifest.json>] [输出路径]
#   默认输出：dist/ccs-kit-source-<短 commit>.bundle
#   默认 manifest：dist/manifest.json（存在时才核对，不存在则跳过核对并明示）
#
# 步骤：
#   1. git bundle create <输出> --all        （全部 ref：HEAD、分支、tag）
#   2. git bundle verify <输出>              （完整性 + 先决条件校验）
#   3. bundle 内 HEAD 与本地 HEAD 对照       （git bundle list-heads）
#   4. bundle 内 HEAD 与 manifest 的 source_commit 对照（有 manifest 时）
#   5. 工作树脏时只警告（bundle 只含已提交历史；脏状态由 manifest 的
#      source_dirty 字段另行记录，本脚本不因此失败）
#
# 只读性：git bundle 是单向导出格式——bundle 文件本身不接受 push，
# clone 出来的仓库与原仓库无写回通道；不要把它当作共享仓库使用。
# 校验 bundle 内 HEAD 与 manifest 对应的方法（供收到方手工复核）：
#   git bundle list-heads <bundle>            # 看 HEAD 行的 commit
#   git clone <bundle> <目录> && cd <目录> && git rev-parse HEAD
#   python3 -c "import json;print(json.load(open('dist/manifest.json'))['source_commit'])"
#   三者应当一致；不一致即溯源断裂，拒绝验收。
#
# 退出码：0=全部通过；1=bundle 生成/校验/HEAD 对照失败；2=用法或环境错误。
set -eu

MANIFEST="dist/manifest.json"
OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --manifest)
      [ $# -ge 2 ] || { echo "用法错误：--manifest 需带路径" >&2; exit 2; }
      MANIFEST="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,30p' "$0"; exit 0 ;;
    -*)
      echo "用法错误：未知选项 $1" >&2; exit 2 ;;
    *)
      [ -z "$OUT" ] || { echo "用法错误：输出路径只能给一个" >&2; exit 2; }
      OUT="$1"; shift ;;
  esac
done

command -v git >/dev/null 2>&1 || { echo "错误：未找到 git" >&2; exit 2; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "错误：当前目录不是 git 仓库：$PWD" >&2; exit 2; }

HEAD=$(git rev-parse HEAD)
SHORT=$(git rev-parse --short HEAD)
[ -n "$OUT" ] || OUT="dist/ccs-kit-source-$SHORT.bundle"

if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
  echo "警告：工作树有未提交改动——bundle 只含已提交历史（HEAD=$HEAD），" >&2
  echo "      未提交改动不在 bundle 内；脏状态以 manifest 的 source_dirty 为准。" >&2
fi

mkdir -p "$(dirname "$OUT")"
echo "make-source-bundle: HEAD=$HEAD"
echo "make-source-bundle: [1/4] git bundle create $OUT --all"
git bundle create "$OUT" --all

echo "make-source-bundle: [2/4] git bundle verify $OUT"
git bundle verify "$OUT"

echo "make-source-bundle: [3/4] bundle 内 HEAD 与本地 HEAD 对照"
BUNDLE_HEAD=$(git bundle list-heads "$OUT" | awk '$2 == "HEAD" {print $1}')
[ -n "$BUNDLE_HEAD" ] || { echo "错误：bundle 内无 HEAD" >&2; exit 1; }
echo "make-source-bundle: bundle HEAD=$BUNDLE_HEAD"
[ "$BUNDLE_HEAD" = "$HEAD" ] || { echo "错误：bundle HEAD（$BUNDLE_HEAD）与本地 HEAD（$HEAD）不一致" >&2; exit 1; }

echo "make-source-bundle: [4/4] bundle HEAD 与 manifest source_commit 对照"
if [ -f "$MANIFEST" ]; then
  MANIFEST_COMMIT=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['source_commit'])" "$MANIFEST" 2>/dev/null \
    || grep -o '"source_commit": *"[^"]*"' "$MANIFEST" | sed 's/.*"source_commit": *"\([^"]*\)".*/\1/')
  echo "make-source-bundle: manifest($MANIFEST) source_commit=$MANIFEST_COMMIT"
  [ "$MANIFEST_COMMIT" = "$HEAD" ] || { echo "错误：manifest source_commit（$MANIFEST_COMMIT）与 bundle HEAD（$HEAD）不一致" >&2; exit 1; }
else
  echo "make-source-bundle: manifest 不存在（$MANIFEST），跳过第 4 步——" >&2
  echo "      请在 make cp-artifact 生成 manifest 后重跑本脚本做完整核对。" >&2
fi

echo "make-source-bundle: 通过：$OUT（HEAD=$HEAD，$(du -h "$OUT" | cut -f1)）"
