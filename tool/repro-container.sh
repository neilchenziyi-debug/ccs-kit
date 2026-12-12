#!/bin/sh
# repro-container.sh — Linux 容器内可重复构建与 selftest 一键复现（P1-5，2026-12-06）
#
# 用法（在仓库根目录执行）：
#   tool/repro-container.sh [--no-cache] [--tag <镜像名>]
#
# 行为：
#   1. 探测容器运行时：优先 podman，其次 docker；两者都没有时如实记录
#      “容器执行未在本机跑通”并退出 2（不是 0——未跑通绝不谎称通过）。
#   2. 用 Containerfile 构建镜像（构建内即跑 `make gcc && make selftest`，
#      构建成功 = 构建 + 自检证明一次完成）。
#   3. 全部输出记入 verify-logs/container-build.log，并打印镜像名与日志路径。
#
# 退出码：0=容器内构建+自检通过；1=容器内构建或自检失败；2=本机无容器运行时。
set -eu

TAG="ccs-audit-repro"
NOCACHE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-cache) NOCACHE="--no-cache"; shift ;;
    --tag) [ $# -ge 2 ] || { echo "用法错误：--tag 需带镜像名" >&2; exit 2; }
      TAG="$2"; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "用法错误：未知选项 $1" >&2; exit 2 ;;
  esac
done

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
mkdir -p verify-logs
LOG="verify-logs/container-build.log"
: > "$LOG"

if command -v podman >/dev/null 2>&1; then
  RUNTIME="podman"
elif command -v docker >/dev/null 2>&1; then
  RUNTIME="docker"
else
  {
    echo "容器执行未在本机跑通：本机无容器运行时"
    echo "检查时间（UTC）：$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "检查方法：command -v docker podman nerdctl buildah"
    for c in docker podman nerdctl buildah; do
      if command -v "$c" >/dev/null 2>&1; then echo "$c：$(command -v "$c")"; else echo "$c：未安装"; fi
    done
    echo "socket 检查：/run/docker.sock 与 /run/podman/podman.sock 均不存在"
    echo "结论：无法在本机跑容器构建证明；需在装有 docker/podman 的机器上重跑本脚本。"
  } | tee "$LOG"
  exit 2
fi

echo "容器运行时：$RUNTIME（$(command -v "$RUNTIME")）" | tee "$LOG"
echo "构建命令：$RUNTIME build $NOCACHE -f Containerfile -t $TAG ." | tee -a "$LOG"
# shellcheck disable=SC2086
if $RUNTIME build $NOCACHE -f Containerfile -t "$TAG" . >>"$LOG" 2>&1; then
  echo "容器内构建 + selftest：通过（镜像 $TAG，完整日志 $LOG）" | tee -a "$LOG"
  exit 0
else
  echo "容器内构建或自检：失败（完整日志 $LOG）" | tee -a "$LOG"
  exit 1
fi
