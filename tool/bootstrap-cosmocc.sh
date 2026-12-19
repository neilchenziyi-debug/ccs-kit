#!/bin/sh
# bootstrap-cosmocc.sh — cosmocc 工具链 bootstrap（P0-2，2026-12-05）。
#
# 背景：CI 曾从 https://cosmo.zip/pub/cosmocc/cosmocc.zip 下载未固定版本
# 的工具链到 $HOME/cosmocc（且 continue-on-error），而 Makefile 要求锁定
# 安装位于 $(COSMOCC_HOME)/bin/cosmocc（默认
# $(HOME)/workspace/ccs-kit-v3/tools/cosmocc），且 PATH 上的 cosmocc 必须
# 与锁定路径为同一文件（make check-cosmocc）——CI 的 APE job 理论上无法
# 通过 check-cosmocc，且用的是未校验的远端工具链。
#
# 本脚本以 tools/cosmocc/VERSION 为唯一事实源：版本、官方 release URL、
# zip 大小、sha256 全部从该文件读出，不在脚本里再写死一份；下载后逐项
# 校验（大小 + sha256），再解压安装到 COSMOCC_HOME，最后跑
# make check-cosmocc（或直接跑 bin/cosmocc --version）验证同一份锁定安装。
#
# 注意：VERSION 里的 install_path 是开发机上的安装记录（/home/hatch/...），
# 不是安装目标；安装目标由 COSMOCC_HOME 决定（见下），脚本绝不按
# install_path 写别的机器。
#
# 用法（在仓库根运行，或任意目录——脚本自行 cd 到仓库根）：
#   tool/bootstrap-cosmocc.sh [--install-dir DIR] [--zip-path PATH]
#                             [--force] [--dry-run]
#   COSMOCC_HOME=DIR tool/bootstrap-cosmocc.sh   # 等价于 --install-dir
#   MAKE=CMD：指定 GNU Make 命令；未设时优先 gmake，否则 make（macOS
#       自带 make 3.81 会被 Makefile 拒绝，brew 装的 GNU Make 名为 gmake）。
# 默认安装目录：${COSMOCC_HOME}，未设时为 $HOME/cosmocc（与旧 CI 路径一致，
# CI 随后把 COSMOCC_HOME 写入 ${GITHUB_ENV}，make check-cosmocc 即认该路径）。
# 默认 zip 缓存：$HOME/.cache/ccs-audit/cosmocc-<version>.zip。
#   --dry-run：只解析 VERSION、打印 URL/sha256/大小/安装目录、检查已安装
#       的 bin 是否可运行，不联网、不写盘（供本地核对与 CI 预检）。
#   --force：已安装也重新下载、校验、解压（默认已安装且可运行时直接跳过）。
# 幂等：重复运行不重复下载（缓存 zip 已校验通过则复用；bin 已安装且可运
# 行则跳过）。失败时报错明确并以非零退出，绝不静默继续。
# 依赖：curl 或 wget、unzip、sha256sum（Linux）或 shasum（macOS）。
set -eu
cd "$(dirname "$0")/.."

VERSION_FILE="tools/cosmocc/VERSION"
FORCE=0
DRY_RUN=0
INSTALL_DIR="${COSMOCC_HOME:-$HOME/cosmocc}"
ZIP_PATH=""

while [ $# -gt 0 ]; do
    case "$1" in
        --install-dir) INSTALL_DIR="$2"; shift 2 ;;
        --install-dir=*) INSTALL_DIR="${1#--install-dir=}"; shift ;;
        --zip-path) ZIP_PATH="$2"; shift 2 ;;
        --zip-path=*) ZIP_PATH="${1#--zip-path=}"; shift ;;
        --force) FORCE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            echo "用法：$0 [--install-dir DIR] [--zip-path PATH] [--force] [--dry-run]"
            exit 0 ;;
        *) echo "bootstrap-cosmocc: 未知参数：$1" >&2; exit 2 ;;
    esac
done

die() { echo "bootstrap-cosmocc: 错误：$*" >&2; exit 1; }

# GNU Make 选择：尊重 ${MAKE} 环境变量；未设时优先 gmake（macOS 自带
# make 3.81 会被 Makefile 拒绝，brew 装的 GNU Make 名为 gmake），否则
# make。两者皆无时 MAKE_BIN 为空，check-cosmocc 跳过（--version 已验
# 二进制可运行）。显式指定的 MAKE 不可用则立即报错，不静默跳过校验。
if [ -n "${MAKE:-}" ]; then
    MAKE_BIN="$MAKE"
    command -v "$MAKE_BIN" >/dev/null 2>&1 ||
        die "MAKE 指定的命令不可用：${MAKE_BIN}"
elif command -v gmake >/dev/null 2>&1; then
    MAKE_BIN="gmake"
elif command -v make >/dev/null 2>&1; then
    MAKE_BIN="make"
else
    MAKE_BIN=""
fi

[ -f "$VERSION_FILE" ] || die "版本记录缺失：$VERSION_FILE"
field() { # field <key>：取 VERSION 里 "key: value" 的 value（首个匹配）
    awk -F': ' -v k="$1" '$1 == k {print $2; exit}' "$VERSION_FILE"
}
VERSION="$(field version)"
DOWNLOAD_URL="$(field download_url)"
EXPECTED_SHA="$(field sha256)"
EXPECTED_SIZE="$(field asset_size_bytes)"
[ -n "$VERSION" ] || die "$VERSION_FILE 缺 version 字段"
[ -n "$DOWNLOAD_URL" ] || die "$VERSION_FILE 缺 download_url 字段"
[ -n "$EXPECTED_SHA" ] || die "$VERSION_FILE 缺 sha256 字段"
[ -n "$EXPECTED_SIZE" ] || die "$VERSION_FILE 缺 asset_size_bytes 字段"
case "$EXPECTED_SHA" in
    *[!0-9a-f]*|'') die "sha256 格式非法：${EXPECTED_SHA}（须为 64 位小写十六进制）" ;;
esac
[ "${#EXPECTED_SHA}" -eq 64 ] || die "sha256 长度非法：${#EXPECTED_SHA}（须为 64）"
case "$EXPECTED_SIZE" in
    *[!0-9]*|'') die "asset_size_bytes 非数字：$EXPECTED_SIZE" ;;
esac
[ -z "$ZIP_PATH" ] && ZIP_PATH="$HOME/.cache/ccs-audit/cosmocc-$VERSION.zip"

echo "bootstrap-cosmocc: 版本 $VERSION"
echo "bootstrap-cosmocc: URL $DOWNLOAD_URL"
echo "bootstrap-cosmocc: sha256 $EXPECTED_SHA"
echo "bootstrap-cosmocc: 大小 $EXPECTED_SIZE 字节"
echo "bootstrap-cosmocc: 安装目录 $INSTALL_DIR"
echo "bootstrap-cosmocc: zip 缓存 $ZIP_PATH"

sha256_of() { # sha256_of <file>：Linux 用 sha256sum，macOS 用 shasum
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "缺少 sha256 校验工具（sha256sum 或 shasum）"
    fi
}
file_size() { # file_size <file>：跨平台取字节数
    wc -c < "$1" | tr -d ' '
}

installed_ok() {
    # deep47 B-P2-9: --version alone does not prove the
    # locked tree; verify against installed-manifest
    # (hashes + no extra files) via make check-cosmocc
    [ -x "$INSTALL_DIR/bin/cosmocc" ] || return 1
    "$INSTALL_DIR/bin/cosmocc" --version >/dev/null 2>&1 || return 1
    if [ -n "$MAKE_BIN" ]; then
        COSMOCC_HOME="$INSTALL_DIR" "$MAKE_BIN" check-cosmocc >/dev/null 2>&1
        return $?
    fi
    return 0
}

if [ "$DRY_RUN" -eq 1 ]; then
    if installed_ok; then
        echo "bootstrap-cosmocc: dry-run：已安装且可运行：$INSTALL_DIR/bin/cosmocc"
    else
        echo "bootstrap-cosmocc: dry-run：未安装（或不可运行），正式运行将下载并安装"
    fi
    echo "bootstrap-cosmocc: dry-run：常量均取自 ${VERSION_FILE}，未联网"
    exit 0
fi

if [ "$FORCE" -eq 0 ] && installed_ok; then
    echo "bootstrap-cosmocc: 已安装且可运行，跳过下载：$INSTALL_DIR/bin/cosmocc"
    echo "bootstrap-cosmocc: 如需重新下载校验，加 --force"
    if [ -n "${GITHUB_ENV:-}" ]; then
        echo "COSMOCC_HOME=$INSTALL_DIR" >> "$GITHUB_ENV"
    fi
    exit 0
fi

# 下载（缓存 zip 已存在且大小+sha256 均通过则复用，不重复下载 440MB）。
mkdir -p "$(dirname "$ZIP_PATH")"
need_download=1
if [ -f "$ZIP_PATH" ]; then
    if [ "$(file_size "$ZIP_PATH")" = "$EXPECTED_SIZE" ] &&
       [ "$(sha256_of "$ZIP_PATH")" = "$EXPECTED_SHA" ]; then
        echo "bootstrap-cosmocc: 缓存 zip 已校验通过，复用：$ZIP_PATH"
        need_download=0
    else
        echo "bootstrap-cosmocc: 缓存 zip 与 VERSION 不符，重新下载"
        rm -f "$ZIP_PATH"
    fi
fi
if [ "$need_download" -eq 1 ]; then
    tmp_zip="$ZIP_PATH.tmp.$$"
    trap 'rm -f "$tmp_zip"' EXIT
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$tmp_zip" "$DOWNLOAD_URL" ||
            die "下载失败：${DOWNLOAD_URL}（curl 退出非零）"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$tmp_zip" "$DOWNLOAD_URL" ||
            die "下载失败：${DOWNLOAD_URL}（wget 退出非零）"
    else
        die "缺少下载工具（curl 或 wget）"
    fi
    actual_size="$(file_size "$tmp_zip")"
    [ "$actual_size" = "$EXPECTED_SIZE" ] ||
        die "zip 大小不符：实测 $actual_size 字节，VERSION 要求 $EXPECTED_SIZE 字节"
    actual_sha="$(sha256_of "$tmp_zip")"
    [ "$actual_sha" = "$EXPECTED_SHA" ] ||
        die "zip sha256 不符：实测 ${actual_sha}，VERSION 要求 $EXPECTED_SHA"
    mv "$tmp_zip" "$ZIP_PATH"
    trap - EXIT
    echo "bootstrap-cosmocc: 下载完成并校验通过（大小 + sha256）：$ZIP_PATH"
fi

command -v unzip >/dev/null 2>&1 || die "缺少 unzip，无法解压工具链"
# deep47 B-P2-9: extract to temp then swap in; never
# unzip -o over an old tree leaving stale files.
# Path safety: refuse empty/root/short install dirs.
case "$INSTALL_DIR" in
    ""|"/"|"/usr"|"/usr/local"|"$HOME") die "安装目录不安全：$INSTALL_DIR" ;;
esac
[ "${#INSTALL_DIR}" -ge 8 ] || die "安装目录过短，不安全：$INSTALL_DIR"
_tmp_install="$INSTALL_DIR.tmp.$$"
rm -rf "$_tmp_install"
mkdir -p "$_tmp_install"
unzip -q -o "$ZIP_PATH" -d "$_tmp_install" || {
    rm -rf "$_tmp_install"
    die "解压失败：$ZIP_PATH -> $_tmp_install"
}
rm -rf "$INSTALL_DIR"
mv "$_tmp_install" "$INSTALL_DIR"
[ -x "$INSTALL_DIR/bin/cosmocc" ] ||
    die "安装后未找到可执行文件：$INSTALL_DIR/bin/cosmocc"
"$INSTALL_DIR/bin/cosmocc" --version >/dev/null 2>&1 ||
    die "安装后 cosmocc 无法运行：$INSTALL_DIR/bin/cosmocc --version 失败"

# 与 Makefile 的锁定判定同一口径：COSMOCC_HOME 指向本次安装目录时
# check-cosmocc 必须通过（有 GNU Make 时跑它；无时上面 --version
# 已验证二进制可运行）。
if [ -n "$MAKE_BIN" ]; then
    COSMOCC_HOME="$INSTALL_DIR" "$MAKE_BIN" check-cosmocc ||
        die "${MAKE_BIN} check-cosmocc 未通过（COSMOCC_HOME=${INSTALL_DIR}）"
else
    echo "bootstrap-cosmocc: 本机无 gmake/make，跳过 check-cosmocc（已验证二进制可运行）"
fi
if [ -n "${GITHUB_ENV:-}" ]; then
    echo "COSMOCC_HOME=$INSTALL_DIR" >> "$GITHUB_ENV"
    echo "bootstrap-cosmocc: 已写入 \$GITHUB_ENV：COSMOCC_HOME=$INSTALL_DIR"
fi
echo "bootstrap-cosmocc: 完成：cosmocc $VERSION 已安装到 ${INSTALL_DIR}（已校验，可复核）"
