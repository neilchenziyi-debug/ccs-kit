#!/usr/bin/env bash
# guest-transport.sh — M7 guest 命令执行/取回抽象（run-round.sh source 引入）
#
# 依赖调用方提供的变量：TRANSPORT（ssh|vmrun|manual）、GUEST_HOST、RUN_DIR。
# 本文件只定义函数，不执行流程。
#
# B4 约定：
#   1. 远端路径一律在 guest 求值：调用方传给 guest_run/guest_get 的远端
#      路径必须加引号（如 '~/m7/scan-baseline.rc'、"~/m7/$f"），不得让
#      控制机 shell 先展开 `~`。ssh 分支把参数原样交给远端 shell；
#      scp 的 host:path 同理由远端展开。
#   2. 手工/半人工 transport（manual/vmrun）不代执行、也不假装成功：
#      guest_run 只记录命令；每步的退出码与产物由人工在 run-dir 写完成
#      记录（manual/<step>.done，首行 rc=<退出码>），harness 用
#      guest_rc / wait_manual_completion 回读；产物须先由人工拷入
#      run-dir/guest/，guest_get 再校验本地文件存在才算取回成功。
#      步骤不得在回读完成记录之前就记“已生成/已完成”。
#
# 人工完成记录 manual/<step>.done 格式（人工/半人工执行方写）：
#   rc=<退出码>          （必需）
#   sha256=<十六进制>     （步骤 04 拷入核对用，可选）
#   note=<任意说明>      （可选）

# ---- guest 命令执行 ---------------------------------------------------
guest_run() {
    case "$TRANSPORT" in
        ssh)   ssh -o BatchMode=yes -o ConnectTimeout=30 "$GUEST_HOST" "$@" ;;
        vmrun) echo "run-round.sh：vmrun transport 须在 run-dir 写 vmrun-guest-cmds.txt 后人工执行" >&2
               printf '%s\n' "$*" >> "$RUN_DIR/vmrun-guest-cmds.txt"; return 0 ;;
        manual) echo "run-round.sh [manual transport]：请在靶机上执行：$*" >&2
               printf '%s\n' "$*" >> "$RUN_DIR/manual-guest-cmds.txt"; return 0 ;;
    esac
}

guest_get() { # $1=guest 路径 $2=本地目标
    case "$TRANSPORT" in
        ssh)   scp -o BatchMode=yes -o ConnectTimeout=30 "$GUEST_HOST:$1" "$2" ;;
        vmrun|manual)
               # 人工已按提示把文件拷入本地目标位置；只校验存在，不假装取回。
               if [ -f "$2" ]; then return 0; fi
               echo "run-round.sh：$TRANSPORT transport 取回文件缺失：$1 -> $2（请按提示从靶机拷入）" >&2
               return 1 ;;
    esac
}

# ---- 人工完成记录 ------------------------------------------------------
# wait_manual_completion <step> [超时秒，缺省 3600]：等到
# $RUN_DIR/manual/<step>.done 出现，打印其中 rc= 的值；超时或缺少
# rc= 行返回 1。轮询间隔可用 MANUAL_POLL_SECS 覆盖（缺省 10 秒；测试用 1）。
wait_manual_completion() {
    local step="$1" timeout="${2:-3600}"
    local poll="${MANUAL_POLL_SECS:-10}"
    local done_file="$RUN_DIR/manual/$step.done"
    local waited=0
    while [ ! -f "$done_file" ] && [ "$waited" -lt "$timeout" ]; do
        sleep "$poll"; waited=$((waited + poll))
    done
    if [ ! -f "$done_file" ]; then
        echo "run-round.sh：等待人工完成记录超时（$timeout 秒）：$done_file" >&2
        return 1
    fi
    local rc_line
    rc_line="$(grep -m1 '^rc=' "$done_file" 2>/dev/null || true)"
    if [ -z "$rc_line" ]; then
        echo "run-round.sh：人工完成记录缺少 rc= 行：$done_file" >&2
        return 1
    fi
    printf '%s\n' "${rc_line#rc=}"
    return 0
}

# manual_done_value <step> <key>：打印 .done 里 key= 的值（无则空串）。
manual_done_value() {
    grep -m1 "^$2=" "$RUN_DIR/manual/$1.done" 2>/dev/null | sed "s/^$2=//"
}

# guest_rc <guest rc 文件路径（须加引号，如 '~/m7/scan-baseline.rc'）> <step>
#   ssh：直接读 guest 上的 rc 文件（~ 在 guest 求值）；
#   manual/vmrun：等人工完成记录，回读其中的 rc。
guest_rc() {
    local rc_path="$1" step="$2"
    case "$TRANSPORT" in
        ssh) guest_run cat "$rc_path" ;;
        # 人工等待超时可用 MANUAL_WAIT_TIMEOUT_SECS 覆盖（缺省 3600 秒；测试用小值）。
        vmrun|manual) wait_manual_completion "$step" "${MANUAL_WAIT_TIMEOUT_SECS:-3600}" ;;
    esac
}

# manual_completion_hint <step> [产物本地路径...]：只在 manual/vmrun 下
# 打印人工交接提示（执行 cmds 文件里的命令、把产物拷入 run-dir/guest/、
# 写 .done 记录）；ssh 下不打印。
manual_completion_hint() {
    local step="$1"; shift
    case "$TRANSPORT" in
        ssh) return 0 ;;
    esac
    local done_file="$RUN_DIR/manual/$step.done"
    {
        echo "run-round.sh [$TRANSPORT transport] 人工交接（步骤 $step）："
        echo "  1. 在靶机上执行 run-dir 里 $TRANSPORT-guest-cmds.txt 中的命令；"
        if [ "$#" -gt 0 ]; then
            echo "  2. 把下列产物拷回控制机，放到 run-dir/guest/ 下同名位置："
            for f in "$@"; do echo "       - $f"; done
        fi
        echo "  3. 写完成记录：printf 'rc=<靶机退出码>\\n' > $done_file"
        echo "     （rc 为该步 guest 命令的退出码；harness 见到记录后继续）"
    } >&2
}

# wait_local_files <超时秒> <本地路径...>：等到全部文件存在（人工拷入后）。
wait_local_files() {
    local timeout="$1"; shift
    local poll="${MANUAL_POLL_SECS:-10}"
    local waited=0
    while :; do
        local missing=0
        for f in "$@"; do [ -f "$f" ] || missing=1; done
        [ "$missing" -eq 0 ] && return 0
        [ "$waited" -ge "$timeout" ] && return 1
        sleep "$poll"; waited=$((waited + poll))
    done
}
