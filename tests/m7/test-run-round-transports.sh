#!/usr/bin/env bash
# test-run-round-transports.sh — run-round.sh guest 传输层契约测试（B4）
#
# 用假 ssh/scp 垫片模拟“控制机与 guest 家目录不同”的两端：
#   控制机 HOME=$TMP/control-home（用户 controluser），内有诱饵文件
#     ~/ccs-audit.com（内容 CONTROL-DECOY）与 ~/m7/scan-baseline.rc（99）；
#   guest   HOME=$TMP/guest-home（用户 guestuser），内有真实文件
#     ~/ccs-audit.com（内容 GUEST-REAL）与 ~/m7/scan-baseline.rc（2）。
# 垫片 ssh 把远端命令交给 HOME=$GUEST_HOME、USER=guestuser 的 bash 执行，
# 即远端 `~` 在 guest 求值；垫片 scp 把 host:~/... 解析到 guest 家目录。
#
# 契约：
#   T1 ssh：guest_run sha256sum '~/ccs-audit.com' 读到 guest 文件的哈希
#       （修前未加引号的 ~/... 在控制机展开，读到诱饵文件，B4）；
#   T2 ssh：guest_run 'echo $USER-$HOME' 看到 guestuser 与 guest 家目录；
#   T3 ssh：guest_rc '~/m7/scan-baseline.rc' 回读 guest 的退出码 2；
#   T4 ssh：guest_get '~/m7/scan-baseline.json' 取回 guest 的文件；
#   T5 manual：guest_run 只记录命令（返回 0，不执行），guest_rc 在
#       .done 记录缺失时超时失败，写好 rc=2 的记录后回读到 2；
#   T6 manual：guest_get 在产物未拷入时失败、拷入后成功（不假装取回）；
#   T7 manual：wait_manual_completion 缺少 rc= 行时失败；
#   T8 完整流程（ssh）：按步骤 04→05→06 的顺序——读 guest artifact
#       sha、写 forensics rc 并回读、读 scan rc——全程只碰 guest 文件，
#       控制机诱饵一次未被读取（垫片日志中无控制机路径）。
#
# 用法：bash tests/m7/test-run-round-transports.sh
# 退出码：0 = 全部契约通过；非 0 = 有契约失败。

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/control-home/m7" "$TMP/guest-home/m7" \
         "$TMP/run-dir/guest" "$TMP/run-dir/manual"

# ---- 两端文件：控制机诱饵 vs guest 真实 ----
printf 'CONTROL-DECOY\n' > "$TMP/control-home/ccs-audit.com"
printf '99\n' > "$TMP/control-home/m7/scan-baseline.rc"
# ---- guest 家目录里的假 ccs-audit.com：只模拟 forensics/scan 落盘 ----
cat > "$TMP/guest-home/ccs-audit.com" <<'FAKEBIN'
#!/usr/bin/env bash
# 假 guest 二进制：forensics report 写 --output/--json-output 指定的文件
# 并退出 0；scan 写重定向目标外的 rc 文件由调用方处理，这里只退出 2
# （表示“有 FAIL”，与真实 scan 的 0/2 语义一致）。
if [ "${1:-}" = "forensics" ]; then
    shift
    out=""; json=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --output) out="$2"; shift 2 ;;
            --json-output) json="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    # ~ 由调用它的 shell 展开后传入，此处只做普通写文件
    [ -n "$out" ] && printf 'forensics-ok\n' > "$out"
    [ -n "$json" ] && printf '{}\n' > "$json"
    exit 0
fi
exit 2
FAKEBIN
chmod +x "$TMP/guest-home/ccs-audit.com"
# 注意：假二进制覆盖了上面写的 guest ccs-audit.com 文本文件（T1 的 sha
# 目标）；T1 仍有效——它只要求两端文件内容不同。
GUEST_SHA="$(sha256sum "$TMP/guest-home/ccs-audit.com" | awk '{print $1}')"
printf '2\n' > "$TMP/guest-home/m7/scan-baseline.rc"
printf '[{"id": "required_services", "sev": "PASS", "msg": "x"}]\n' \
    > "$TMP/guest-home/m7/scan-baseline.json"
printf 'forensics-ok\n' > "$TMP/guest-home/m7/forensics-baseline.txt"
printf '{}\n' > "$TMP/guest-home/m7/forensics-baseline.json"
printf '0\n' > "$TMP/guest-home/m7/forensics-baseline.rc"
CONTROL_SHA="$(sha256sum "$TMP/control-home/ccs-audit.com" | awk '{print $1}')"
GUEST_SHA="$(sha256sum "$TMP/guest-home/ccs-audit.com" | awk '{print $1}')"

# ---- 假 ssh/scp 垫片 ----
cat > "$TMP/bin/ssh" <<SHIM
#!/usr/bin/env bash
# 模拟远端 shell：跳过 -o 选项与 host，余下参数拼成命令，
# 以 guest 的 HOME/USER、在 guest 家目录执行（远端 ~ 在此展开；
# 与真实 ssh 一致，远端命令起始目录即 guest 家目录）。
echo "SSH-CALLED: \$*" >> "$TMP/ssh.log"
while [ \$# -gt 0 ]; do
    case "\$1" in
        -o) shift 2 ;;
        *)  HOST="\$1"; shift; break ;;
    esac
done
cd "$TMP/guest-home" && HOME="$TMP/guest-home" USER=guestuser bash -c "\$*"
SHIM
cat > "$TMP/bin/scp" <<SHIM
#!/usr/bin/env bash
# 模拟 scp host:path local：host:~/... 解析到 guest 家目录后复制。
echo "SCP-CALLED: \$*" >> "$TMP/scp.log"
while [ \$# -gt 0 ]; do
    case "\$1" in
        -o) shift 2 ;;
        *) break ;;
    esac
done
REMOTE="\$1"; LOCAL="\$2"
REMOTE_PATH="\${REMOTE#*:}"
case "\$REMOTE_PATH" in
    "~"/*) REMOTE_PATH="$TMP/guest-home\${REMOTE_PATH#\~}" ;;
    "~")   REMOTE_PATH="$TMP/guest-home" ;;
esac
cp -- "\$REMOTE_PATH" "\$LOCAL"
SHIM
chmod +x "$TMP/bin/ssh" "$TMP/bin/scp"
export PATH="$TMP/bin:$PATH"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

export RUN_DIR="$TMP/run-dir"
export GUEST_HOST="guest.example"
export MANUAL_POLL_SECS=1
export MANUAL_WAIT_TIMEOUT_SECS=5
# shellcheck disable=SC1091
. "$SCRIPT_DIR/guest-transport.sh"

# ---- T1：ssh 下 '~/ccs-audit.com' 必须在 guest 求值 ----
TRANSPORT=ssh
got="$(guest_run sha256sum '~/ccs-audit.com' | awk '{print $1}')"
if [ "$got" = "$GUEST_SHA" ]; then ok "T1 ssh 读到 guest artifact sha";
elif [ "$got" = "$CONTROL_SHA" ]; then bad "T1 ssh 读到控制机诱饵 sha（~ 在控制机展开，B4）";
else bad "T1 ssh 读到未知 sha：$got"; fi

# ---- T2：ssh 下远端命令看到 guest 的 USER/HOME ----
got="$(guest_run 'echo $USER-$HOME')"
if [ "$got" = "guestuser-$TMP/guest-home" ]; then ok "T2 ssh 远端 USER/HOME 为 guest 一侧";
else bad "T2 ssh 远端 USER/HOME 异常：$got"; fi

# ---- T3：ssh 下 guest_rc 回读 guest 的退出码 ----
got="$(guest_rc '~/m7/scan-baseline.rc' 06-scan-baseline)"
if [ "$got" = "2" ]; then ok "T3 ssh guest_rc 回读 guest 退出码 2";
else bad "T3 ssh guest_rc 回读异常：$got（诱饵为 99）"; fi

# ---- T4：ssh 下 guest_get 取回 guest 文件 ----
if guest_get '~/m7/scan-baseline.json' "$RUN_DIR/guest/scan-baseline.json" 2>/dev/null \
   && grep -q required_services "$RUN_DIR/guest/scan-baseline.json"; then
    ok "T4 ssh guest_get 取回 guest 的 scan-baseline.json"
else
    bad "T4 ssh guest_get 未取回 guest 文件"
fi

# ---- T5：manual 下 guest_run 只记录、guest_rc 靠 .done 回读 ----
TRANSPORT=manual
rm -f "$RUN_DIR/manual/06-scan-baseline.done"
guest_run "./ccs-audit.com scan --json --profile cp-debian > ~/m7/scan-baseline.json" \
    >/dev/null 2>&1
if grep -q "scan --json" "$RUN_DIR/manual-guest-cmds.txt"; then
    ok "T5a manual guest_run 只记录命令到 manual-guest-cmds.txt"
else
    bad "T5a manual guest_run 未记录命令"
fi
if guest_rc '~/m7/scan-baseline.rc' 06-scan-baseline >/dev/null 2>&1; then
    bad "T5b manual guest_rc 在 .done 缺失时应超时失败，却返回成功"
else
    ok "T5b manual guest_rc 在 .done 缺失时超时失败（不假装成功）"
fi
printf 'rc=2\nnote=scan done, 2 findings failed\n' > "$RUN_DIR/manual/06-scan-baseline.done"
got="$(guest_rc '~/m7/scan-baseline.rc' 06-scan-baseline)"
if [ "$got" = "2" ]; then ok "T5c manual guest_rc 从 .done 回读 rc=2";
else bad "T5c manual guest_rc 回读异常：$got"; fi

# ---- T6：manual 下 guest_get 校验本地产物 ----
rm -f "$RUN_DIR/guest/scan-baseline.json"
if guest_get '~/m7/scan-baseline.json' "$RUN_DIR/guest/scan-baseline.json" 2>/dev/null; then
    bad "T6a manual guest_get 在产物未拷入时应失败，却返回成功"
else
    ok "T6a manual guest_get 在产物未拷入时失败（不假装取回）"
fi
cp "$TMP/guest-home/m7/scan-baseline.json" "$RUN_DIR/guest/scan-baseline.json"
if guest_get '~/m7/scan-baseline.json' "$RUN_DIR/guest/scan-baseline.json" 2>/dev/null; then
    ok "T6b manual guest_get 在产物拷入后成功"
else
    bad "T6b manual guest_get 在产物拷入后仍失败"
fi

# ---- T7：.done 缺少 rc= 行时失败 ----
printf 'note=no rc here\n' > "$RUN_DIR/manual/07-fix.done"
if guest_rc '~/m7/fix.rc' 07-fix >/dev/null 2>&1; then
    bad "T7 .done 缺少 rc= 行时应失败，却返回成功"
else
    ok "T7 .done 缺少 rc= 行时失败"
fi

# ---- T8：完整流程（ssh，步骤 04→05→06），全程只碰 guest 文件 ----
TRANSPORT=ssh
: > "$TMP/ssh.log"; : > "$TMP/scp.log"
export HOME="$TMP/control-home" USER=controluser
got="$(guest_run sha256sum '~/ccs-audit.com' | awk '{print $1}')"
[ "$got" = "$GUEST_SHA" ] || bad "T8a 步骤 04 读 guest artifact sha 异常：$got"
guest_run "mkdir -p ~/m7 && ./ccs-audit.com forensics report --output ~/m7/forensics-baseline.txt --json-output ~/m7/forensics-baseline.json; echo \$? > ~/m7/forensics-baseline.rc" >/dev/null 2>&1
frc="$(guest_rc '~/m7/forensics-baseline.rc' 05-forensics-baseline)"
[ "$frc" = "0" ] || bad "T8b 步骤 05 回读 forensics rc 异常：$frc"
guest_get '~/m7/forensics-baseline.txt' "$RUN_DIR/guest/forensics-baseline.txt" 2>/dev/null \
    && guest_get '~/m7/forensics-baseline.json' "$RUN_DIR/guest/forensics-baseline.json" 2>/dev/null \
    || bad "T8c 步骤 05 取回 forensics 底稿失败"
src="$(guest_rc '~/m7/scan-baseline.rc' 06-scan-baseline)"
[ "$src" = "2" ] || bad "T8d 步骤 06 回读 scan rc 异常：$src"
if grep -q "$TMP/control-home" "$TMP/ssh.log" "$TMP/scp.log" 2>/dev/null; then
    bad "T8e 垫片日志出现控制机路径（某步读了控制机文件）"
else
    ok "T8 完整流程只碰 guest 文件（控制机诱饵未被读取）"
fi
[ "$frc" = "0" ] && [ "$src" = "2" ] \
    && [ -f "$RUN_DIR/guest/forensics-baseline.txt" ] \
    && [ -f "$RUN_DIR/guest/forensics-baseline.json" ] \
    && ok "T8 步骤 04/05/06 回读值与产物齐全" \
    || bad "T8 步骤 04/05/06 回读值或产物缺失"

echo "run-round transports：PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
