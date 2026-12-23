#!/usr/bin/env bash
# vm-test-collect.sh — 本地一键测试报告收集（Debian 12 / Mint 21）deep53-2026-12-22
#
# 用途：在你自己的测试虚拟机里一条命令跑完，把完整输出打包成一个
# .tar.gz，你把这个包发回聊天即可，不用守着终端抄输出。
#
# 安全边界（写死在脚本里，不是口头承诺）：
#   - 不联网、不开隧道、不监听任何端口、不常驻后台；
#   - 默认不改系统配置：只跑 scan 和只读系统查询。例外（落盘类）：
#     scan 会写 ./ccs-audit-out/report-*.txt 并记录 shadow 指纹、
#     脚本会建报告目录、给产物 chmod +x；
#   - 只有你亲手加 --fix 时才跑 fix；--fix 必须有非空且含已知
#     声明键的 scenario 文件、且必须以 root（sudo）跑，任一不
#     满足都拒绝 fix 但照常 scan+打包（拒绝原因进包），绝不盲修；
#   - fix 绝不重启/关机、绝不切换 display manager、grub 类
#     只查不改（deep23 真机 P0：工具中央拦截 reboot/DM 包/
#     DM 服务/grub 引导面变更，scenario 声明覆盖 baked
#     预声明不取并集）；
#   - fix 在终端前台直跑：可修复清单、选号、高危确认全部在屏幕上
#     可见、由你当场回答，脚本不自动 yes；终端记录（script 录制
#     typescript，含你在 fix 期间输入的全部内容）与 fix 日志事后
#     收进报告包——fix 期间不要输入任何密码；
#   - scan 默认用 sudo 跑（否则 shadow 面的检查只能报未知）；
#     不想提权可以在询问时选 n，报告会注明缺面；
#   - 不收集密码哈希（不读 /etc/shadow 内容）、不收集私钥、
#     不收集浏览器数据；
#   - 所有命令输出完整保存，不做任何过滤（不 grep 截断）。
#
# 用法（在虚拟机里，脚本和 ccs-audit 产物放同一文件夹）：
#   chmod +x vm-test-collect.sh
#   ./vm-test-collect.sh            # 扫描 + 打包报告（不改系统配置）
#   ./vm-test-collect.sh --fix      # 先扫描，再 fix，再复扫（先打快照！
#                                   # 必须有 scenario.txt 同目录）
#
# scenario/产物回落搜索（Documents/家目录）命中时确认屏红字警告，
# fix 确认词加 -fallback 后缀（防另一台的 scenario 串台）。
# fix 门铁律：authorized_users 与 admins 必须成对写全，且
# required_services 必须声明当轮关键服务（无豁免键——工具不认
# no_account_baseline/critical_services 等旧键，写了只会未知键
# 警告；关键服务写 required_services，scenario 覆盖画像预声明）；同键
# 重复行拒绝 fix 并列行号（后写覆盖会截断名单，工具同样拒绝
# 加载）；行内注释工具会剥离、只警告不拒绝；未知键列出警告。
# 单项收集超时（timeout 命令在场时）：快照 60s；
# version/show-config/scan/dry-run/复扫 900s；
# forensics/guesser 单项 300s；fix 前台直跑无超时
# （交互确认）。Ctrl-C/TERM 时已采部分打包 -partial。
# scenario 文件：同目录有 scenario.txt / scenario.ini 时自动带上
# （对照 ReadMe 写的那份授权清单）。scan 没有也能跑；--fix 没有/
# 为空/无已知声明键/有空值行（如 authorized_users = 后面没写值）
# 都拒绝 fix（照常 scan+打包，空值请补值或删掉整行）。选中的
# scenario/产物会打印路径、修改时间与 sha256 前缀；超过 1 天
# 视为陈旧，fix 确认词改为 fix-stale，防止误用昨天的陈旧文件。
# 若报 'bash\r' 错误（文件经 Windows 中转变成 CRLF），先跑
# dos2unix vm-test-collect.sh 再执行。
#
# 每台 VM 组一个文件夹（别串台，manifest 与 .com 必须同批 dist 取）：
#   Debian: vm-test-collect.sh + ccs-audit-cp-debian.com
#           + manifest.json + scenario.txt
#   Mint:   vm-test-collect.sh + ccs-audit-cp-mint.com
#           + manifest-mint.json + scenario.txt
#   Server: 只放 vm-test-collect.ps1（+scenario/ReadMe 副本），不放 .com
# manifest 启动组装检查分三态并当场警告（不等 scan 跑完）：
#   缺失 / 不一致（打印期望与实际 sha256 前缀）/ 不可解析；
#   manifest 的 artifact 字段还须与本平台 .com 名对应，串台
#   同样按不一致处理。三态任一成立 fix 确认词加 -hash。
#   manifest 缺失不是让你输入/粘贴哈希：补齐同批 manifest 文件
#   重跑，或确认产物无误后在确认时输入带 -hash 的确认词。
#
# 退出码分两套，别混：
#   工具 ccs-audit（scan/fix/复扫）: 0=全清 3=WARN/MANUAL 剩余
#     2=FAIL 剩余 1=错误（2/3 是审计结果，不是脚本崩了）
#   收集包本脚本: 0=正常 2=参数错 4=fix 拒绝/取消
#     5=fix 非零（不等于失败，看复扫；含日志写失败 rc=1）
#     6=产物缺失/scan/复扫失败或超时（退出码非 0/2/3，含
#     124）/dry-run 退出码不在白名单 {0,2,3}/show-config/
#     version/forensics/guesser 失败或超时/
#     收集文件写盘失败，包不完整不当成功（快照单项失败只计数
#     进 summary 明示，不升 6）
#     7=打包失败 1=无法建报告目录
#     130=Ctrl-C 中断（partial 包）143=TERM 中断（partial 包）
#   多个条件同时成立时优先级: 7 > 6 > 4 > 5。
# 发包前先看收集包退出码与 00-summary.txt；exit 6 只有快照，
# 不当成功，先补产物/查 scan 失败原因再重跑。

set -u

MODE="scan"
if [ "$#" -gt 1 ]; then
  echo "参数过多：只接受 --fix 或无参数（收到 $# 个；收集包退出码 2=参数错）" >&2
  exit 2
fi
case "${1:-}" in
  "") MODE="scan" ;;
  --fix) MODE="fix" ;;
  -h|--help)
    awk 'NR==1{next} /^set -u/{exit} {print}' "$0"
    exit 0
    ;;
  *)
    echo "未知参数: $1（只接受 --fix 或无参数；收集包退出码 2=参数错）" >&2
    exit 2
    ;;
esac
# deep37 A-P2：脚本启动打印版本（与 manifest 核对同版）
echo "vm-test-collect.sh 版本 deep53-2026-12-22（模式 $MODE）"

# deep34 B-P2-13：fix 模式确认与交互必须走终端，管道 stdin
# 不得预置确认词（root 管道同样拒绝）。stdio 非终端时改接
# /dev/tty；无 tty 则拒绝 fix（scan 照常打包）。
FIX_NO_TTY=0
if [ "$MODE" = "fix" ] && { [ ! -t 0 ] || [ ! -t 1 ]; }; then
  if [ -r /dev/tty ] && [ -w /dev/tty ]; then
    exec </dev/tty >/dev/tty
    echo "警告：fix 模式 stdio 非终端，确认与交互已改接 /dev/tty（管道输入不作确认）。"
  else
    FIX_NO_TTY=1
  fi
fi
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
START_EPOCH="$(date +%s.%N)"  # 纳秒精度，防同秒旧报告混入
HOST="$(hostname 2>/dev/null || echo unknown)"
# deep44 B-P2-8: HOST into paths - sanitize
HOST="$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9._-' '_')"
[ -n "$HOST" ] || HOST="unknown"
# deep34 B-P2-14：报告目录不可预测后缀 + 排他创建（mkdir
# 无 -p）+ 非符号链接校验 + 0700，防预置符号链接劫持落盘。
RAND_SUFFIX="$(od -An -N6 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
[ -n "$RAND_SUFFIX" ] || RAND_SUFFIX="$$-$RANDOM"
STAMP="$STAMP-$RAND_SUFFIX"
OUT_DIR=""
for base in "$SCRIPT_DIR" "$HOME"; do
  cand="$base/vm-test-report-$HOST-$STAMP"
  if [ -L "$cand" ]; then continue; fi
  if mkdir -m 700 "$cand" 2>/dev/null && [ ! -L "$cand" ] && [ -w "$cand" ]; then
    chmod 700 "$cand" 2>/dev/null || true
    OUT_DIR="$cand"
    if [ "$base" != "$SCRIPT_DIR" ]; then
      echo "警告：脚本目录不可写，报告改放 $OUT_DIR" >&2
    fi
    break
  fi
done
if [ -z "$OUT_DIR" ]; then
  echo "无法创建输出目录（脚本目录与家目录都不可写或路径被占用）" >&2
  exit 1
fi
BUNDLE_DIR="$(dirname "$OUT_DIR")"

log() { printf '%s\n' "$*" | tee -a "$OUT_DIR/run.log"; }
# deep29 A-P1-2：捕获版命令（输出进文件）前在前台刷新 sudo
# 时间戳，密码提示在终端可见，不在捕获文件里盲等至超时。
refresh_sudo() {
  if [ -n "${SUDO[*]:-}" ]; then
    echo "（刷新 sudo 凭据：如提示密码请在此终端输入）"
    if ! sudo -v; then
      log "警告：sudo 凭据刷新失败，后续捕获命令可能因密码过期失败（不会盲等，见各捕获文件）。"
      return 1
    fi
  fi
  return 0
}
# deep29 A-P2-15：版本行取 ccs-audit 行（首行是 $ <cmd>）
artifact_version_line() {
  grep -m1 '^ccs-audit' "$OUT_DIR/20-version.txt" 2>/dev/null || echo "（版本行未解析到，见 20-version.txt）"
}

# 跑一条命令，完整输出（stdout+stderr）和退出码都落盘，不截断。
# 只用于非交互命令；fix 是交互的，绝不走这里（提示会被重定向走，
# 用户看不见清单和确认问题，只能盲答）。
# 单项超时秒数（当前项由调用方设 CAPTURE_TIMEOUT，缺省 60）
CAPTURE_TIMEOUT=60
CURRENT_CAPTURE_PGID=""
run_timed() {
  if command -v timeout >/dev/null 2>&1; then
    # deep44 B-P1-1: NO setsid (new session breaks sudo
    # timestamp_type=tty matching and controlling tty).
    # Bash job control: background job gets its own PGID
    # in the SAME session with the same controlling tty,
    # so sudo timestamps stay valid and the group can
    # still be TERM/KILLed whole on timeout/interrupt.
    # wait stderr redirected to suppress job notification
    # (command stderr is inherited unchanged).
    set -m
    timeout -k 10 "$CAPTURE_TIMEOUT" "$@" &
    _pid=$!
    CURRENT_CAPTURE_PGID="$_pid"
    printf '%s\n' "$_pid" >"$OUT_DIR/.timed-pgid-current" 2>/dev/null || true
    wait "$_pid" 2>/dev/null
    _trc=$?
    set +m
    if [ "$_trc" -eq 124 ] || [ "$_trc" -eq 137 ]; then
      kill -TERM -"$_pid" 2>/dev/null || true
      sleep 2
      kill -KILL -"$_pid" 2>/dev/null || true
      _gw=0
      while kill -0 -"$_pid" 2>/dev/null && [ "$_gw" -lt 4 ]; do
        sleep 1; _gw=$((_gw + 1))
      done
      if kill -0 -"$_pid" 2>/dev/null; then
        echo "[警告: 超时进程组 $_pid 仍有残留进程，请手动检查]" >&2
      fi
    fi
    CURRENT_CAPTURE_PGID=""
    rm -f "$OUT_DIR/.timed-pgid-current" 2>/dev/null || true
    return "$_trc"
  else
    "$@"
  fi
}
# deep43 B-P1-4: artifact/scenario sha baseline recorded
# once at selection; re-verified before EVERY artifact
# execution (version/show-config/scan/forensics/dry-run/
# fix/scan-after). A swap after manifest check must not
# reach sudo execution; mismatch refuses and exit 6.
EXEC_SHA_MISMATCH=0
BASE_ARTIFACT_SHA=""
BASE_SCENARIO_SHA=""
verify_exec_inputs() {
  [ -n "$BASE_ARTIFACT_SHA" ] || return 0
  _va="$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)"
  _vs=""
  if [ -n "${SCENARIO_EXEC:-}" ] && [ -f "$SCENARIO_EXEC" ]; then
    _vs="$(sha256sum "$SCENARIO_EXEC" 2>/dev/null | cut -d' ' -f1)"
  elif [ -n "${SCENARIO:-}" ] && [ -f "$SCENARIO" ]; then
    _vs="$(sha256sum "$SCENARIO" 2>/dev/null | cut -d' ' -f1)"
  fi
  if [ "$_va" != "$BASE_ARTIFACT_SHA" ] || \
     { [ -n "$BASE_SCENARIO_SHA" ] && [ "$_vs" != "$BASE_SCENARIO_SHA" ]; }; then
    if [ "$EXEC_SHA_MISMATCH" -eq 0 ]; then
      EXEC_SHA_MISMATCH=1
      CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
      log "错误：产物/scenario 在核对后已被更换（sha256 与基线不一致），拒绝继续执行产物（防 TOCTOU sudo 执行被换文件），收集包 exit 6；请重跑。"
      if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
        FIX_REFUSED="产物/scenario sha256 与基线不一致（疑似被更换），fix 被拒绝，请重跑 --fix"
      fi
    fi
    return 1
  fi
  return 0
}
CAPTURE_WRITE_FAIL=0
SNAPSHOT_FAIL=0
SNAPSHOT_DETAIL=""
run_capture() {
  local name="$1"; shift
  local rc=127
  # deep43 B-P1-4: any capture that executes the artifact
  # re-verifies artifact/scenario sha first
  for _ga in "$@"; do
    if [ -n "${ARTIFACT:-}" ] && [ "$_ga" = "$ARTIFACT" ]; then
      if ! verify_exec_inputs; then
        printf '产物/scenario sha256 与基线不一致，拒绝执行（TOCTOU 防线）。\n' >"$OUT_DIR/$name.txt"
        return 126
      fi
      break
    fi
  done

  # deep22 P2-6：重定向失败（磁盘满等）显式判写盘失败计
  # exit 6，rc 本地化不残留旧值（旧口径 scan 文件缺失也可能
  # 判 rc 正常）。
  if ! {
    printf '$ %s\n' "$*"
    run_timed "$@"
    rc=$?
    if [ "$rc" -eq 124 ]; then
      printf '\n[超时 %s 秒已中断，以上为部分输出]\n' "$CAPTURE_TIMEOUT"
    fi
    printf '\n[exit code: %s]\n' "$rc"
  } >"$OUT_DIR/$name.txt" 2>&1; then
    CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
    log "警告：$name.txt 写盘失败（磁盘满/权限），本包不完整（收集包 exit 6）"
    return 126
  fi
  redact_inplace "$OUT_DIR/$name.txt" || true
  log "已收集 $name.txt"
  return "$rc"
}
# deep22 P2-6：快照单项失败计数进 summary 明示（不升 exit 6：
# crontab/apt 源等缺失属常见缺面；写盘失败才升 6）。
snap_capture() {
  run_capture "$@"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    SNAPSHOT_FAIL=$((SNAPSHOT_FAIL + 1))
    SNAPSHOT_DETAIL="$SNAPSHOT_DETAIL $1=$rc"
  fi
  return "$rc"
}

# 同 run_capture，但先 cd 到脚本目录，让 ccs-audit-out 落在脚本旁。
run_capture_here() {
  local name="$1"; shift
  local rc=127
  # deep43 B-P1-4: any capture that executes the artifact
  # re-verifies artifact/scenario sha first
  for _ga in "$@"; do
    if [ -n "${ARTIFACT:-}" ] && [ "$_ga" = "$ARTIFACT" ]; then
      if ! verify_exec_inputs; then
        printf '产物/scenario sha256 与基线不一致，拒绝执行（TOCTOU 防线）。\n' >"$OUT_DIR/$name.txt"
        return 126
      fi
      break
    fi
  done

  if ! {
    printf '$ (cd %s) %s\n' "$SCRIPT_DIR" "$*"
    ( cd "$SCRIPT_DIR" && run_timed "$@" )
    rc=$?
    if [ "$rc" -eq 124 ]; then
      printf '\n[超时 %s 秒已中断，以上为部分输出]\n' "$CAPTURE_TIMEOUT"
    fi
    printf '\n[exit code: %s]\n' "$rc"
  } >"$OUT_DIR/$name.txt" 2>&1; then
    CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
    log "警告：$name.txt 写盘失败（磁盘满/权限），本包不完整（收集包 exit 6）"
    return 126
  fi
  redact_inplace "$OUT_DIR/$name.txt" || true
  log "已收集 $name.txt"
  return "$rc"
}

# 打印文件路径+修改时间+大小；超过 1 天警告陈旧。
file_sha_prefix() {
  sha256sum "$1" 2>/dev/null | cut -c1-12
}
file_is_stale() {
  epoch="$(stat -c '%Y' "$1" 2>/dev/null || echo 0)"
  [ "$epoch" -gt 0 ] && [ $(($(date +%s) - epoch)) -gt 86400 ]
}
describe_file() {
  label="$1"; path="$2"
  mtime="$(stat -c '%y' "$path" 2>/dev/null || echo unknown)"
  size="$(stat -c '%s' "$path" 2>/dev/null || echo unknown)"
  log "$label：$path（修改时间 $mtime，大小 $size 字节，sha256 前缀 $(file_sha_prefix "$path")）"
  if file_is_stale "$path"; then
    log "警告：$label 已超过 1 天未修改，可能是陈旧文件，请确认它就是今天要用的那份！"
  fi
}
# scenario 有效性：非空且至少含一个已知声明键（空文件/ReadMe
# 原文改名/错平台文件都过不了 fix 门）。CRLF 容忍（键行匹配
# 不要求行尾），但明示提醒。
# deep20 P1-2/P2-6 + deep21 P2-6：已知键表与工具
# src/core/schema.c SCENARIO_KEYS 双向一致（63 键，deep33 A-P2-14 补六个特权组期望成员键，逐字
# 同步，含 mail_server/external_mail/allow_network；工具不消费的
# critical_services/no_account_baseline/authorized_admins/
# prohibited_software 已删除，写了会报未知键警告）。
KNOWN_SCENARIO_KEYS="authorized_users admins required_services required_software prohibited_items remote_access required_group_members required_groups weak_password_users root_authorized_keys required_shares rdp_requirement required_roles prohibited_roles required_features prohibited_features required_apps prohibited_apps allowed_services prohibited_services allowed_listeners allowed_everyone_paths repair_paths allowed_rules prohibited_rules allowed_extensions prohibited_extensions expected_default_browser expected_remote_desktop_users expected_backup_operators expected_power_users expected_account_operators expected_server_operators expected_print_operators expected_network_configuration_operators expected_hyperv_administrators expected_remote_management_users exempt_holders expected_block_rules exempt_rules exempt_volumes exempt_listeners allowed_debuggers allowed_appinit_dlls allowed_proxies allowed_dns_servers allowed_hosts allowed_shares allowed_paths exclusion_allowlist media_exempt_paths allowed_app_pools allowed_iis_sites operator_user reset_last_change reset_last_change_users allow_network external_mail mail_server required_cron_users required_at_users allow_autologin_user allow_guest"
KNOWN_SCENARIO_RE="$(printf '%s' "$KNOWN_SCENARIO_KEYS" | tr ' ' '|')"
# deep35 B-P2-6：终端净化——剥 C0 控制字符（含 ESC 转义，
# 防 scenario/dry-run 内容伪造确认屏），保留 tab/换行
sanitize_term() {
  # deep45 B-P2-11: also strip Unicode bidi controls and
  # zero-width chars (confirm-screen spoofing)
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys
d=sys.stdin.buffer.read().decode("utf-8","surrogateescape")
bad=set(range(0x202a,0x202f))|set(range(0x2066,0x206a))|set(range(0x200b,0x2010))|{0xfeff,0x061c}
sys.stdout.write("".join(c for c in d if ord(c) not in bad and (ord(c)>=0x20 or c in "\t\n")))'
  else
    tr -d '\000-\010\013-\037\177'
  fi
}
# deep38 P2：scenario/ReadMe/manifest 入包行级脱敏
# （同 ps1 口径：敏感键整行 RHS 脱敏、weak_password_users
# 与密码策略诊断名保留、命令行/URL/XML 凭据形态脱敏）；
# 原文件不动（工具仍读原文），只脱敏包内副本。
# 无 python3 或脱敏失败返回非零，调用方不拷原文、计错。
redact_copy() {
  # deep40 B-P2: refuse symlink source/destination
  [ -L "$1" ] && return 1
  [ -L "$2" ] && return 1
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - "$1" "$2" <<'PYEOF'
import re, sys
src, dst = sys.argv[1], sys.argv[2]
core = r'(?:password|passwd|passphrase|pwd|secret|token|credentials?|api[_-]?key|access[_-]?key|accesskey|private[_-]?key|privatekey|client[_-]?secret|connection[_-]?string|conn[_-]?str(?:ing)?|storepass|keypass|truststorepass|keystorepass|db[_-]?connection|two[_-]?factor|assertion|cpassword|defaultpassword|digitalproductid|productkey|productid|session[_-]?id|passcode|snmp[_-]?community|community|ntlm[_-]?hash|hash|recovery[_-]?code|backup[_-]?code|reset[_-]?code|mnemonic|laps|seed|mfa|totp|pepper|csrf|xsrf|nonce|code[_-]?verifier|saml(?:[_-]?(?:response|assertion))?|kerberos(?:[_-]?ticket)?|wpa[_-]?psk|密码|口令|密钥|令牌)'
bare = r'(?:key|session|jwt|cookie|authorization|pw|sig|signature|bearer|refresh|psk|pass|verification|ticket|salt|assertion|private)'
# deep43 A-P1-1: controlled camel compound table, same
# as ps1 (sessionCookie/keyValue/pinCode/... sensitive;
# sessionName/keyboard/monkey/hockey/compass not)
camel_head = r'(?:[Ss]ession|[Cc]ookie|[Kk]ey|[Jj]wt|JWT|[Ss]ignature|[Bb]earer|[Aa]uthorization|[Rr]efresh|[Pp]in|[Oo]tp|[Aa]uth|[Vv]erification|[Pp]sk|PSK|[Mm]fa|[Tt]otp|[Ss]nmp|[Nn]tlm|[Rr]ecovery|[Bb]ackup|[Rr]eset|[Hh]ash|[Aa]ccess|[Ll]ogin|[Ii]nvite|[Pp]airing|[Dd]evice|[Uu]ser|[Tt]icket|[Cc]onn|[Cc]onnection|[Pp]rivate)'
camel_suffix = r'(?:Value|Code|Header|Material|Cookie|Key|Token|Secret|Id|ID|String|Str|Data|Text|Hash|Digest)'
np_ = r'(?:[A-Za-z0-9_-]*?' + core + r'[A-Za-z0-9_-]*|[A-Za-z0-9_-]*?[_.-](?:session|cookie|jwt|pw|sig|bearer|refresh|psk|ticket|salt|auth|pin|otp|mfa|totp)(?:$|[_.-][A-Za-z0-9_-]*|\d*)|(?:authkey|masterkey|encryptionkey|pincode|authcode|sessioncookie|sessionid|privatekey|apikey|accesstoken|refreshtoken|bearertoken)[A-Za-z0-9_-]*|[A-Za-z0-9_-]*?[_.-]pass(?:[_.-][A-Za-z0-9_-]*|\d*)?|(?-i:[A-Za-z0-9_-]*?Pass\d*)|(?-i:[A-Z0-9_-]*?PASS\d*)|[A-Za-z0-9_-]*?[_.-]key(?:[_.-][A-Za-z0-9_-]*|\d*)?|(?-i:[a-z][A-Za-z0-9_-]*?Key(?:\d*|[_.-][A-Za-z0-9_-]*)?)|[A-Za-z0-9_-]*?(?-i:' + camel_head + camel_suffix + r')\d*|[A-Za-z0-9_-]*?(?:session|cookie|key|jwt|signature|bearer|authorization|refresh|pin|otp|auth|verification|psk)[_.-](?:value|code|header|material|cookie|key|token|secret|id|string|data|text|hash|digest)\d*|[a-z][A-Za-z0-9]*?(?-i:Session|Cookie|Jwt|JWT|Bearer|Refresh|Signature|Authorization|Pin|Otp|Auth|Psk|Key|Verification)|' + bare + r')'
excl_core = r'(?:operator_user|authorized_users|admins|required_[a-z_]+|prohibited_[a-z_]+|weak_password_users|(?:minimum|maximum|min|max)?password(?:age|length|historysize|historycount|complexity)|cleartextpassword|[\w-]*password[\s-]?(?:policy|settings)|password(?:neverexpires|lastset|required|expires)|usermaychangepassword|weak_password_users|[\w-]*credential\s?guard|[\w-]*credential\s?providers?|Se\w*Privilege)'
excl = r'(?!' + excl_core + r'\b)'
excl_re = re.compile(r'^' + excl_core + r'$', re.I)
sens_re = re.compile(core, re.I)
def sensitive_key(k):
    if excl_re.match(k):
        return False
    if re.search(r'password(?:policy|settings)$|credentialguard$|credentialproviders?$', k, re.I):
        return False
    if re.match(r'(?i)^(?:auth|pin|otp|mfa|totp)$', k):
        return True
    if re.search(r'(?i)[_.-](?:session|cookie|jwt|pw|sig|bearer|refresh|psk|ticket|salt|auth|pin|otp|mfa|totp)(?:$|[_.-]|\d)', k):
        return True
    if re.match(r'(?i)^(?:authkey|masterkey|encryptionkey|pincode|authcode|sessioncookie|sessionid|privatekey|apikey|accesstoken|refreshtoken|bearertoken)', k):
        return True
    if re.search(r'(?i)(?:^|[_.-])' + bare + r'(?:$|[_.-]|\d)', k):
        return True
    if re.search(r'(?:^|[_.-])(?-i:' + camel_head + r'(?:' + camel_suffix + r'|(?i:[_.-](?:value|code|header|material|cookie|key|token|secret|id|string|data|text|hash|digest)))(?:$|\d|[_.-]))', k):
        return True
    if re.search(r'(?:^|[_.-])(?-i:' + camel_head + r'(?:$|\d))', k):
        return True
    if re.search(r'(?-i:[a-z0-9](?:Session|Cookie|Key|Jwt|JWT|Signature|Bearer|Authorization|Refresh|Pin|Otp|Auth|Verification|Psk|PSK)(?:' + camel_suffix + r')?(?:$|\d|[_.-]))', k):
        return True
    if re.search(r'(?-i:[A-Z]PASS(?:$|\d|[_.-]))', k):
        return True
    return bool(sens_re.search(k) or re.search(r'(?:^|[_.-])pass(?:$|[_.-]|\d)', k, re.I) or re.search(r'(?:^|[_.-])key(?:$|[_.-]|\d)', k, re.I) or re.search(r'(?-i:[a-z]Key(?:$|\d|[_.-]))', k) or re.search(r'(?-i:[a-z]Pass(?:$|\d|[_.-]))', k))
def redact(t):
    m = re.match(r'^(\s*)([A-Za-z_][A-Za-z0-9_-]*)\s*=', t)
    if m and sensitive_key(m.group(2)):
        return m.group(1) + m.group(2) + ' = (已脱敏)'
    # deep52 A-P1-9/B-P2-4: positional password carriers
    # FIRST (generic rules would redact the option/user
    # and leak the real password); same table as ps1
    t = re.sub(r'(?i)(\bhtpasswd\b[^\r\n]*?\s-(?=[A-Za-z]*b)(?=[A-Za-z]*n)[A-Za-z]+\s+\S+\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bhtpasswd\b[^\r\n]*?\s-(?=[A-Za-z]*b)(?![A-Za-z]*n)[A-Za-z]+\s+\S+\s+\S+\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:mongosh|mongo|sqlcmd)\b[^\r\n]*?\s-[pP]\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\baz\s+login\b[^\r\n]*?\s-p\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:sqlplus|impdp|expdp|sqlldr)\b[^\r\n]*?\s[^\s/@]+/)(?:"[^"]*"|[^\s@]+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\brman\b[^\r\n]*?\btarget\s+[^\s/@]+/)(?:"[^"]*"|[^\s@]+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:echo|printf)\b)[^\r\n|]*?(\|\s*(?:sudo\s+)?(?:docker\s+login\b[^\r\n|]*--password-stdin|kinit\b|passwd\s+--stdin|chpasswd\b))', r'\1 (已脱敏) \2', t)
    t = re.sub(r'(?i)(\b(?:zip|unzip)\b[^\r\n]*?\s-P\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:7z|7za|7zr|rar|unrar)\b[^\r\n]*?\s-p)(?=\S)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:ldapsearch|ldapmodify|ldapadd|ldapdelete|ldapcompare)\b[^\r\n]*?\s-w\s*)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bsmbclient\b[^\r\n]*?\s-U\s*[^\s%]+%)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bsmbclient\s+\S+\s+)(?!-)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:snmpwalk|snmpget|snmpbulkwalk|snmpbulkget|snmpset|snmptranslate|snmptable|snmpnetstat|snmpdelta|snmpdf|snmpstatus)\b[^\r\n]*?\s-c\s*)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    # deep50 B-P1-6: ConvertTo-SecureString before generic
    # -Password (parenthesized plaintext must not survive)
    t = re.sub(r'(?i)(\bConvertTo-SecureString\b[^\r\n]*?\s-String(?:[:=]|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force))*\s+)(?!-)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    # deep48 A-P1-5: two-word label, same table as ps1
    t = re.sub(r'(?i)(\b' + excl + r'(?:' + np_ + r'|key|password|passwd|pwd|token|secret|credential|auth|pin|otp|session|cookie|jwt|bearer|psk)[ \t]+(?:content|hint|value|values|data|material|text|string|code)\s*[:=：＝]\s*)[^\r\n]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:authorization|cookie)\s*[:=]\s*)[^\r\n]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b' + excl + np_ + r'"?\s*[:=：＝]\s*)(?:"(?:\\.|[^"\\])*"|\'[^\']*\'|[^\r\n]+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(--' + excl + np_ + r'(?:=|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\s-' + excl + np_ + r'(?:[:=]|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\s/' + excl + np_ + r'(?:[:=]|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?is)(<((?:[\w.-]+:)?' + excl + np_ + r')(?:\s[^>]*)?>)(?:<!\[CDATA\[.*?\]\]>|(?:(?!</\2>).)*?)(</\2>)', r'\1(已脱敏)\3', t)
    t = re.sub(r'(?i)(\bcurl\b[^\r\n]*?\s-u\s+[^:\s]+:)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(--user(?:=|\s+)[^:\s]+:)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnet\s+use\s+(?:[A-Za-z]:|\*)\s+\\\\\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnet\s+use\s+\\\\\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnet\s+user\s+/add\s+\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnet\s+user\s+\S+\s+)(?![/\-])(?:"[^"]*"|\S+)(\s+/add\b)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(\b(?:dsadd|dsmod)\b[^\r\n]*?\s-pwd\s+)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnet\s+user\s+(?!/add\b)\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b' + excl + r'(?:password|passwd|pwd)\s+is\s+).*$', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)([?&](?:key|auth|sig|signature|access[_-]?token|api[_-]?key)=)[^&\s"\'<>]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bAuthorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]+', r'\1(已脱敏)', t)
    # dh: bare Basic / Kerberos / LDAP hash shapes
    t = re.sub(r'(?i)(\bBasic\s+)[A-Za-z0-9+/]{8,}={0,2}\b', r'\1(已脱敏)', t)
    t = re.sub(r'\$krb5(?:tgs|pa|asrep)\$[^:\s]+', '(已脱敏哈希)', t)
    t = re.sub(r'(?i)\{(?:SSHA|SHA|CRYPT|MD5|SMD5)\}[^\s]+', '(已脱敏哈希)', t)
    t = re.sub(r'(?i)((?:key|token|secret|password|passwd|credential)[^\r\n]{0,24}?)(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])', r'\1(已脱敏64hex)', t)
    # deep43 A-P2-2: ProxyServer userinfo without scheme
    t = re.sub(r'(?i)(\bProxyServer\s*[:=]\s*(?:[A-Za-z]+\s*=\s*)?)[^@\s;]+(@)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(://[^:/@\s]+:)[^@\s]+(@)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(://:)[^@\s]+(@)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(\bcmdkey\b[^"\r\n]*?/pass:)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bschtasks\b[^"\r\n]*?\s/rp\s+)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)("' + excl + np_ + r'"\s*:\s*")(?:\\.|[^"\\])*(")', r'\1(已脱敏)\2', t)
    # deep41 B-P2: single-quote JSON same table as ps1
    t = re.sub(r"(?i)('" + excl + np_ + r"'\s*:\s*')[^']*(')", r'\1(已脱敏)\2', t)
    # deep39 A-P1-4 same table as ps1
    t = re.sub(r'(?i)(\bcurl\b[^\r\n]*?\s-u)(?![\s\-])([^:\s"\']+:)(?:"[^"]*"|\S+)', r'\1\2(已脱敏)', t)
    t = re.sub(r'(?i)(\b' + excl + r'(?:password|passwd|pwd)\s+is\s*:?\s*).*$', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnet\s+use\s+(?:[A-Za-z]:|\*)?\s*\\\\\S+(?:\s+/[A-Za-z]+(?::\S*)?)*\s+)(?![/\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bschtasks\b[^"\r\n]*?\s/rp[:=]\s*)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bgpresult\b[^\r\n]*?\s/p(?:[:=]|\s+))(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bConvertTo-SecureString\b[^\r\n]*?\s-String\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bConvertTo-SecureString\b[^\r\n]*?\s-String[:=])(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force))*\s+)(?!-)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bAuthorization\s*:?\s+Token\s*:?\s+)[A-Za-z0-9._~+/=-]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)([?&](?:key|auth|sig|signature|access[_-]?token|api[_-]?key|session|code|token|password|passwd|secret|session[_-]?id|passcode|jwt|cookie|pw|bearer|refresh|authorization)=)[^&\s"\'<>]+', r'\1(已脱敏)', t)
    # XML add key/value, name/value, sensitive value attr, name-attr text
    ns = r'(?:[\w.-]+:)?'
    t = re.sub(r'(?i)(<' + ns + excl + np_ + r'\b[^>]*\bvalue\s*=\s*")[^"]*(")', r'\1(已脱敏)\2', t)
    t = re.sub(r"(?i)(<" + ns + excl + np_ + r"\b[^>]*\bvalue\s*=\s*')[^']*(')", r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(<[^>]*\bkey\s*=\s*["\']' + excl + np_ + r'["\'][^>]*\bvalue\s*=\s*["\'])[^"\']*(["\'])', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(<[^>]*\bvalue\s*=\s*["\'])[^"\']*(["\'][^>]*\bkey\s*=\s*["\']' + excl + np_ + r'["\'])', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?is)(<' + ns + r'Name>\s*' + excl + np_ + r'\s*</' + ns + r'Name>\s*<' + ns + r'Value[^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</' + ns + r'Value>)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?is)(<([\w.-]+)(?:\s[^>]*)?\bname\s*=\s*["\']' + excl + np_ + r'["\'][^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</\2>)', r'\1(已脱敏)\3', t)
    t = re.sub(r'(?is)(<([\w.-]+)(?:\s[^>]*)?\bkey\s*=\s*["\']' + excl + np_ + r'["\'][^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</\2>)', r'\1(已脱敏)\3', t)
    # deep40 A-P1-7 same table: Cookie/Authorization
    # any scheme/XML comments
    t = re.sub(r'(?i)(\b(?:Set-)?Cookie\s*:\s*)[^\r\n]+', r'\1(已脱敏)', t)
    # deep41 A-P1-4: Authorization whole value (Digest
    # response= must not survive), plink -pw, short names
    t = re.sub(r'(?i)((?:^|\s)-(?:EncodedCommand|enc|ec|e)(?:\s+|:))[A-Za-z0-9+/=]{8,}', r'\1(已脱敏)', t)
    t = re.sub(r'(://)[^/@\s:]+@', r'\1(已脱敏)@', t)
    t = re.sub(r'(?i)\b(password|passwd|pwd)(\s+(?:for\s+\S+|\([^)]*\)|\[[^]]*\]))\s*(?:->|-|:)?\s*\S+', r'\1\2: (已脱敏)', t)
    t = re.sub(r'(?i)\b(password|passwd|pwd)\s*(?:->)\s*\S+', r'\1 -> (已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:Proxy-)?Authorization\s*:\s*[A-Za-z])[^\r\n]*', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:Proxy-)?Authorization\s*:\s*)[^\r\n]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:plink|pscp|psftp)\b[^\r\n]*?\s-pw(?:[:=]|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\s-pw(?:[:=]|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    # deep44 B-P2-7: attached -p password + shadow hash
    t = re.sub(r'(?i)(\b(?:mysql|mariadb|mysqldump|sshpass|docker\s+login)\b[^\r\n]*?\s-p)(?!\s)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'\$[156y]\$[^:\s]+', '(已脱敏哈希)', t)
    t = re.sub(r'\$2[aby]\$[^:\s]+', '(已脱敏哈希)', t)
    # deep45 B-P2-10: argon2/scrypt/NT hash/token shapes
    t = re.sub(r'\$argon2(?:id|i|d)\$[^:\s]+', '(已脱敏哈希)', t)
    t = re.sub(r'\$7\$[^:\s]+', '(已脱敏哈希)', t)
    t = re.sub(r'\$(?:apr1|sha1)\$[^:\s]+', '(已脱敏哈希)', t)
    t = re.sub(r'(?m)^([A-Za-z_][A-Za-z0-9_-]*:)[./0-9A-Za-z]{13}(?=:)', r'\1(已脱敏哈希)', t)
    t = re.sub(r'(?i)(\bopenssl\s+enc\b[^\r\n]*?\s-k\s+)(?:\"[^\"]*\"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bvault\s+login\s+)(?!-)(?:\"[^\"]*\"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    # deep46 A-P1-6: Chinese copula + Oracle carriers
    t = re.sub(r'(?i)((?:密码|口令|密钥|令牌|password|passwd|pwd)\s*(?:为|是)\s*).*$', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:sqlplus|impdp|expdp|sqlldr)\b[^\r\n]*?\s\S+?/)(?:"[^"]*"|[^\s@]+)(@)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?i)(\brman\b[^\r\n]*?\btarget\s+\S+?/)(?:"[^"]*"|[^\s@]+)(@)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(?is)(<[^>]*\bN\s*=\s*"(?:[\w.-]+:)?' + excl + np_ + r'"[^>]*>)(?:<!\[CDATA\[.*?\]\]>|(?:(?!</).)*?)(</[\w.-]+>)', r'\1(已脱敏)\2', t)
    # deep47 A-P1-6/A-P2-8 same table as ps1
    t = re.sub(r'(?i)(\brasdial\b\s+\S+\s+\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:ldifde|csvde)\b[^\r\n]*?\s-b\s+\S+\s+\S+\s+)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bnetdom\b[^\r\n]*?\s/(?:pd|po)(?:[:=]|\s+))(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:signtool|pvk2pfx|makecert)\b[^\r\n]*?\s/(?:p|po)(?:[:=]|\s+))(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bredis-cli\b[^\r\n]*?\s-a\s+)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bredis-cli\b[^\r\n]*?\s-a)(?=[^\s\-])(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    # deep50 B-P1-6: positional password carriers
    t = re.sub(r'(?i)(\bansible-vault\s+encrypt_string\b(?:\s+--(?:name|vault-id|vault-password-file|encrypt-vault-id|stdin-name)(?:=\S+|\s+\S+)|\s+--show-input)*\s+)(?!--)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bhtpasswd\b[^\r\n]*?\s-[A-Za-z]*b[A-Za-z]*\s+\S+\s+)(?:"[^"]*"|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:echo|printf)\b)[^\r\n|]*?(\|\s*(?:sudo\s+)?(?:passwd\s+--stdin|chpasswd)\b)', r'\1 (已脱敏) \2', t)
    t = re.sub(r'(?i)(\b(?:sshpass|docker\s+login)\b[^\r\n]*?\s-p\s+).*$', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:mysql|mariadb|mysqldump)\b[^\r\n]*?\s-p\s+)(?:\"[^\"]*\"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bopenssl\s+passwd\b(?:\s+-\S+)*\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bmkpasswd\b(?:\s+-(?:m|S|R)\s+\S+|\s+-\S+)*\s+)(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\b(?:useradd|usermod|adduser)\b[^\r\n]*?\s(?:-p|--password)(?:=|\s+))(?:"[^"]*"|\'[^\']*\'|\S+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\bchpasswd\b[^\r\n]*?<<<\s*[\'"]?[A-Za-z_][A-Za-z0-9_-]*:)[^\'"\s]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)(\becho\s+[\'"]?[A-Za-z_][A-Za-z0-9_-]*:)(?!//)[^\s\'"]+(\s*>>?)', r'\1(已脱敏)\2', t)
    t = re.sub(r'(https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/)[A-Za-z0-9]+', r'\1(已脱敏)', t)
    t = re.sub(r'(https://(?:discord\.com|discordapp\.com)/api/webhooks/\d+/)[A-Za-z0-9_\-]+', r'\1(已脱敏)', t)
    t = re.sub(r'(?:glpat-[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-]{10,}|AIza[A-Za-z0-9_\-]{20,})', '(已脱敏令牌)', t)
    # deep48 A-P1-7/A-P2: bare tokens + DPAPI prefix
    t = re.sub(r'(?:[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_\-]{20,}|dckr_pat_[A-Za-z0-9_\-]{16,})', '(已脱敏令牌)', t)
    t = re.sub(r'AQAAANCMnd8[A-Za-z0-9+/=]{16,}', '(已脱敏DPAPI)', t)
    t = re.sub(r'\b(?:ASIA[0-9A-Z]{16}|xapp-[A-Za-z0-9-]{10,})\b', '(已脱敏令牌)', t)
    t = re.sub(r'\b\d{8,10}:[A-Za-z0-9_-]{35}\b', '(已脱敏令牌)', t)
    t = re.sub(r'(?m)^([^:\s]+:\d+:[^:\s]+:[^:\s]+:)(\S+)$', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)([#;](?:access_token|id_token|refresh_token|jsessionid)=)[^&;\s"\']+', r'\1(已脱敏)', t)
    t = re.sub(r'\bgh[pousr]_[A-Za-z0-9]{20,}\b', '(已脱敏令牌)', t)
    # deep46 B-P2-7: provenance hex placeholder round-trip
    _prov = []
    def _prov_sub(m):
        _prov.append(m.group(2))
        return m.group(1) + 'PROVHEX%dPLACEHOLDER' % (len(_prov) - 1) + m.group(3)
    t = re.sub(r'(?i)("(?:source_commit|source_tree|full_build_input|sha256)"\s*:\s*")([0-9a-fA-F]{32,128})(")', _prov_sub, t)
    t = re.sub(r'(?i)(\bThumbprint\s*[:=]\s*"?)([0-9a-fA-F]{40})("?)', _prov_sub, t)
    t = re.sub(r'(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])', '(已脱敏32hex)', t)
    t = re.sub(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b', '(已脱敏JWT)', t)
    t = re.sub(r'\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AGE-SECRET-KEY-[A-Z0-9]{20,})\b', '(已脱敏令牌)', t)
    t = re.sub(r'(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])', '(已脱敏40hex)', t)
    t = re.sub(r'(?i)\b01000000d08c[0-9a-fA-F]{40,}\b', '(已脱敏DPAPI)', t)
    t = re.sub(r'(?<![0-9a-fA-F])[0-9a-fA-F]{96,}(?![0-9a-fA-F])', '(已脱敏长hex)', t)
    for _pi, _pv in enumerate(_prov):
        t = t.replace('PROVHEX%dPLACEHOLDER' % _pi, _pv)
    t = re.sub(r'(?i)(\b(?:auth|pin|otp|mfa|totp)\s*[:=：＝]\s*)(?:"[^"]*"|\'[^\']*\'|[^\s;,]+)', r'\1(已脱敏)', t)
    t = re.sub(r'(?i)("(?:auth|pin|otp|mfa|totp)"\s*:\s*")(?:\\.|[^"\\])*(")', r'\1(已脱敏)\2', t)
    t = re.sub(r"(?i)('(?:auth|pin|otp|mfa|totp)'\s*:\s*')[^']*(')", r'\1(已脱敏)\2', t)
    t = re.sub(r'(?is)(<!--)(.*?)(-->)', r'\1(已脱敏)\3', t)
    # bare sensitive name + space value
    t = re.sub(r'(?i)(\b' + excl + np_ + r'[ \t]+)(?!(?:policy|settings|guard|providers?|must|never|expires|age|length|history|complexity|required|validation|authentication|is|for|the|and|of|to|in|on|not|no|yes|true|false|enabled|disabled|value|values|path|valid|invalid|signed|unsigned|name|names|type|status|size|count|exists|missing|found)\b)(?:"[^"]*"|\'[^\']*\'|[^\s;,]+)', r'\1(已脱敏)', t)
    return t
def residual_bad(lines):
    for rl in lines:
        chk = re.sub(r'\(已脱敏[^)]*\)', '\x01', rl)
        chk = re.sub(r'(?i)' + excl_core, ' ', chk)
        chk = re.sub(r'(?i)\b(?:password|passwd|pwd|credential)s?\s+(?:policy|settings|guard|providers?|must|never|expires|age|length|history|complexity|required|validation)\b', ' ', chk)
        if re.search(r'(?i)\b' + excl + np_ + r'"?\s*[:=：＝]\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)(?:密码|口令|密钥|令牌|password|passwd|pwd)\s*(?:为|是)\s*(?!\x01)\S', chk): return True
        if not re.search(r'(?i)source_commit|source_tree|full_build_input|sha256', chk) and re.search(r'(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])|(?i:\b01000000d08c[0-9a-fA-F]{40,}\b)', chk): return True
        if re.search(r'(?i)\b(?:sqlplus|impdp|expdp|rman|sqlldr)\b[^\r\n]*\s\S+/(?!\x01)[^\s@]+@', chk): return True
        if re.search(r'(?i)\b(?:auth|pin|otp|mfa|totp)\s*[:=]\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\s-pw(?:[:=]|\s+)(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:mysql|mariadb|mysqldump|sshpass|docker\s+login)\b[^\r\n]*?\s-p(?!\s)(?!\x01)\S', chk): return True
        if re.search(r'\$[156y]\$|\$2[aby]\$|\$argon2|\$7\$', chk): return True
        if re.search(r'(?i)\bBasic\s+(?!\x01)[A-Za-z0-9+/]{8,}={0,2}\b', chk): return True
        if re.search(r'\$krb5(?:tgs|pa|asrep)\$|(?i:\{(?:SSHA|SHA|CRYPT|MD5|SMD5)\})', chk): return True
        if re.search(r'://[^/@\s]+:(?!\x01)[^@\s]+@', chk): return True
        if re.search(r'://:(?!\x01)[^@\s]+@', chk): return True
        if re.search(r'(?i)\bBearer\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)(?:--|\s-|\s/)' + excl + np_ + r'(?:[:=]|\s+)(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:password|passwd|pwd)\s+is(?:\s*:\s*|\s+)(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bAuthorization\s*:\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:Set-)?Cookie\s*:\s*(?!\x01)\S', chk): return True
        if re.search(r'(?is)<!--.*(?:password|passwd|secret|token|credential)', chk): return True
        if re.search(r'(?i)[?&](?:session|code|token|key|auth|sig|signature|password|secret|session_id|passcode|jwt|cookie|pw|bearer|refresh|authorization|psk|pin|otp|verification_code|auth_code)=(?!\x01)[^&\s"\']+', chk): return True
        if re.search(r'(?i)\bConvertTo-SecureString\b[^\r\n]*\s(?!-)(?!\x01)\S', chk): return True
        if re.search(r'(?i)(?:glpat-[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-]{10,}|AIza[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,})', chk): return True
        if re.search(r'(?i)\brasdial\s+\S+\s+\S+\s+(?!\x01)[^/\s]\S*', chk): return True
        if re.search(r'(?i)\b(?:ldifde|csvde)\b[^\r\n]*\s-b\s+\S+\s+\S+\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bnetdom\b[^\r\n]*\s/(?:pd|po)(?:[:=]|\s+)\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:signtool|pvk2pfx|makecert)\b[^\r\n]*\s/(?:p|po)(?:[:=]|\s+)\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bredis-cli\b[^\r\n]*\s-a\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:' + np_ + r'|key|password|passwd|pwd|token|secret|credential|auth|pin|otp|session|cookie|jwt|bearer|psk)[ \t]+(?:content|hint|value|values|data|material|text|string|code)\s*[:=：＝]\s*(?!\x01)\S', chk): return True
        if re.search(r'(?:[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_\-]{20,}|dckr_pat_[A-Za-z0-9_\-]{16,}|AQAAANCMnd8[A-Za-z0-9+/=]{16,})', chk): return True
        if re.search(r'\b(?:ASIA[0-9A-Z]{16}|xapp-[A-Za-z0-9-]{10,})\b', chk): return True
        if re.search(r'\b\d{8,10}:[A-Za-z0-9_-]{35}\b', chk): return True
        if re.search(r'(?i)[#;](?:access_token|id_token|refresh_token|jsessionid)=(?!\x01)[^&;\s]+', chk): return True
        # deep50 B-P1-6: residual parity with ps1 + new carriers
        if re.search(r'(?i)\b(?:auth|pin|otp|mfa|totp|hash|seed|mnemonic|laps|community)\s*[:=]\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:' + bare + r')\s*[:=]\s*(?!\x01)(?!HKLM|HKCU|HKCR|HKU|HKEY)\S', chk): return True
        if re.search(r'(?i)\b(?:net\s+use|schtasks|gpresult|curl)\b[^\r\n]*\s/(?:rp|p)[:=]?\s*(?!\x01)\S', chk): return True
        if re.search(r'\$(?:1|5|6|y|2[aby])\$[^\s:]+', chk): return True
        if re.search(r'(?i)\bansible-vault\s+encrypt_string\b(?:\s+--(?:name|vault-id|vault-password-file|encrypt-vault-id|stdin-name)(?:=\S+|\s+\S+)|\s+--show-input)*\s+(?!-)(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:echo|printf)\b[^\r\n|]*?(?!\x01)\S[^\r\n|]*?\|\s*(?:sudo\s+)?(?:passwd\s+--stdin|chpasswd)\b', chk) and '\x01' not in chk: return True
        if re.search(r'(?i)\b(?:sshpass|docker\s+login)\b[^\r\n]*\s-p\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bopenssl\s+passwd\b(?:\s+-\S+)*\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bmkpasswd\b(?:\s+-(?:m|S|R)\s+\S+|\s+-\S+)*\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:useradd|usermod|adduser)\b[^\r\n]*\s(?:-p|--password)(?:=|\s+)(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bchpasswd\b[^\r\n]*<<<\s*[\'"]?[A-Za-z_][A-Za-z0-9_-]*:(?!\x01)\S', chk): return True
        if re.search(r'https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/(?!\x01)[A-Za-z0-9]+', chk): return True
        if re.search(r'https://(?:discord\.com|discordapp\.com)/api/webhooks/\d+/(?!\x01)[A-Za-z0-9_\-]+', chk): return True
        if re.search(r'(?i)\bhtpasswd\b[^\r\n]*\s-[A-Za-z]*b[A-Za-z]*\s+\S+\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:echo|printf)\s+(?!\x01)\S+\s*\|\s*(?:sudo\s+)?passwd\s+--stdin\b', chk): return True
        # deep52 A-P1-9/B-P2-4 residual carrier parity
        if re.search(r'(?i)\bhtpasswd\b[^\r\n]*\s-(?=[A-Za-z]*b)(?=[A-Za-z]*n)[A-Za-z]+\s+\S+\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bhtpasswd\b[^\r\n]*\s-(?=[A-Za-z]*b)(?![A-Za-z]*n)[A-Za-z]+\s+\S+\s+\S+\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:mongosh|mongo|sqlcmd)\b[^\r\n]*\s-[pP]\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\baz\s+login\b[^\r\n]*\s-p\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:sqlplus|impdp|expdp|sqlldr)\b[^\r\n]*\s[^\s/@]+/(?!\x01)[^\s@]+', chk): return True
        if re.search(r'(?i)\brman\b[^\r\n]*\btarget\s+[^\s/@]+/(?!\x01)[^\s@]+', chk): return True
        if re.search(r'(?i)\b(?:echo|printf)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:docker\s+login\b[^\r\n|]*--password-stdin|kinit\b)', chk) and '\x01' not in chk: return True
        if re.search(r'(?i)\b(?:zip|unzip)\b[^\r\n]*\s-P\s+(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:7z|7za|7zr|rar|unrar)\b[^\r\n]*\s-p(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:ldapsearch|ldapmodify|ldapadd|ldapdelete|ldapcompare)\b[^\r\n]*\s-w\s*(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bsmbclient\b[^\r\n]*\s-U\s*[^\s%]+%(?!\x01)\S', chk): return True
        if re.search(r'(?i)\bsmbclient\s+\S+\s+(?!-)(?!\x01)\S', chk): return True
        if re.search(r'(?i)\b(?:snmpwalk|snmpget|snmpbulkwalk|snmpbulkget|snmpset|snmptranslate|snmptable|snmpnetstat|snmpdelta|snmpdf|snmpstatus)\b[^\r\n]*\s-c\s*(?!\x01)\S', chk): return True
    return False
import os as _os
_truncated = False
with open(src, 'rb') as f:
    _raw = f.read(64 * 1024 * 1024 + 2)
    if _raw.startswith(b'\xff\xfe') or _raw.startswith(b'\xfe\xff'):
        _data = _raw.decode('utf-16', errors='replace')
    elif len(_raw) > 3 and _raw[1:2] == b'\x00' and _raw[3:4] == b'\x00':
        _data = _raw.decode('utf-16-le', errors='replace')
    elif len(_raw) > 3 and _raw[0:1] == b'\x00' and _raw[2:3] == b'\x00':
        _data = _raw.decode('utf-16-be', errors='replace')
    else:
        _data = _raw.decode('utf-8', errors='surrogateescape')
    if len(_raw) > 64 * 1024 * 1024:
        _truncated = True
    if len(_data) > 64 * 1024 * 1024:
        _data = _data[:64 * 1024 * 1024]
    lines = _data.splitlines()
out_lines = []
# deep43 A-P2-1: multi-line state (PEM private key block,
# YAML block scalar under sensitive key), same as ps1
pem = False
yaml_indent = None
pending = False
pending_indent = 0
quote_pending = False
xml_tag = None
toml_triple = False
for line in lines:
    if pem:
        if re.search(r'-----END [^-]*(?:PRIVATE KEY(?: BLOCK)?|STATIC KEY)-----', line) or re.match(r'\s*Private-MAC:', line):
            pem = False
            out_lines.append('(已脱敏 PEM 私钥块结束)')
        else:
            out_lines.append('(已脱敏)')
        continue
    if re.search(r'-----BEGIN [^-]*(?:PRIVATE KEY(?: BLOCK)?|STATIC KEY)-----', line) or re.match(r'\s*PuTTY-User-Key-File-\d+:', line):
        pem = True
        out_lines.append('(已脱敏 PEM 私钥块)')
        continue
    if yaml_indent is not None:
        if line.strip() == '':
            out_lines.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        if indent > yaml_indent:
            out_lines.append(' ' * indent + '(已脱敏)')
            continue
        yaml_indent = None
    if quote_pending:
        # dh: unclosed quoted sensitive value continuation
        if len(re.findall(r'(?<!\\)"', line)) % 2 == 1:
            quote_pending = False
        out_lines.append('(已脱敏)')
        continue
    if pending:
        if not line.strip():
            out_lines.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        if indent > pending_indent:
            # dh: nested mapping under sensitive key
            out_lines.append(' ' * indent + '(已脱敏)')
            continue
        if re.match(r'\s*-\s+\S', line) or re.match(r'\s*"[^"]*"\s*,?\s*$', line):
            out_lines.append(re.sub(r'^(\s*(?:-\s+)?)\S.*$', r'\1(已脱敏)', line))
            continue
        pending = False
        if not re.match(r'\s*"?[\w .-]+"?\s*[:=]', line):
            out_lines.append(re.sub(r'^(\s*)\S.*$', r'\1(已脱敏)', line))
            continue
    if xml_tag:
        if re.search(r'</' + re.escape(xml_tag) + r'\s*>', line, re.I):
            xml_tag = None
            out_lines.append('(已脱敏)')
        else:
            out_lines.append('(已脱敏)')
        continue
    if toml_triple:
        if '"""' in line or "'''" in line:
            toml_triple = False
        out_lines.append('(已脱敏)')
        continue
    m_xml = re.match(r'\s*<((?:[\w.-]+:)?[\w.-]*(?:password|passwd|secret|token|credential|apiKey|privateKey|auth)[\w.-]*)(?:\s[^>]*)?>\s*$', line, re.I)
    if m_xml:
        xml_tag = m_xml.group(1)
        out_lines.append(re.sub(r'(<[^>\s]+)(?:\s[^>]*)?(>)', r'\1\2', line))
        continue
    m_xml2 = re.search(r'<((?:[\w.-]+:)?[\w.-]*(?:password|passwd|secret|token|credential|apiKey|privateKey|auth)[\w.-]*)(?:\s[^>]*)?>(?!\s*</)', line, re.I)
    if m_xml2 and not re.search(r'</' + re.escape(m_xml2.group(1)) + r'\s*>', line, re.I):
        # dh: sensitive open tag with same-line text, unclosed
        xml_tag = m_xml2.group(1)
        out_lines.append(re.sub(r'(<[^>\s]+)(?:\s[^>]*)?>.*$', r'\1>(已脱敏)', line))
        continue
    if re.search(r'(?i)\b' + excl + np_ + r'\"?\s*[:=]\s*[\[{]\s*$', line):
        pending = True
        pending_indent = len(line) - len(line.lstrip())
        out_lines.append(redact(line))
        continue
    if re.search(r'(?i)\b' + excl + np_ + r'\s*=\s*(?:\"\"\"|\'\'\')', line) and line.count('\"\"\"') < 2 and line.count("\'\'\'") < 2:
        toml_triple = True
        out_lines.append(redact(line))
        continue
    if re.search(r'(?i)\b(?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic)\s*$', line):
        pending = True
        pending_indent = len(line) - len(line.lstrip())
        out_lines.append(redact(line))
        continue
    if re.search(r'(?i)\b' + excl + np_ + r'\"?\s*[:=]\s*$', line):
        pending = True
        pending_indent = len(line) - len(line.lstrip())
        out_lines.append(redact(line))
        continue
    if re.search(r'(?i)password|passwd|secret|token|credential', line) and re.search(r'[:=]\s*"', line) and len(re.findall(r'(?<!\\)"', line)) % 2 == 1:
        quote_pending = True
        out_lines.append(redact(line))
        continue
    if line.rstrip().endswith('\\') and re.search(r'(?i)password|passwd|secret|token|credential|authorization', line):
        pending = True
        pending_indent = len(line) - len(line.lstrip())
        out_lines.append(redact(line))
        continue
    m_yaml = re.match(r'^(\s*)"?' + excl + np_ + r'"?\s*:\s*[|>][+-]?\d*\s*(?:#.*)?$', line, re.I)
    if m_yaml:
        yaml_indent = len(m_yaml.group(1))
        out_lines.append(re.sub(r'[|>].*$', '(已脱敏块标量)', line))
        continue
    if len(line) > 16384 and re.search(r'(?i)password|passwd|secret|token|credential|session|passcode|api[_-]?key|[_.-]key\b|authorization|convertto-securestring|net\s+use|schtasks|gpresult|curl|plink|pscp|\s-pw\b|\b(?:auth|pin|otp|mfa|totp|key|jwt|cookie|pw|sig|signature|bearer|refresh|psk)\s*[:=]|(?:session|cookie|key|jwt|signature|bearer|authorization|refresh|pin|otp|auth|verification|psk)(?:Value|Code|Header|Material|Cookie)\s*[:=]', line):
        out_lines.append('(长行含敏感形态，已整行脱敏不入包，长度 %d)' % len(line))
    else:
        out_lines.append(redact(line))
if residual_bad(out_lines):
    import os
    try: os.remove(dst)
    except OSError: pass
    sys.exit(3)
with open(dst, 'w', encoding='utf-8', errors='surrogateescape') as f:
    for line in out_lines:
        f.write(line + '\n')
    if _truncated:
        f.write('(文件超过 64MB，脱敏副本已截断，原文未整份入包)\n')
PYEOF
}
# deep41 B-P1-3: redact a capture file in place; on
# failure replace with error note (never bundle raw)
redact_inplace() {
  local f="$1" tmp="$1.redact-tmp"
  [ -f "$f" ] || return 0
  [ -L "$f" ] && return 1
  rm -f "$tmp"
  if redact_copy "$f" "$tmp"; then
    mv -f "$tmp" "$f"
    return 0
  fi
  rm -f "$tmp"
  printf 'COLLECT-ERROR: 本文件脱敏失败，原文未入包（防凭据泄漏），请查收集环境 python3 后重跑。\n' >"$f"
  CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
  log "警告：$f 脱敏失败，原文已替换为错误说明未入包（收集包 exit 6）"
  return 1
}
# deep35 B-P2-6：确认屏 scenario 声明段感知展示（只打印
# [scenario] 段内已知键行；无段头按 scenario 段计，与
# scenario_valid 同口径），输出经终端净化
scenario_confirm_lines() {
  awk -v keys="$KNOWN_SCENARIO_KEYS" '
    BEGIN { in_scen = 1; n = split(keys, ka, " "); for (i = 1; i <= n; i++) known[ka[i]] = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen && match($0, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/) {
      line = $0; sub(/^[[:space:]]*/, "", line)
      eq = index(line, "="); key = substr(line, 1, eq - 1)
      gsub(/[[:space:]]/, "", key)
      if (key in known) print "  " $0
    }' "$1" 2>/dev/null | sanitize_term
}
scenario_valid() {
  [ -s "$1" ] || return 1
  # deep22 P2-12：段感知——键写在 [core] 等非 scenario 段下
  # 不算声明（工具整文件拒绝，成对门不得照样通过）
  awk -v keys="$KNOWN_SCENARIO_KEYS" '
    BEGIN { in_scen = 1; n = split(keys, ka, " "); for (i = 1; i <= n; i++) known[ka[i]] = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen && match($0, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/) {
      line = $0; sub(/^[[:space:]]*/, "", line)
      split(line, parts, /[[:space:]]*=/)
      if (parts[1] in known) found = 1
    }
    END { exit(found ? 0 : 1) }
  ' "$1"
}
# scenario 空值行：已知声明键后没写值（如 authorized_users =）。
# 这种半成品声明过不了 fix 门（scan 照常）：工具可能把空值理解
# 成"无授权"，fix 会误删/误停。打印行号+原文，请补值或删整行。
# deep22 P1-1/P2-12：纯逗号/引号逗号（,、, ,、'',''", ,"）切分后
# 0 项同为空值；段感知（只数 [scenario] 段内，无段头按 scenario 计）。
scenario_has_key() {
  # deep21 P1-1 + deep22 P1-1/P1-3：与工具同判——值切分后须有
  # 合法标识 token；纯逗号/引号逗号/注释/空引号为 0 项未声明；
  # authorized_users/admins 更严：任一 token 非法（-、../root、
  # $(id)、none 类占位）整单不算声明，成对门不开。
  strict=0
  case "$2" in authorized_users|admins) strict=1 ;; esac
  awk -v want="$2" -v strict="$strict" '
    function legal(tok,   low) {
      low = tolower(tok)
      if (low == "none" || low == "null" || low == "unknown" || low == "tbd") return 0
      if (tok ~ /\.\./) return 0
      return (tok ~ /^[A-Za-z0-9_\200-\377][A-Za-z0-9_.\/@$\047\\()\200-\377-]*$/)
    }
    BEGIN { in_scen = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen {
      line = $0; sub(/\r$/, "", line)
      if (!match(line, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/)) next
      eq = index(line, "=")
      key = substr(line, 1, eq - 1); gsub(/[[:space:]]/, "", key)
      if (key != want) next
      val = substr(line, eq + 1)
      sub(/^[[:space:]]+/, "", val); sub(/[[:space:]]+$/, "", val)
      if (val ~ /^[#;]/) next
      # 行内注释（空白+#/;）与工具同口径剥离；引号包裹不剥
      if (val !~ /^["\047]/) sub(/[[:space:]][#;].*$/, "", val)
      sub(/^["\047]/, "", val); sub(/["\047]$/, "", val)
      n = split(val, toks, /[[:space:],]+/)
      good = 0; bad = 0
      for (i = 1; i <= n; i++) {
        if (toks[i] == "") continue
        if (legal(toks[i])) good++; else bad++
      }
      if (good > 0 && (!strict || bad == 0)) found = 1
    }
    END { exit(found ? 0 : 1) }
  ' "$1"
}
scenario_key_present() {
  # deep51 B-P2-7: key line present (explicit-empty
  # zero baseline counts as declared for paired gate)
  awk -v want="$2" '
    BEGIN { in_scen = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen {
      line = $0; sub(/\r$/, "", line)
      if (!match(line, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/)) next
      eq = index(line, "=")
      key = substr(line, 1, eq - 1); gsub(/[[:space:]]/, "", key)
      if (key == want) found = 1
    }
    END { exit(found ? 0 : 1) }
  ' "$1"
}
# 行内注释：工具 deep16 起剥离 scenario 行内 空格+#/; 注释，
# collector 只警告不拒绝（deep20 P2-7 与工具口径对齐）
scenario_inline_comments() {
  grep -nE '^[[:space:]]*[A-Za-z_]+[[:space:]]*=.*[[:space:]]#' "$1" 2>/dev/null
}
scenario_unknown_keys() {
  # deep21 P2-11 连字符键列未知 + deep22 P2-12 段感知
  awk -v keys="$KNOWN_SCENARIO_KEYS" '
    BEGIN { in_scen = 1; n = split(keys, ka, " "); for (i = 1; i <= n; i++) known[ka[i]] = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen && match($0, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/) {
      line = $0; sub(/^[[:space:]]*/, "", line)
      split(line, parts, /[[:space:]]*=/)
      if (!(parts[1] in known)) print parts[1]
    }
  ' "$1" 2>/dev/null | sort -u
}
scenario_empty_lines() {
  # deep21 P1-1 空引号/注释 + deep22 P1-1 纯逗号形态 + 段感知
  awk -v keys="$KNOWN_SCENARIO_KEYS" '
    BEGIN { in_scen = 1; n = split(keys, ka, " "); for (i = 1; i <= n; i++) known[ka[i]] = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen && match($0, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/) {
      line = $0; sub(/\r$/, "", line)
      eq = index(line, "=")
      key = substr(line, 1, eq - 1); gsub(/[[:space:]]/, "", key)
      if (!(key in known)) next
      if (key ~ /^expected_/) next
      # deep51 B-P2-7: explicit-empty zero-baseline keys
      if (key == "authorized_users" || key == "admins" || key == "required_group_members" || key == "required_groups") next
      val = substr(line, eq + 1)
      sub(/^[[:space:]]+/, "", val); sub(/[[:space:]]+$/, "", val)
      if (val ~ /^[#;]/) val = ""
      else if (val !~ /^["\047]/) sub(/[[:space:]][#;].*$/, "", val)
      gsub(/["\047,[:space:]]/, "", val)
      if (val == "") printf "%d:%s\n", NR, $0
    }
  ' "$1" 2>/dev/null
}
# deep22 P1-3：authorized_users/admins 行含非法标识/占位 token
# （-、../root、$(id)、none 类）——定位打印，fix 拒绝。
scenario_bad_account_lines() {
  awk '
    function legal(tok,   low) {
      low = tolower(tok)
      if (low == "none" || low == "null" || low == "unknown" || low == "tbd") return 0
      if (tok ~ /\.\./) return 0
      return (tok ~ /^[A-Za-z0-9_\200-\377][A-Za-z0-9_.\/@$\047\\()\200-\377-]*$/)
    }
    BEGIN { in_scen = 1 }
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    in_scen && match($0, /^[[:space:]]*(authorized_users|admins)[[:space:]]*=/) {
      line = $0; sub(/\r$/, "", line)
      eq = index(line, "=")
      val = substr(line, eq + 1)
      sub(/^[[:space:]]+/, "", val); sub(/[[:space:]]+$/, "", val)
      if (val ~ /^[#;]/) next
      if (val !~ /^["\047]/) sub(/[[:space:]][#;].*$/, "", val)
      sub(/^["\047]/, "", val); sub(/["\047]$/, "", val)
      n = split(val, toks, /[[:space:],]+/)
      bad = 0; any = 0
      for (i = 1; i <= n; i++) {
        if (toks[i] == "") continue
        any = 1
        if (!legal(toks[i])) bad = 1
      }
      if (any && bad) printf "%d:%s\n", NR, $0
    }
  ' "$1" 2>/dev/null
}
# deep20 P1-3：同键重复行（后写覆盖截断名单，工具拒绝加载）。
# 输出每重复键一行：key 第N,M行。注释行/段头不匹配键行正则。
scenario_duplicate_keys() {
  # deep21 P2-11：连字符键纳入、大小写变体算重复、跨段同键
  # 不误报（只数 [scenario] 段内；无段头时按 scenario 段计）
  awk '
    /^[[:space:]]*\[/ {
      in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
      next
    }
    BEGIN { in_scen = 1 }
    in_scen && match($0, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_-]*[[:space:]]*=/) {
      line = $0
      sub(/^[[:space:]]*/, "", line)
      split(line, parts, /[[:space:]]*=/)
      key = tolower(parts[1])
      lines[key] = lines[key] (lines[key] ? "," : "") NR
      count[key]++
    }
    END { for (k in count) if (count[k] >= 2)
            printf "%s 第%s行\n", k, lines[k] }
  ' "$1" 2>/dev/null | sort
}

# deep31 A-P2-11：工具拒绝无 [scenario] 段头的 scenario
# （config.c 段感知加载），collector 旧口径无段头按 scenario
# 段计会放行、工具却整文件拒绝——fix 前明示拒绝，scan 照常。
scenario_has_header() {
  awk 'NR==1 { sub(/^\357\273\277/, "") }
       /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/ { f=1 }
       END { exit(f ? 0 : 1) }' "$1" 2>/dev/null
}

COMPLETED=0
FIX_CHILD_PID=""
# deep48 B-P2: recursive child-tree signal (children first)
_kill_tree() {
  local _pid="$1" _sig="$2" _kids _k
  _kids="$(pgrep -P "$_pid" 2>/dev/null || true)"
  for _k in $_kids; do _kill_tree "$_k" "$_sig"; done
  kill -"$_sig" "$_pid" 2>/dev/null || true
}
bundle_partial() {
  sig="$1"
  if [ "$COMPLETED" -eq 1 ]; then return; fi
  COMPLETED=1
  # deep46 B-P2-6: second signal during partial packing
  # must not truncate the bundle into a fake-complete one
  trap '' INT TERM
  # deep44 B-P2-1: kill current capture group before
  # packing (orphan sudo scan must not keep writing)
  _cpgid="${CURRENT_CAPTURE_PGID:-}"
  if [ -z "$_cpgid" ] && [ -f "$OUT_DIR/.timed-pgid-current" ]; then
    _cpgid="$(cat "$OUT_DIR/.timed-pgid-current" 2>/dev/null)"
  fi
  case "$_cpgid" in
    ''|*[!0-9]*) ;;
    *)
      # deep49 B-P1-3: TERM, poll residual, KILL,
      # re-verify; orphans are named, never hidden
      kill -TERM -"$_cpgid" 2>/dev/null || true
      for _w in 1 2 3 4 5; do
        kill -0 -"$_cpgid" 2>/dev/null || break
        sleep 1
      done
      if kill -0 -"$_cpgid" 2>/dev/null; then
        kill -KILL -"$_cpgid" 2>/dev/null || true
        sleep 1
      fi
      if kill -0 -"$_cpgid" 2>/dev/null; then
        _orphan_note="警告: 收集进程组 $_cpgid 在 TERM/KILL 后仍有残留进程（孤儿可能仍在写报告目录），请手动核查 ps 后再转发。"
        echo "$_orphan_note" >&2
      fi
      ;;
  esac
  rm -f "$OUT_DIR/.timed-pgid-current" 2>/dev/null || true
  # deep48 B-P2: only own tmp files, never other runs'
  rm -f "$BUNDLE_DIR/vm-test-report-$HOST-$STAMP-partial.tar.gz.tmp" \
        "$BUNDLE_DIR/vm-test-report-$HOST-$STAMP.tar.gz.tmp" 2>/dev/null || true
  # deep48 B-P2: terminate registered fix child tree
  # and wait, so no orphan fix keeps mutating
  if [ -n "${FIX_CHILD_PID:-}" ]; then
    # deep49 B-P1-3: Ctrl-C already reached the fix
    # tree; give it a grace period to finish its own
    # transaction rollback / required-service
    # keepalive before any TERM (systemctl steps can
    # legitimately take up to ~180s; 120s grace then
    # TERM, then KILL)
    echo "正在等 fix 回滚/保活收尾（最长 120 秒，请勿再次 Ctrl-C）..." >&2
    _grace=0
    while [ "$_grace" -lt 120 ] && kill -0 "$FIX_CHILD_PID" 2>/dev/null; do
      sleep 2
      _grace=$((_grace + 2))
    done
    if kill -0 "$FIX_CHILD_PID" 2>/dev/null; then
      echo "fix 宽限期满仍未退出，发送 TERM..." >&2
      _kill_tree "$FIX_CHILD_PID" TERM
      for _w in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$FIX_CHILD_PID" 2>/dev/null || break
        sleep 1
      done
    fi
    if kill -0 "$FIX_CHILD_PID" 2>/dev/null; then
      _kill_tree "$FIX_CHILD_PID" KILL
    fi
    wait "$FIX_CHILD_PID" 2>/dev/null || true
    FIX_CHILD_PID=""
  fi
  printf '警告: 收集被中断（信号 %s），以下为部分报告，未完成项不在包内。\n' "$sig" \
    >"$OUT_DIR/00-PARTIAL.txt" 2>/dev/null || true
  if [ -n "${_orphan_note:-}" ]; then
    printf '%s\n' "$_orphan_note" >>"$OUT_DIR/00-PARTIAL.txt" 2>/dev/null || true
  fi
  partial="$BUNDLE_DIR/vm-test-report-$HOST-$STAMP-partial.tar.gz"
  # deep34 B-P2-14：打包不跟随符号链接（先删目录内链接）
  find "$OUT_DIR" -type l -delete 2>/dev/null || true
  # deep42 B-P1-2: unredacted temp copies never bundle;
  # redact recursively (ccs-audit-out subdir included)
  rm -f "$OUT_DIR/.ccs-out-tmp" "$OUT_DIR"/.timed-pgid-* 2>/dev/null || true
  find "$OUT_DIR" -name '*.redact-tmp' -delete 2>/dev/null || true
  if type redact_inplace >/dev/null 2>&1; then
    # deep43 B-P2-5: process substitution, not a pipeline
    # subshell - CAPTURE_WRITE_FAIL increments must stick
    while IFS= read -r -d '' pf; do
      redact_inplace "$pf" || true
    done < <(find "$OUT_DIR" -type f \( -iname '*.txt' -o -iname '*.log' -o -iname '*.inf' -o -iname '*.xml' -o -iname '*.json' -o -iname '*.md' -o -iname '*.conf' -o -iname '*.cfg' -o -iname '*.ini' -o -iname '*.yaml' -o -iname '*.yml' -o -iname '*.csv' \) -print0 2>/dev/null)
      # deep45 B-P2-12: whitelist-out deleted, exec copies never bundle
      rm -f "$OUT_DIR/.exec-artifact.com" "$OUT_DIR/.exec-scenario.txt" 2>/dev/null || true
      find "$OUT_DIR" -type f ! -iname '*.txt' ! -iname '*.log' ! -iname '*.inf' ! -iname '*.xml' ! -iname '*.json' ! -iname '*.md' ! -iname '*.conf' ! -iname '*.cfg' ! -iname '*.ini' ! -iname '*.yaml' ! -iname '*.yml' ! -iname '*.csv' -delete 2>/dev/null || true
  fi
  if [ -L "$partial" ]; then rm -f "$partial"; fi
  # deep49 B-P2-5: tmp must not be a pre-planted link
  partial_tmp="$(mktemp "$partial.tmp.XXXXXX" 2>/dev/null)" || partial_tmp=""
  if [ -n "$partial_tmp" ] && [ ! -L "$partial_tmp" ] && \
     (umask 077; tar -czf "$partial_tmp" -C "$BUNDLE_DIR" "$(basename "$OUT_DIR")") 2>/dev/null && \
     [ ! -L "$partial_tmp" ] && chmod 600 "$partial_tmp" 2>/dev/null && \
     mv "$partial_tmp" "$partial" 2>/dev/null; then
    chmod 600 "$partial" 2>/dev/null || true
    echo "已打包部分报告（中断打包）: $partial" >&2
  else
    [ -n "${partial_tmp:-}" ] && rm -f "$partial_tmp" 2>/dev/null || true
    echo "中断打包失败，已采部分在报告目录: $OUT_DIR" >&2
  fi
}
trap 'bundle_partial INT; exit 130' INT
trap 'bundle_partial TERM; exit 143' TERM
log "vm-test-collect 开始：主机=$HOST 时间=$STAMP 模式=$MODE"
log "本脚本不联网、不开隧道、不监听端口；默认不改系统配置（scan 报告落盘除外）。"

# --- 平台识别（只读 os-release，不猜） ---
DISTRO_ID="unknown"; DISTRO_VER="unknown"
if [ -r /etc/os-release ]; then
  # deep28 附带：不 source os-release（篡改镜像下 sudo 前
  # 代码执行面），只解析 ID/VERSION_ID 两行并剥引号。
  DISTRO_ID="$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"')"
  DISTRO_VER="$(sed -n 's/^VERSION_ID=//p' /etc/os-release | head -n 1 | tr -d '"')"
  DISTRO_ID="${DISTRO_ID:-unknown}"
  DISTRO_VER="${DISTRO_VER:-unknown}"
fi
case "$DISTRO_ID" in
  debian) PLATFORM="debian"; ARTIFACT_HINT="ccs-audit-cp-debian.com"; EXPECTED_PROFILE="cp-debian" ;;
  linuxmint) PLATFORM="mint"; ARTIFACT_HINT="ccs-audit-cp-mint.com"; EXPECTED_PROFILE="cp-mint" ;;
  *) PLATFORM="unknown"; ARTIFACT_HINT=""; EXPECTED_PROFILE="" ;;
esac
log "平台识别：ID=$DISTRO_ID VERSION_ID=$DISTRO_VER -> $PLATFORM"
VERSION_MISMATCH=0
case "$PLATFORM:$DISTRO_VER" in
  debian:12*|mint:21*) ;;
  debian:*|mint:*)
    VERSION_MISMATCH=1
    log "警告：系统版本与期望不符（$PLATFORM VERSION_ID=$DISTRO_VER，期望 Debian 12 / Mint 21），画像可能不适用，fix 确认词将加 -version！"
    ;;
esac
# deep30 A-P2-2：LMDE（Debian 版 Mint，ID 同为 linuxmint）与
# Mint 21 Ubuntu 系源/mintupdate 假设不同，cp-mint 不适用：
# scan 照常收集，fix 强拦截（不只靠 -version 后缀）。
IS_LMDE=0
if [ "$PLATFORM" = "mint" ] && [ -r /etc/linuxmint/info ] && \
   grep -qiE 'Debian Edition|LMDE' /etc/linuxmint/info 2>/dev/null; then
  IS_LMDE=1
  VERSION_MISMATCH=1
  log "警告：检测到 LMDE（Linux Mint Debian Edition），非 Mint 21 Ubuntu 系，cp-mint 画像不适用，fix 将被拒绝（scan 照常）！"
fi
# deep31 A-P2-8：LMDE 第二信号——info 文件缺失/被改时靠
# os-release：Mint 且无 UBUNTU_CODENAME 且 ID_LIKE 含 debian
# 不含 ubuntu（Mint 21 有 UBUNTU_CODENAME=jammy，安全不误报）。
if [ "$PLATFORM" = "mint" ] && [ "$IS_LMDE" -eq 0 ] && [ -r /etc/os-release ]; then
  OS_ID_LIKE="$(sed -n 's/^ID_LIKE=//p' /etc/os-release | head -n 1 | tr -d '"')"
  OS_UBUNTU_CODENAME="$(sed -n 's/^UBUNTU_CODENAME=//p' /etc/os-release | head -n 1 | tr -d '"')"
  case " $OS_ID_LIKE " in
    *" debian "*)
      case " $OS_ID_LIKE " in
        *" ubuntu "*) ;;
        *)
          if [ -z "$OS_UBUNTU_CODENAME" ]; then
            IS_LMDE=1
            VERSION_MISMATCH=1
            log "警告：os-release 显示 Mint 无 UBUNTU_CODENAME 且 ID_LIKE=$OS_ID_LIKE（LMDE 第二信号），非 Mint 21 Ubuntu 系，fix 将被拒绝（scan 照常）！"
          fi
          ;;
      esac
      ;;
  esac
fi

# --- 找对应平台的产物（只认平台专属 .com 名，绝不串台；
#     不再回落裸名 ccs-audit，改过名的错平台产物不会被误选） ---
ARTIFACT=""
if [ -n "$ARTIFACT_HINT" ]; then
  for c in "$SCRIPT_DIR/$ARTIFACT_HINT" \
           "$SCRIPT_DIR/dist/$ARTIFACT_HINT" \
           "$HOME/Documents/$ARTIFACT_HINT" \
           "$HOME/Documents/dist/$ARTIFACT_HINT" \
           "$HOME/$ARTIFACT_HINT"; do
    if [ -f "$c" ]; then ARTIFACT="$c"; break; fi
  done
fi
ARTIFACT_FALLBACK=0
case "$ARTIFACT" in
  "$SCRIPT_DIR"/*) ;;
  "") ;;
  *) ARTIFACT_FALLBACK=1 ;;
esac
SYMLINK_INPUT=0
SYMLINK_ARTIFACT=0
if [ -n "$ARTIFACT" ] && [ -L "$ARTIFACT" ]; then
  SYMLINK_INPUT=1
  SYMLINK_ARTIFACT=1
  log "警告：产物是符号链接（$ARTIFACT），fix 将被拒绝（防链接换文件 TOCTOU），请拷真实文件后重跑！"
fi
if [ -n "$ARTIFACT" ]; then
  describe_file "产物" "$ARTIFACT"
  if [ "$ARTIFACT_FALLBACK" -eq 1 ]; then
    log "警告：产物不在脚本同目录（回落搜索命中 $ARTIFACT），确认它就是本台的产物！"
  fi
else
  log "产物：未找到（期望 ${ARTIFACT_HINT:-平台未知，无期望产物名} 与脚本同目录）"
fi

# --- deep32：manifest 启动组装检查（提前到 scan/快照之前，
#     组错文件夹当场可见，不等长跑完才在确认屏发现） ---
# 三态分开文案：missing 缺失 / mismatch 不一致（含期望与实际
# sha256 前缀、artifact 字段串台）/ unparseable 不可解析。
# 任一非 ok 态 ARTIFACT_HASH_MISMATCH=1，fix 确认词加 -hash。
case "$PLATFORM" in
  mint) EXPECTED_MANIFEST="manifest-mint.json" ;;
  debian) EXPECTED_MANIFEST="manifest.json" ;;
  *) EXPECTED_MANIFEST="" ;;
esac
# deep34 B-P2-14：manifest 严格 JSON 解析 + 重复关键字段拒绝
# （旧 grep 取首字段，重复 artifact/sha 可绕过核对）。
# 输出 artifact<TAB>sha；失败返回非零。无 python3 时 fail-closed。
manifest_parse_strict() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - "$1" <<'PYEOF'
import json, sys
def hook(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate key: " + k)
        obj[k] = v
    return obj
import os
if os.path.getsize(sys.argv[1]) > 16 * 1024 * 1024:
    raise ValueError("manifest too large")
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f, object_pairs_hook=hook)
if not isinstance(data, dict):
    raise ValueError("manifest not an object")
art = data.get("artifact")
# deep35 B-P2-7：双 sha 字段并存拒绝（即使相等，防混批
# manifest 一字段新一字段旧）；artifact 必须恰为叶名
# （含路径分隔符即拒绝，与 ps1 同口径）
if "artifact_sha256" in data and "sha256" in data:
    raise ValueError("both artifact_sha256 and sha256 present")
sha = data.get("artifact_sha256", data.get("sha256"))
if not isinstance(art, str) or not isinstance(sha, str):
    raise ValueError("artifact/sha missing or not string")
# deep36 A-P1: legacy dist/<leaf> accepted exactly
if art.startswith("dist/") and "/" not in art[5:] and "\\" not in art:
    art = art[5:]
if not art or "/" in art or "\\" in art or art in (".", ".."):
    raise ValueError("artifact is not a leaf name")
# deep43 A-P2-6: manifest artifact limited to .com leaf
if not art.lower().endswith(".com") or not art.lower().startswith("ccs-audit-"):
    raise ValueError("artifact is not a ccs-audit-*.com leaf")
cv = data.get("collector_version")
# deep37 B-P2：manifest 缺 collector_version 同样不可解析
# （确认词加 -hash），旧口径缺失放行无法核版
if cv != "deep53-2026-12-22":
    raise ValueError("collector_version missing or mismatch")
sc = data.get("source_commit")
if sc is not None:
    import re
    if not isinstance(sc, str) or not re.fullmatch(r"[0-9a-fA-F]{7,40}", sc):
        raise ValueError("source_commit format invalid")
print(art + "\t" + sha)
PYEOF
}
ARTIFACT_HASH_MISMATCH=0
# deep40 B-P2: unknown mixed entries in collector folder
# deep50 B-P2-4: single mixed-entry table shared by both
# scans (parity with pack/manifest/collector ps1)
mixed_unknown_name() {
  case "$1" in
    vm-test-report-*.tar.gz|vm-test-report-*.zip|vm-test-report-*.tgz) return 1 ;;
    *.zip|*.tgz|*.tar.gz|*.7z|*.rar|*.iso|*.img|*.vhd|*.vhdx|*.ova|*.env|*.exe|*.msi|*.deb|*.rpm|*.bat|*.cmd|*.ps1|*.psm1|*.psd1|*.reg|*.inf|*.vbs|*.js|*.wsf|*.hta|*.lnk|*.scr|*.jar|*.dll|*.so|*.key|*.pem|*.p12|*.pfx|*.kdbx|*.ppk|*.keytab|*.gpg|*.asc|*.cer|*.p7b|*.crt|*.der|*.jks|*.keystore|*.p8|*.ovpn|*.sqlite|*.sqlite3|*.db|*.dump|*.cpl|*.ocx|*.sys|*.drv|*.efi|*.bin|*.run|*.appimage|*.pkg|*.dmg|*.cab|*.gz|*.bz2|*.xz|*.zst|*.tar|*.pol|*.sh|*.properties|*.toml|*.bak|*.orig|*.partial|*.elf|*.ko|*.o|*.a|*.dylib|*.wasm|*.py|*.apk|*.class|*.pyc|*.bundle|*.com|*.yaml|*.yml|*.ini|*.xml|*.json|*.txt|*.md|*.log|*.htpasswd|*.msix|*.appx|*.appxbundle|*.nupkg|*.whl|*.msu|*.msp|*.jse|*.vbe|*.scf|*.url|*.msc|*.mof|*.sct|*.crx|*.xpi|*.vsix|*.mobileconfig|*.plist|*.conf|*.cfg|*.sql|*.service|*.timer|*.socket|*.desktop|*.rules|*.cnf|*.old|*.save|*.dpkg-old|*.ucf-old|*.rpmnew|*.swp|*.pdf|*.docx|*.xlsx|*.eml|*.pst|*.pcap|*.har|*.dmp|*.core|*.vdi|*.qcow2|*.vmdk|*.csr|*.crl|shadow|passwd|gshadow|authorized_keys|token|secret|.envrc|htpasswd|.netrc|.git-credentials|secrets|secrets.txt|api_token|scenario|readme|.aws|.gnupg|private.key|id_rsa*|id_ed25519*|id_ecdsa*|id_dsa*|credentials*) return 0 ;;
  esac
  return 1
}
mixed_norm_name() {
  _mn=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
  _mn=${_mn%%:*}
  while case "$_mn" in *.|*' ') true ;; *) false ;; esac; do _mn=${_mn%?}; done
  printf '%s' "$_mn"
}
MIXED_UNKNOWN=0
# deep41 B-P2: case-insensitive, more extensions,
# fallback dirs (artifact/scenario dirs) scanned too
_mixed_dirs="$SCRIPT_DIR"
[ -n "$ARTIFACT" ] && _mixed_dirs="$_mixed_dirs
$(dirname "$ARTIFACT")"
[ -n "${SCENARIO:-}" ] && _mixed_dirs="$_mixed_dirs
$(dirname "$SCENARIO")"
_mixed_seen=""
while IFS= read -r _mdir; do
  [ -d "$_mdir" ] || continue
  case "
$_mixed_seen
" in *"
$_mdir
"*) continue ;; esac
  _mixed_seen="$_mixed_seen
$_mdir"
  # deep45 B-P2-11: dotfiles + one subdir level
  for _unk in "$_mdir"/* "$_mdir"/.[!.]* "$_mdir"/*/* "$_mdir"/.[!.]*/* "$_mdir"/*/*/* "$_mdir"/.[!.]*/*/*; do
    [ -e "$_unk" ] || continue
    [ -f "$_unk" ] || continue
    _base="$(basename "$_unk")"
    _lower="$(mixed_norm_name "$_base")"
    # deep49 B-P2-5 + deep50 B-P2-4: expected assembly
    # members exempt only at top level
    _rel=${_unk#"$_mdir"/}
    # deep52 B-P1-3: own report dirs / audit output /
    # dist expected members are not mixed entries
    case "$_rel" in
      vm-test-report-*/*|ccs-audit-out/*) continue ;;
      dist/scenario.txt|dist/scenario.ini|dist/readme.txt|dist/readme.md|dist/manifest.json|dist/manifest-mint.json|dist/manifest-win11.json|dist/manifest-server2022.json|dist/vm-test-collect.sh|dist/vm-test-collect.ps1) continue ;;
    esac
    if [ -n "${ARTIFACT_HINT:-}" ] && [ "$_rel" = "dist/$ARTIFACT_HINT" ]; then continue; fi
    case "$_rel" in */*) _top=0 ;; *) _top=1 ;; esac
    if [ "$_top" -eq 1 ]; then
      case "$_lower" in
        scenario.txt|scenario.ini|readme.txt|readme.md|manifest.json|manifest-mint.json|manifest-win11.json|manifest-server2022.json|vm-test-collect.sh|vm-test-collect.ps1) continue ;;
      esac
      if [ -n "${ARTIFACT_HINT:-}" ] && [ "$_lower" = "$ARTIFACT_HINT" ]; then continue; fi
    fi
    if mixed_unknown_name "$_lower"; then
      MIXED_UNKNOWN=1
      log "警告【组装检查·未知混放】：$_mdir 有未知条目 $_base，请移走后重跑，收集包退出码 6。"
    fi
  done
done <<EOF_MD
$_mixed_dirs
EOF_MD
MIXED_COM=0
# deep48 B-P2: scenario fallback dirs join the
# .com/manifest mixed scan (scenario not located yet
# at this point, so scan the whole fallback set)
# deep49 B-P2-5: fallback dirs join only when they
# actually hold an expected assembly member (artifact,
# scenario, or an exact-name manifest); unrelated
# files in $HOME/Documents no longer false-flag
for _fb in "$HOME/Documents" "$HOME"; do
  if [ -f "$_fb/scenario.txt" ] || [ -f "$_fb/manifest.json" ] || \
     [ -f "$_fb/manifest-mint.json" ] || \
     { [ -n "${ARTIFACT_HINT:-}" ] && [ -f "$_fb/$ARTIFACT_HINT" ]; }; then
    _mixed_dirs="$_mixed_dirs
$_fb"
  fi
done
# deep47 B-P2-7: scan every fallback dir, deduped
_mixed_seen2=""
while IFS= read -r _mdir; do
  [ -d "$_mdir" ] || continue
  case "
$_mixed_seen2
" in *"
$_mdir
"*) continue ;; esac
  _mixed_seen2="$_mixed_seen2
$_mdir"
  for _com in "$_mdir"/*; do
    [ -f "$_com" ] || continue
    _com_lower="$(basename "$_com" | tr 'A-Z' 'a-z')"
    case "$_com_lower" in ccs-audit-cp-*.com) ;; *) continue ;; esac
    if [ -n "$ARTIFACT_HINT" ] && [ "$_com_lower" != "$ARTIFACT_HINT" ]; then
      MIXED_COM=1
      log "警告【组装检查·.com 混放】：$_mdir 有他平台产物 $(basename "$_com")（本平台期望 ${ARTIFACT_HINT:-未知}），请移走后重跑，收集包退出码 6。"
    fi
  done
  # deep49 B-P2-5: exact manifest names only
  for _mf in "$_mdir"/manifest.json "$_mdir"/manifest-mint.json "$_mdir"/Manifest.json "$_mdir"/Manifest-Mint.json "$_mdir"/MANIFEST.JSON "$_mdir"/MANIFEST-MINT.JSON; do
    [ -f "$_mf" ] || continue
    _mf_lower="$(basename "$_mf" | tr 'A-Z' 'a-z')"
    if [ -n "$EXPECTED_MANIFEST" ] && [ "$_mf_lower" != "$EXPECTED_MANIFEST" ]; then
      MIXED_MANIFEST_EARLY=1
      log "警告【组装检查·manifest 混放】：$_mdir 有他平台/非期望 manifest $(basename "$_mf")（本平台期望 $EXPECTED_MANIFEST），请移走后重跑，收集包退出码 6。"
    fi
  done
done <<EOF_MD2
$_mixed_dirs
EOF_MD2
MANIFEST_STATE="unknown"
MANIFEST_FILE=""
EXPECTED_ARTIFACT_SHA=""
MANIFEST_DETAIL="平台未知，manifest 未核对"
if [ -z "$EXPECTED_MANIFEST" ]; then
  # deep33 B-P2-6：平台未知无哈希核对，fix 确认词加 -hash
  ARTIFACT_HASH_MISMATCH=1
  MANIFEST_DETAIL="平台未知（ID=$DISTRO_ID），manifest 未核对，fix 确认词将加 -hash"
  log "组装检查：$MANIFEST_DETAIL。"
elif [ -z "$ARTIFACT" ]; then
  MANIFEST_STATE="no-artifact"
  ARTIFACT_HASH_MISMATCH=1
  if [ -f "$SCRIPT_DIR/$EXPECTED_MANIFEST" ]; then
    MANIFEST_DETAIL="产物 $ARTIFACT_HINT 缺失（$EXPECTED_MANIFEST 在场）；把同批 $ARTIFACT_HINT 补进本文件夹再跑"
  else
    MANIFEST_DETAIL="产物 $ARTIFACT_HINT 与 $EXPECTED_MANIFEST 都缺失；把同批 dist 的 .com + $EXPECTED_MANIFEST 一起补进本文件夹再跑"
  fi
  log "警告【组装检查·文件缺失】：$MANIFEST_DETAIL。"
else
  actual_sha="$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)"
  mf_candidates="$SCRIPT_DIR/$EXPECTED_MANIFEST"
  if [ "$(dirname "$ARTIFACT")" != "$SCRIPT_DIR" ]; then
    mf_candidates="$mf_candidates
$(dirname "$ARTIFACT")/$EXPECTED_MANIFEST"
  fi
  mf_seen=0; mf_mismatch=""; mf_unparseable=""
  while IFS= read -r mf; do
    if [ -L "$mf" ]; then
      SYMLINK_INPUT=1; mf_seen=1
      [ -n "$mf_unparseable" ] || mf_unparseable="$mf 是符号链接，拒绝读取"
      log "警告：manifest 是符号链接（$mf），fix 将被拒绝，请拷真实文件后重跑！"
      continue
    fi
    [ -f "$mf" ] || continue
    mf_seen=1
    mf_parsed="$(manifest_parse_strict "$mf" 2>/dev/null)" || mf_parsed=""
    mf_artifact="$(printf '%s' "$mf_parsed" | cut -f1)"
    mf_sha_raw="$(printf '%s' "$mf_parsed" | cut -f2)"
    mf_sha=""
    case "$mf_sha_raw" in
      *[!0-9a-fA-F]*|"") ;;
      *) if [ "${#mf_sha_raw}" -eq 64 ]; then
           mf_sha="$(printf '%s' "$mf_sha_raw" | tr 'A-F' 'a-f')"
         fi ;;
    esac
    if [ -z "$mf_artifact" ] || [ -z "$mf_sha" ]; then
      [ -n "$mf_unparseable" ] || mf_unparseable="$mf（artifact 字段：${mf_artifact:-缺失}；artifact_sha256：${mf_sha:+已解析}${mf_sha:-缺失/非 64 位十六进制}）"
      continue
    fi
    if [ "$mf_artifact" != "$ARTIFACT_HINT" ]; then
      [ -n "$mf_mismatch" ] || mf_mismatch="$mf 的 artifact 字段是 $mf_artifact，与本平台产物 $ARTIFACT_HINT 不对应（manifest 串台/混批；期望 sha256 前缀 $(printf '%s' "$mf_sha" | cut -c1-12)，实际产物 sha256 前缀 $(printf '%s' "$actual_sha" | cut -c1-12)）"
      continue
    fi
    if [ -z "$actual_sha" ]; then
      [ -n "$mf_unparseable" ] || mf_unparseable="无法计算产物 $ARTIFACT 的 sha256（文件不可读？），manifest $mf 期望 sha256 前缀 $(printf '%s' "$mf_sha" | cut -c1-12)"
      continue
    fi
    if [ "$mf_sha" = "$actual_sha" ]; then
      # deep33 B-P2-6：不 break——双候选另一份 mismatch/
      # unparseable 须可见（陈旧 manifest 混放）
      if [ "$MANIFEST_STATE" != "ok" ]; then
        MANIFEST_STATE="ok"; MANIFEST_FILE="$mf"
        # deep42 B-P1-1: save expected sha for dry-run/confirm
        # enforcement (artifact swapped after this check must
        # not ride the ok verdict into fix)
        EXPECTED_ARTIFACT_SHA="$mf_sha"
        MANIFEST_DETAIL="产物 sha256 与 $EXPECTED_MANIFEST 期望一致（$mf，sha256 前缀 $(printf '%s' "$actual_sha" | cut -c1-12)，artifact 字段与 $ARTIFACT_HINT 对应）"
      fi
      continue
    fi
    [ -n "$mf_mismatch" ] || mf_mismatch="$mf 期望 sha256 前缀 $(printf '%s' "$mf_sha" | cut -c1-12)，实际产物 sha256 前缀 $(printf '%s' "$actual_sha" | cut -c1-12)（旧 .com 与新 manifest 混批，或反之）"
  done <<EOF_MF
$mf_candidates
EOF_MF
  if [ "$MANIFEST_STATE" = "ok" ]; then
    log "组装检查通过：$MANIFEST_DETAIL。"
    if [ -n "$mf_mismatch" ] || [ -n "$mf_unparseable" ]; then
      ARTIFACT_HASH_MISMATCH=1
      MANIFEST_DETAIL="$MANIFEST_DETAIL；但另一候选 manifest 异常（${mf_mismatch:-$mf_unparseable}），文件夹混放陈旧 manifest，请清理后重跑，fix 确认词将加 -hash"
      log "警告【组装检查·双 manifest 混放】：$MANIFEST_DETAIL！"
    fi
  elif [ -n "$mf_mismatch" ]; then
    MANIFEST_STATE="mismatch"; ARTIFACT_HASH_MISMATCH=1
    MANIFEST_DETAIL="manifest 不一致：$mf_mismatch。换同批 dist 的 .com + $EXPECTED_MANIFEST 一对重跑；确认产物就是本轮新版时，fix 确认词将加 -hash"
    log "警告【组装检查·manifest 不一致】：$MANIFEST_DETAIL！"
  elif [ "$mf_seen" -eq 1 ]; then
    MANIFEST_STATE="unparseable"; ARTIFACT_HASH_MISMATCH=1
    MANIFEST_DETAIL="manifest 不可解析：$mf_unparseable。文件可能损坏/截断/不是本平台 manifest，请重新拷同批 $EXPECTED_MANIFEST 覆盖，不要手工改哈希凑数；确认产物无误时 fix 确认词将加 -hash"
    log "警告【组装检查·manifest 不可解析】：$MANIFEST_DETAIL！"
  else
    MANIFEST_STATE="missing"; ARTIFACT_HASH_MISMATCH=1
    MANIFEST_DETAIL="manifest 缺失：脚本目录与产物目录都没有 $EXPECTED_MANIFEST，无法核对产物哈希。这不是让你输入或粘贴哈希——不要在任何确认环节输入哈希值。正确做法：把与 $ARTIFACT_HINT 同批 dist 的 $EXPECTED_MANIFEST 补进本文件夹后重跑；若确认产物就是本轮新版、只是漏拷 manifest，fix 确认词将加 -hash（如 fix-hash），输入带 -hash 的确认词即表示你确认无 manifest 核对也要继续"
    log "警告【组装检查·manifest 缺失】：$MANIFEST_DETAIL！"
  fi
fi

# deep38 P2：他平台 manifest 混放警告 + manifest 副本
# （脱敏）入包；混放计收集包 exit 6（同 .com 混放口径）
MIXED_MANIFEST=${MIXED_MANIFEST_EARLY:-0}
if [ -n "$ARTIFACT" ] && [ "$(dirname "$ARTIFACT")" != "$SCRIPT_DIR" ]; then
  for _mf in "$(dirname "$ARTIFACT")"/manifest*.json "$(dirname "$ARTIFACT")"/Manifest*.json "$(dirname "$ARTIFACT")"/MANIFEST*.json; do
    if [ -L "$_mf" ]; then
      SYMLINK_INPUT=1
      log "警告：回落目录 manifest 是符号链接（$_mf），fix 将被拒绝，请拷真实文件后重跑！"
    fi
  done
fi
for _mf in "$SCRIPT_DIR"/manifest*.json "$SCRIPT_DIR"/Manifest*.json "$SCRIPT_DIR"/MANIFEST*.json; do
  [ -e "$_mf" ] || [ -L "$_mf" ] || continue
  if [ -L "$_mf" ]; then
    SYMLINK_INPUT=1
    log "警告：manifest 是符号链接（$_mf），fix 将被拒绝，请拷真实文件后重跑！"
  fi
  [ -f "$_mf" ] || continue
  _mf_base="$(basename "$_mf")"
  if [ -n "$EXPECTED_MANIFEST" ] && [ "$(printf '%s' "$_mf_base" | tr 'A-Z' 'a-z')" != "$EXPECTED_MANIFEST" ]; then
    MIXED_MANIFEST=1
    log "警告【组装检查·manifest 混放】：同目录有他平台/非期望 manifest $_mf_base（本平台期望 $EXPECTED_MANIFEST），请移走后重跑，收集包退出码 6。"
  fi
  if redact_copy "$_mf" "$OUT_DIR/19c-$_mf_base"; then
    log "已收集 manifest 副本 19c-$_mf_base（脱敏后入包）"
    if grep -q '"source_commit"' "$_mf" 2>/dev/null && ! git -C "$SCRIPT_DIR" rev-parse --git-dir >/dev/null 2>&1; then
      log "说明：manifest 含 source_commit 但同目录非 git 仓库，溯源字段无法本地核对（以 manifest sha256 核对为准）。"
    fi
  else
    CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
    log "警告：manifest 副本入包失败（脱敏/复制失败，不拷原文）：$_mf（收集包 exit 6）。"
  fi
done

# --- scenario 文件 ---
SCENARIO=""
for s in "$SCRIPT_DIR/scenario.txt" "$SCRIPT_DIR/scenario.ini" \
         "$HOME/Documents/scenario.txt" "$HOME/Documents/scenario.ini" \
         "$HOME/scenario.txt" "$HOME/scenario.ini"; do
  if [ -f "$s" ]; then SCENARIO="$s"; break; fi
done
FIX_REFUSED=""
SCENARIO_FALLBACK=0
case "$SCENARIO" in
  "$SCRIPT_DIR"/*) ;;
  "") ;;
  *) SCENARIO_FALLBACK=1 ;;
esac
SCENARIO_OK=0
SYMLINK_SCENARIO=0
SCENARIO_EMPTY=""
SCENARIO_EMPTY_COUNT=0
if [ -n "$SCENARIO" ]; then
  if [ -n "$SCENARIO" ] && [ -L "$SCENARIO" ]; then
  SYMLINK_INPUT=1
  SYMLINK_SCENARIO=1
  log "警告：scenario 是符号链接（$SCENARIO），不传给产物执行、fix 将被拒绝，请拷真实文件后重跑！"
fi
describe_file "scenario" "$SCENARIO"
  if [ "$SCENARIO_FALLBACK" -eq 1 ]; then
    log "警告：scenario 不在本文件夹（回落搜索命中 $SCENARIO），可能是另一台的授权名单，fix 确认词将加 -fallback！"
  fi
  if ! redact_copy "$SCENARIO" "$OUT_DIR/scenario-used.txt"; then
    CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
    log "警告：scenario-used.txt 脱敏入包失败（不拷原文），包内缺 scenario 副本（收集包 exit 6）。"
  else
    log "scenario 副本已脱敏后入包 scenario-used.txt（原文件未改，工具仍读原文）。"
  fi
  if grep -q "$(printf '\r')" "$SCENARIO" 2>/dev/null; then
    log "提醒：scenario 是 CRLF 换行（经 Windows 中转）；键行校验容忍 CRLF，若工具解析异常请 dos2unix 后重跑。"
  fi
  SCENARIO_NO_HEADER=0
  if ! scenario_has_header "$SCENARIO"; then
    SCENARIO_NO_HEADER=1
    log "警告：scenario 缺 [scenario] 段头，工具会整文件拒绝加载，fix 将被拒绝（scan 照常）；请在文件首行加 [scenario] 再跑 --fix。"
  fi
  if scenario_valid "$SCENARIO" && [ "$SCENARIO_NO_HEADER" -eq 0 ]; then
    SCENARIO_OK=1
  else
    log "警告：scenario 为空或不含任何已知声明键（authorized_users/admins/required_services 等），视为无效声明。"
  fi
  SCENARIO_EMPTY="$(scenario_empty_lines "$SCENARIO" || true)"
  if [ -n "$SCENARIO_EMPTY" ]; then
    SCENARIO_EMPTY_COUNT="$(printf '%s\n' "$SCENARIO_EMPTY" | grep -c . || true)"
    SCENARIO_OK=0
    log "警告：scenario 有 $SCENARIO_EMPTY_COUNT 行空值声明（键后没写值），fix 将被拒绝（scan 照常）："
    printf '%s\n' "$SCENARIO_EMPTY" | while IFS= read -r empty_line; do
      log "  空值行 $empty_line"
    done
    log "请对照 ReadMe 给这些键补上值，或删掉整行，再跑 --fix。"
  fi
  # deep19 P1-9 fix 门铁律 + deep20 P1-2/P1-3/P2-7
  SCENARIO_INLINE="$(scenario_inline_comments "$SCENARIO" || true)"
  if [ -n "$SCENARIO_INLINE" ]; then
    # 工具会剥离行内注释，只警告不拒绝（与工具口径对齐）
    log "提醒：scenario 有行内注释（工具会剥离 空格+# 后内容，请确认注释前的值完整）："
    printf '%s\n' "$SCENARIO_INLINE" | while IFS= read -r l; do log "  行内注释 $l"; done
  fi
  SCENARIO_DUP="$(scenario_duplicate_keys "$SCENARIO" || true)"
  if [ -n "$SCENARIO_DUP" ]; then
    SCENARIO_OK=0
    log "警告：scenario 有同键重复行（后写覆盖会截断名单、工具拒绝加载），fix 将被拒绝："
    printf '%s\n' "$SCENARIO_DUP" | while IFS= read -r l; do log "  重复键 $l"; done
    log "请把每个键合并为一行（长名单写同一行）再跑 --fix。"
  fi
  # deep22 P1-3：非法标识/占位名单定位（成对门同判不开）
  SCENARIO_BAD_ACCT="$(scenario_bad_account_lines "$SCENARIO" || true)"
  if [ -n "$SCENARIO_BAD_ACCT" ]; then
    SCENARIO_OK=0
    log "警告：scenario 账户名单含非法标识符/占位（-、../root、none 类），fix 将被拒绝："
    printf '%s\n' "$SCENARIO_BAD_ACCT" | while IFS= read -r l; do log "  非法名单行 $l"; done
    log "请对照 ReadMe 写真实账户名（占位符不开删除/摘组门）。"
  fi
  SCENARIO_UNKNOWN="$(scenario_unknown_keys "$SCENARIO" || true)"
  if [ -n "$SCENARIO_UNKNOWN" ]; then
    log "警告：scenario 有未知键（拼写错误？工具会忽略）：$(printf '%s' "$SCENARIO_UNKNOWN" | tr '\n' ' ')"
    case " $(printf '%s' "$SCENARIO_UNKNOWN" | tr '\n' ' ') " in
      *" critical_services "*)
        log "警告：critical_services 工具不消费、不会保活；关键服务请改写 required_services。" ;;
    esac
    case " $(printf '%s' "$SCENARIO_UNKNOWN" | tr '\n' ' ') " in
      *" no_account_baseline "*|*" authorized_admins "*|*" prohibited_software "*)
        log "警告：no_account_baseline/authorized_admins/prohibited_software 工具不消费（无豁免作用）；authorized_users 与 admins 必须成对写全，禁止软件写 prohibited_items。" ;;
    esac
  fi
  # deep21 P1-2：Linux 无消费键确认屏明示（基线亦 WARN）
  if scenario_has_key "$SCENARIO" remote_access; then
    log "警告：remote_access 在 Linux 无消费方、声明不生效；远程访问限制靠 sshd/firewall 检查面与 required_services 核对，不要只写 remote_access。"
  fi
  if scenario_has_key "$SCENARIO" prohibited_items; then
    log "提醒：prohibited_items 在 Linux 按 dpkg 包名精确匹配并入 prohibited_software；非包名条目不生效，请核对条目为包名。"
  fi
  if scenario_key_present "$SCENARIO" authorized_users && scenario_key_present "$SCENARIO" admins; then
    : # 成对齐全（显式空=零基线，deep51 B-P2-7）
    if ! scenario_has_key "$SCENARIO" authorized_users || ! scenario_has_key "$SCENARIO" admins; then
      log "提醒：authorized_users/admins 含显式空声明（零基线）：基线外普通用户/管理员组成员将被判 FAIL，fix 不批量删除/摘除，须人工确认；确认这真是零基线再跑 --fix。"
    fi
  else
    SCENARIO_OK=0
    log "警告：authorized_users 与 admins 未成对写全（只写一边会把基线外普通用户整批当未授权删除），fix 将被拒绝；对照 ReadMe 把两键都写全（无账户面也写 root 与操作用户）。"
  fi
  # deep23 分层/按配置修复：required_services 是当轮关键服务
  # 最高层声明，未声明不得回落画像预声明盲修。
  if scenario_has_key "$SCENARIO" required_services; then
    :
  else
    SCENARIO_OK=0
    log "警告：scenario 未声明 required_services（当轮关键服务），fix 将被拒绝；对照 ReadMe 写明 sshd/lightdm/apache2/postfix 等关键服务，scenario 声明覆盖画像预声明。"
  fi
  if ! scenario_has_key "$SCENARIO" required_software && ! scenario_has_key "$SCENARIO" expected_default_browser; then
    log "提醒：scenario 未声明 required_software/expected_default_browser；若 ReadMe 要求 Chromium/Firefox 等必需软件或默认浏览器，请补声明，避免只靠画像分组优化。"
  fi
  # deep31 A-P1-2：required_software 含浏览器 token 但未声明
  # expected_default_browser 时，多个不同浏览器会歧义（工具
  # 不再取首 token 抢默认）；显式写 expected 消歧。
  if scenario_has_key "$SCENARIO" required_software && ! scenario_has_key "$SCENARIO" expected_default_browser; then
    if grep -E '^[[:space:]]*required_software[[:space:]]*=' "$SCENARIO" 2>/dev/null | grep -qiE '(^|[^a-z-])(chromium|chromium-browser|firefox|firefox-esr|chrome|google-chrome|google-chrome-stable|brave|brave-browser)([^a-z-]|$)'; then
      log "提醒：required_software 含浏览器但未声明 expected_default_browser；若 ReadMe 指定默认浏览器请显式写 expected_default_browser=<浏览器>（如 chromium），多个浏览器并存时工具不会猜首个。"
    fi
  fi
  # deep24 弱密码 MANUAL：声明了须人工改密，未声明提示核对 ReadMe
  if scenario_has_key "$SCENARIO" weak_password_users; then
    log "MANUAL 清单：scenario 声明了 weak_password_users，fix 不自动改密；请在 fix 前/后人工 sudo passwd <用户> 设置强口令，改完从 weak_password_users 移除该用户再复扫（不处理分数原地踏步）。"
  else
    log "提醒：scenario 未声明 weak_password_users；哈希看不出口令长度，ReadMe 若提到弱/短口令用户，请声明 weak_password_users=<用户>（fix 不自动重置未声明用户密码）。"
  fi
  # deep24 P1-4/P2-2：Mint 关键服务与 baked 豁免核对（只提示不拒绝）
  if [ "$PLATFORM" = "mint" ]; then
    log "提醒（Mint）：请核对 required_services 是否含 lightdm 与 apache2（ReadMe 关键服务）；漏声明 apache2 时工具仍豁免不停 Apache 并补 UFW 80/443，但 required 存活判定不覆盖它。"
    log "提醒（Mint baked 豁免）：cp-mint 画像预声明 wireshark 豁免 purge；ReadMe 若禁用 Wireshark，须在 scenario 写 prohibited_items=wireshark 破豁免，否则工具不 purge。"
  fi
else
  log "scenario：未找到（scan 时账户类检查按无声明处理，报告会注明）"
fi

# deep41 B-P1-4: symlinked scenario never passed to artifact
SCENARIO_EXEC="$SCENARIO"
if [ "${SYMLINK_SCENARIO:-0}" -eq 1 ]; then SCENARIO_EXEC=""; fi
# deep43 B-P1-4: sha baseline for verify_exec_inputs
if [ -n "${ARTIFACT:-}" ] && [ -f "$ARTIFACT" ]; then
  BASE_ARTIFACT_SHA="$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)"
fi
if [ -n "${SCENARIO:-}" ] && [ -f "$SCENARIO" ]; then
  BASE_SCENARIO_SHA="$(sha256sum "$SCENARIO" 2>/dev/null | cut -d' ' -f1)"
fi
# deep46 B-P1-5: original artifact/scenario metadata for
# the stale gate - the private copy has a fresh mtime and
# must not bypass the confirm-word -stale suffix
ORIG_ARTIFACT="${ARTIFACT:-}"
ORIG_SCENARIO="${SCENARIO:-}"
ARTIFACT_STALE=0; SCENARIO_STALE=0
if [ -n "$ORIG_ARTIFACT" ] && file_is_stale "$ORIG_ARTIFACT"; then
  ARTIFACT_STALE=1
fi
if [ -n "$ORIG_SCENARIO" ] && file_is_stale "$ORIG_SCENARIO"; then
  SCENARIO_STALE=1
fi
# deep45 B-P2-12: execute private copies inside the
# 0700 report dir, not the shared folder originals
# (swap-after-check TOCTOU); copies deleted pre-pack
# deep47 B-P1-10: never execute (even --version probe)
# a symlinked or hash-mismatched artifact before the
# trust decision; private copy only for verified ones
if [ -n "${ARTIFACT:-}" ] && [ -f "$ARTIFACT" ] && [ -n "$BASE_ARTIFACT_SHA" ] && \
   [ "${SYMLINK_ARTIFACT:-0}" -eq 0 ] && [ "${ARTIFACT_HASH_MISMATCH:-0}" -eq 0 ]; then
  if cp "$ARTIFACT" "$OUT_DIR/.exec-artifact.com" 2>/dev/null && \
     chmod 700 "$OUT_DIR/.exec-artifact.com" 2>/dev/null && \
     [ "$(sha256sum "$OUT_DIR/.exec-artifact.com" 2>/dev/null | cut -d' ' -f1)" = "$BASE_ARTIFACT_SHA" ]; then
    # deep46 B-P1-5: probe the copy is executable here
    # (noexec report dir) before committing to it
    if "$OUT_DIR/.exec-artifact.com" --version >/dev/null 2>&1; then
      ARTIFACT="$OUT_DIR/.exec-artifact.com"
    else
      rm -f "$OUT_DIR/.exec-artifact.com"
      log "警告：产物私有副本在报告目录不可执行（noexec 挂载？），仍以原路径 $ORIG_ARTIFACT 执行（每次执行前 sha 复核）。"
    fi
  else
    rm -f "$OUT_DIR/.exec-artifact.com"
    log "警告：产物私有副本建立失败，仍以原路径执行（每次执行前 sha 复核）。"
  fi
fi
if [ -n "${ARTIFACT:-}" ] && { [ "${SYMLINK_ARTIFACT:-0}" -eq 1 ] || [ "${ARTIFACT_HASH_MISMATCH:-0}" -eq 1 ]; }; then
  log "组装检查：产物符号链接或哈希未核对一致，跳过私有副本执行探针（信任判定前不执行）。"
fi
if [ -n "${SCENARIO_EXEC:-}" ] && [ -f "$SCENARIO_EXEC" ] && [ -n "$BASE_SCENARIO_SHA" ]; then
  if cp "$SCENARIO_EXEC" "$OUT_DIR/.exec-scenario.txt" 2>/dev/null && \
     chmod 600 "$OUT_DIR/.exec-scenario.txt" 2>/dev/null && \
     [ "$(sha256sum "$OUT_DIR/.exec-scenario.txt" 2>/dev/null | cut -d' ' -f1)" = "$BASE_SCENARIO_SHA" ]; then
    SCENARIO_EXEC="$OUT_DIR/.exec-scenario.txt"
  else
    rm -f "$OUT_DIR/.exec-scenario.txt"
  fi
fi
# deep41 B-P2: scenario fallback dir mixed scan too
if [ -n "$SCENARIO" ] && [ "$(dirname "$SCENARIO")" != "$SCRIPT_DIR" ]; then
  # deep51 B-P1-8: fallback dir is not an assembly dir -
  # top-level files only, expected members exempt
  for _unk in "$(dirname "$SCENARIO")"/* "$(dirname "$SCENARIO")"/.[!.]*; do
    [ -e "$_unk" ] || continue
    [ -f "$_unk" ] || continue
    _lower="$(mixed_norm_name "$(basename "$_unk")")"
    case "$_lower" in
      scenario.txt|scenario.ini|readme.txt|readme.md|readme|manifest.json|manifest-mint.json|manifest-win11.json|manifest-server2022.json|vm-test-collect.sh|vm-test-collect.ps1) continue ;;
    esac
    if [ -n "${ARTIFACT_HINT:-}" ] && [ "$_lower" = "$ARTIFACT_HINT" ]; then continue; fi
    if mixed_unknown_name "$_lower"; then
      MIXED_UNKNOWN=1
      log "警告【组装检查·未知混放】：scenario 目录有未知条目 $(basename "$_unk")，请移走后重跑，收集包退出码 6。"
    fi
  done
fi
# deep28 A-P2-4：ReadMe 副本入包（与 collector 自带
# README.md 区分：只收 ReadMe* 变体，README.md 若标题
# 首行标题不是 "# vm-test-collect" 也收为场景 ReadMe；限 1MB）。
# deep43 A-P2-3: case-variant ReadMe names with identical
# content dedup by sha256 (ReadMe.md/readme.md/README.txt)
_rm_seen=" "
for rm_cand in "$SCRIPT_DIR"/ReadMe* "$SCRIPT_DIR"/README.txt "$SCRIPT_DIR"/readme*; do
  [ -f "$rm_cand" ] || continue
  _rm_sha="$(sha256sum "$rm_cand" 2>/dev/null | cut -d' ' -f1)"
  case "$_rm_seen" in
    *" $_rm_sha "*) log "ReadMe 副本去重：$(basename "$rm_cand") 与已入包 ReadMe 内容相同，跳过。"; continue ;;
  esac
  _rm_seen="$_rm_seen$_rm_sha "
  rm_size="$(stat -c '%s' "$rm_cand" 2>/dev/null || echo 0)"
  if [ "$rm_size" -le 1048576 ]; then
    if redact_copy "$rm_cand" "$OUT_DIR/19b-readme-$(basename "$rm_cand")"; then
      log "已收集 ReadMe 副本 19b-readme-$(basename "$rm_cand")（$rm_size 字节，脱敏后入包）"
    else
      CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
      log "警告：ReadMe 副本脱敏入包失败（不拷原文）：$rm_cand（收集包 exit 6）。"
    fi
  else
    log "警告：ReadMe $rm_cand 超过 1MB 未入包，请随包附原文。"
  fi
done
_rm_sha="$(sha256sum "$SCRIPT_DIR/README.md" 2>/dev/null | cut -d' ' -f1)"
case "$_rm_seen" in *" $_rm_sha "*) _rm_dup=1 ;; *) _rm_dup=0 ;; esac
if [ "$_rm_dup" -eq 0 ] && [ -f "$SCRIPT_DIR/README.md" ] && ! head -n 5 "$SCRIPT_DIR/README.md" 2>/dev/null | grep -qE '^#[[:space:]]*vm-test-collect([[:space:]]|$)'; then
  if redact_copy "$SCRIPT_DIR/README.md" "$OUT_DIR/19b-readme-README.md"; then
    log "已收集 ReadMe 副本 19b-readme-README.md（非 collector 自带说明，脱敏后入包）"
  else
    CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
    log "警告：ReadMe 副本脱敏入包失败（不拷原文）：$SCRIPT_DIR/README.md（收集包 exit 6）。"
  fi
fi

# --- P0-2/deep17：--fix 无有效 scenario 拒绝执行，但照常
# scan+打包（拒绝原因进包，不用重跑 scan 才能发包） ---
# 无声明时 fix 仍会按画像停用/mask 未声明的服务、purge 软件，
# ReadMe 若要求 Samba/DNS 等关键服务会被误伤且 purge 不可逆。
if [ "$MODE" = "fix" ] && [ "${FIX_NO_TTY:-0}" -eq 1 ]; then
  FIX_REFUSED="fix 模式无可用终端（stdin/stdout 非 tty 且 /dev/tty 不可用），管道输入不得预置确认词，fix 被拒绝；请在终端前台重跑 --fix（scan 照常）"
  log "错误：$FIX_REFUSED"
fi
if [ "$MODE" = "fix" ] && [ "$SCENARIO_OK" -ne 1 ]; then
  if [ "${SCENARIO_NO_HEADER:-0}" -eq 1 ]; then
    FIX_REFUSED="scenario 缺 [scenario] 段头，工具整文件拒绝加载，fix 被拒绝；请在 scenario 首行加 [scenario] 后重跑 --fix（scan 照常）"
  elif [ -n "${SCENARIO_BAD_ACCT:-}" ]; then
    FIX_REFUSED="scenario 账户名单含非法标识符/占位（见 run.log 非法名单行），fix 被拒绝；请写真实账户名后重跑 --fix（scan 照常）"
  elif [ -n "${SCENARIO_DUP:-}" ]; then
    FIX_REFUSED="scenario 有同键重复行（见 run.log 重复键清单），fix 被拒绝；请每键合并为一行后重跑 --fix（scan 照常）"
  elif [ -n "$SCENARIO_EMPTY" ]; then
    FIX_REFUSED="scenario 有空值声明行（$SCENARIO_EMPTY_COUNT 行，见 run.log 空值行清单），fix 被拒绝；请补值或删掉空行后重跑 --fix（scan 照常）"
  else
    FIX_REFUSED="--fix 无有效 scenario（未找到/为空/无已知声明键），fix 被拒绝；请对照 ReadMe 写好 scenario 放到脚本同目录再跑 --fix"
  fi
  log "错误：$FIX_REFUSED"
fi

# --- sudo 准备：scan 默认 sudo（shadow 面检查需要 root） ---
SUDO=()
if [ "$(id -u)" -eq 0 ]; then
  log "当前已是 root，scan 直接以 root 跑。"
elif [ -t 0 ]; then
  if [ "$MODE" = "fix" ]; then
    printf 'fix 必须以 root 跑（非 root 会大批权限失败/半成品）。用 sudo 吗？[Y/n] '
  else
    printf 'scan 需要 sudo 才能看全（密码老化/空口令等 shadow 面）。用 sudo 跑 scan 吗？[Y/n] '
  fi
  read -r ans || ans=""
  case "$ans" in
    n|N|no|NO)
      log "警告：你选择了非 root 运行，shadow 面检查（密码老化/空口令/弱口令/root 锁定等）只能报未知，报告不完整。"
      if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
        FIX_REFUSED="非 root 且未用 sudo，fix 被拒绝（拒绝以当前用户半成品修复）"
        log "错误：$FIX_REFUSED"
      fi
      ;;
    *)
      if sudo -v; then
        SUDO=(sudo)
        log "sudo 已就绪，以 root 跑。"
      else
        log "警告：sudo 失败，退回非 root scan，shadow 面检查只能报未知，报告不完整。"
        if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
          FIX_REFUSED="sudo 失败且非 root，fix 被拒绝（拒绝以当前用户半成品修复）"
          log "错误：$FIX_REFUSED"
        fi
      fi
      ;;
  esac
else
  log "警告：非交互终端，未请求 sudo，scan 以当前用户跑，shadow 面检查可能报未知。"
  if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
    FIX_REFUSED="非交互终端且非 root，fix 被拒绝（无法 sudo 提权）"
    log "错误：$FIX_REFUSED"
  fi
fi

# deep45 B-P2-12: manifest mismatch/missing -> artifact
# scan/show-config/dry-run run non-root (unverified
# binary must not get sudo); fix only after fix-hash
# confirmation restores ART_SUDO
ART_SUDO=("${SUDO[@]}")
if [ "${ARTIFACT_HASH_MISMATCH:-0}" -eq 1 ] && [ "${#SUDO[@]}" -gt 0 ]; then
  ART_SUDO=()
  log "警告：manifest 未核对/不一致，产物 scan/show-config/dry-run 以非 root 运行（未核产物不给 sudo）；fix 须 fix-hash 确认后才以 root 执行。"
fi
# --- 只读系统快照（不读 shadow 内容 / 私钥 / 浏览器数据） ---
snap_capture 01-os-release cat /etc/os-release
snap_capture 02-uname uname -a
snap_capture 03-id id
snap_capture 04-users sh -c 'echo "=== /etc/passwd 全量（不含 shadow） ==="; cat /etc/passwd; echo "=== UID 0 账户 ==="; awk -F: '\''$3==0 {print}'\'' /etc/passwd'
snap_capture 05-sudo-group getent group sudo
snap_capture 06-listening "${SUDO[@]}" ss -tulnp
snap_capture 07-failed-services systemctl --failed --no-pager
snap_capture 08-enabled-services systemctl list-unit-files --state=enabled --no-pager
if [ "${#SUDO[@]}" -gt 0 ] || [ "$(id -u)" -eq 0 ]; then
  snap_capture 09-ufw-status "${SUDO[@]}" ufw status verbose
else
  snap_capture 09-ufw-status sh -c 'command -v ufw >/dev/null 2>&1 && sudo -n ufw status verbose || echo "ufw 未安装或需要 sudo 密码（未强行提权）"'
fi
snap_capture 10-apt-sources sh -c 'cat /etc/apt/sources.list 2>/dev/null; ls /etc/apt/sources.list.d/ 2>/dev/null; cat /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null'
snap_capture 11-default-browser sh -c 'xdg-settings get default-web-browser 2>/dev/null; update-alternatives --query x-www-browser 2>/dev/null || echo "无 x-www-browser alternative"'
snap_capture 12-disk df -h
snap_capture 14-cron-timers sh -c 'echo "=== crontab ==="; crontab -l 2>&1; ls -la /etc/cron.d /etc/cron.daily 2>/dev/null; cat /etc/crontab 2>/dev/null; echo "=== systemd timers ==="; systemctl list-timers --all --no-pager 2>/dev/null'
snap_capture 15-processes ps auxww
snap_capture 16-packages sh -c 'dpkg -l 2>/dev/null || rpm -qa 2>/dev/null || echo "无 dpkg/rpm"'
snap_capture 17-hosts cat /etc/hosts
snap_capture 18-mint-dm-apache sh -c 'cat /etc/linuxmint/info 2>/dev/null || echo "无 /etc/linuxmint/info（非 Mint）"; for u in lightdm apache2 ssh postfix; do echo "=== $u ==="; systemctl status "$u" --no-pager 2>/dev/null || echo "$u 未安装或状态查询失败（未装不计快照失败）"; done; true'
# deep28 A-P2-4：fix 前 DM 指向 + apt hold 快照（事后核对
# DM 未被切、hold 未残留）
snap_capture 18b-dm-hold sh -c 'echo "=== display-manager.service 链接 ==="; ls -l /etc/systemd/system/display-manager.service 2>/dev/null || echo "无 display-manager.service 链接"; echo "=== /etc/X11/default-display-manager ==="; cat /etc/X11/default-display-manager 2>/dev/null || echo "无该文件"; echo "=== apt-mark showhold ==="; apt-mark showhold 2>/dev/null; echo "=== Seat:seat0 坏键 grep ==="; grep -rn "Seat:seat0" /etc/lightdm/ 2>/dev/null || echo "无 Seat:seat0 节"; true'
snap_capture 19-dpkg-audit sh -c 'dpkg --audit 2>/dev/null; echo "dpkg --audit 退出码 $?"' 
snap_capture 13-ccs-client sh -c 'ls -ld /opt/CyberPatriot 2>/dev/null || echo "/opt/CyberPatriot 不存在"; systemctl status "ccs*" "cyberpatriot*" --no-pager 2>/dev/null || echo "未找到 CCS Client systemd 服务（或服务名不同）"'

# 把 ccs-audit-out 的报告/fix 日志收进包，备份目录只收路径清单
# （备份本体可能很大，且回滚入口看清单即可定位）。
collect_ccs_out() {
  tag="$1"
  refresh_sudo || true
  src="$SCRIPT_DIR/ccs-audit-out"
  # deep41 B-P2: symlinked output dir refused
  if [ -L "$src" ]; then
    printf 'COLLECT-ERROR: ccs-audit-out 是符号链接，拒绝跟随收集：%s\n' "$src" \
      >"$OUT_DIR/$tag-ccs-audit-out-listing.txt"
    CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
    log "警告：ccs-audit-out 是符号链接，拒绝收集（收集包 exit 6）"
    return
  fi
  if [ ! -d "$src" ]; then
    printf 'ccs-audit-out 目录不存在：%s\n' "$src" >"$OUT_DIR/$tag-ccs-audit-out-listing.txt"
    log "已收集 $tag-ccs-audit-out-listing.txt（目录不存在）"
    return
  fi
  {
    printf 'ccs-audit-out 目录: %s\n\n' "$src"
    printf '路径清单（深度上限 4 层，更深层隔离路径不在清单内；含备份目录，备份本体未入包，按路径在虚拟机里找）：\n'
    find "$src" -maxdepth 4 -printf '%y %s %TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null \
      || find "$src" -maxdepth 4 -print
  } >"$OUT_DIR/$tag-ccs-audit-out-listing.txt" 2>&1
  redact_inplace "$OUT_DIR/$tag-ccs-audit-out-listing.txt" || true
  mkdir -p "$OUT_DIR/ccs-audit-out"
  copied=0
  while IFS= read -r -d '' f; do
    dest="$OUT_DIR/ccs-audit-out/$(basename "$f")"
    # deep41 B-P1-3: redact before bundling; sudo copy to
    # temp then redact, never bundle raw on failure
    if redact_copy "$f" "$dest" 2>/dev/null; then
      copied=$((copied + 1))
    elif sudo -n cp "$f" "$OUT_DIR/.ccs-out-tmp" 2>/dev/null \
         && redact_copy "$OUT_DIR/.ccs-out-tmp" "$dest" 2>/dev/null; then
      rm -f "$OUT_DIR/.ccs-out-tmp"
      copied=$((copied + 1))
    else
      rm -f "$OUT_DIR/.ccs-out-tmp" "$dest"
      CAPTURE_WRITE_FAIL=$((CAPTURE_WRITE_FAIL + 1))
      log "警告：无法脱敏复制 $f 入包（权限/脱敏失败，原文未入包，收集包 exit 6），清单里有其路径。"
    fi
  done < <(find "$src" -maxdepth 1 -type f \
             \( -name '*.txt' -o -name '*.log' \) \
             -newermt "@$START_EPOCH" -print0 2>/dev/null)
  log "已收集 $tag-ccs-audit-out-listing.txt 及本次运行报告/fix 日志脱敏副本（$copied 个，旧报告未混入）"
}

# scan 摘要（fix 确认前核对用，也进 00-summary）：只从已收集的
# 21-scan-before.txt / 20-show-config.txt 提取关键行打印，
# 原文完整保留在包里，不做过滤删减。
print_scan_summary() {
  echo "--- $1 ---"
  echo "  selected_profile: ${SELECTED_PROFILE:-未解析到}（平台期望 ${EXPECTED_PROFILE:-未知}）"
  echo "  scan 退出码: ${SCAN_RC:-未运行}（工具口径 0=全清 3=WARN/MANUAL剩余 2=FAIL剩余 1=错误）"
  scan_file="$OUT_DIR/21-scan-before.txt"
  if [ -f "$scan_file" ]; then
    summary_line="$(grep -m1 '汇总：' "$scan_file" 2>/dev/null || true)"
    if [ -n "$summary_line" ]; then printf '  %s\n' "$summary_line" | sanitize_term; fi
    fail_n="$(grep -c '^\[FAIL\]' "$scan_file" 2>/dev/null || true)"
    warn_n="$(grep -c '^\[WARN\]' "$scan_file" 2>/dev/null || true)"
    manual_n="$(grep -c '^\[MANUAL\]' "$scan_file" 2>/dev/null || true)"
    echo "  [FAIL] 检查项行数: ${fail_n:-0}  [WARN] 检查项行数: ${warn_n:-0}  [MANUAL] 检查项行数: ${manual_n:-0}（项数口径，与上方汇总行对照，全文见 21-scan-before.txt）"
    base_n="$(grep -c 'scenario_baseline' "$scan_file" 2>/dev/null || true)"
    echo "  scenario_baseline 行数: ${base_n:-0}"
    if [ "${base_n:-0}" -gt 0 ]; then
      grep 'scenario_baseline' "$scan_file" 2>/dev/null | head -n 20 | sed 's/^/    /' | sanitize_term
      if [ "$base_n" -gt 20 ]; then
        echo "    …（其余 $((base_n - 20)) 行见 21-scan-before.txt 全文）"
      fi
    fi
  else
    echo "  21-scan-before.txt 不存在（scan 未运行或产物缺失）"
  fi
  echo "  show-config 退出码: ${SHOW_CONFIG_RC:-未运行}"
  cfg_file="$OUT_DIR/20-show-config.txt"
  if [ -f "$cfg_file" ]; then
    cfg_warn="$(grep -iE 'warn|警告|error|错误' "$cfg_file" 2>/dev/null | head -n 15 || true)"
    if [ -n "$cfg_warn" ]; then
      echo "  show-config 警告/错误行（最多 15 行，全文见 20-show-config.txt）:"
      printf '%s\n' "$cfg_warn" | sed 's/^/    /' | sanitize_term
    else
      echo "  show-config 警告/错误行: 无"
    fi
  else
    echo "  20-show-config.txt 不存在（产物缺失或未运行）"
  fi
  echo "--- scan 摘要结束 ---"
}

# 收集包退出码（不含打包失败 7，打包后覆盖）：优先级 6 > 4 > 5。
# deep20 P1-4：scan/复扫退出码非 {0,2,3}（含 1 错误、124 超时）
# 一律判 6（包不完整不当成功）；show-config/version 非 0 同口径。
scan_rc_bad() {
  case "${1:-}" in
    ""|0|2|3) return 1 ;;
    *) return 0 ;;
  esac
}
# deep38 P2：取消判定改结构化标记行（工具整行
# 「已取消。」/「选择无效次数过多，已取消。」），
# 不再 grep 全文子串（报告正文含已取消不误判）
fix_cancelled_marker() {
  [ -n "${OUT_DIR:-}" ] && [ -f "$OUT_DIR/22-fix.typescript.txt" ] && \
    tr -d '\r' <"$OUT_DIR/22-fix.typescript.txt" 2>/dev/null | \
    grep -qE '^(选择无效次数过多，)?已取消。$'
}
collector_rc() {
  # deep21 P2-4：forensics/guesser 任一非 0（含 124 超时）判 6
  # deep37 B-P1-4：dry-run rc 白名单 {0,2,3} 外一律 6
  # （含 1/124/126/137 及其他异常码；空=未跑不升）
  case "${DRY_RUN_RC:-}" in
    ""|0|2|3) ;;
    *) echo 6; return ;;
  esac
  if [ "${SYMLINK_INPUT:-0}" -eq 1 ]; then echo 6; return; fi
  if [ "${EXEC_SHA_MISMATCH:-0}" -eq 1 ]; then echo 6; return; fi
  if [ "${MIXED_COM:-0}" -eq 1 ]; then echo 6; return; fi
  if [ "${MIXED_MANIFEST:-0}" -eq 1 ]; then echo 6; return; fi
  if [ "${MIXED_UNKNOWN:-0}" -eq 1 ]; then echo 6; return; fi
  if [ "${CAPTURE_WRITE_FAIL:-0}" -gt 0 ] || [ -z "$ARTIFACT" ] || scan_rc_bad "$SCAN_RC" \
     || scan_rc_bad "$SCAN_AFTER_RC" \
     || { [ -n "$VERSION_RC" ] && [ "$VERSION_RC" -ne 0 ]; } \
     || { [ -n "$SHOW_CONFIG_RC" ] && [ "$SHOW_CONFIG_RC" -ne 0 ]; } \
     || { [ -n "${FORENSICS_RC:-}" ] && [ "$FORENSICS_RC" -ne 0 ]; }; then
    echo 6; return
  fi
  if [ -n "$FIX_REFUSED" ]; then echo 4; return; fi
  # deep37 B-P2/deep38：工具选号屏取消（结构化标记行）
  # 收集包退出码升 4（fix 取消），不按 fix 非零 5 报
  if fix_cancelled_marker; then
    echo 4; return
  fi
  if [ -n "$FIX_RC" ] && [ "$FIX_RC" -ne 0 ]; then echo 5; return; fi
  echo 0
}

SELECTED_PROFILE=""
PROFILE_OK=0
VERSION_RC=""
SHOW_CONFIG_RC=""
SCAN_RC=""
SCAN_AFTER_RC=""
FIX_RC=""
DRY_RUN_RC=""
FORENSICS_RC=""
FORENSICS_DETAIL=""

if [ -z "$ARTIFACT" ]; then
  log "未找到 ccs-audit 产物。系统快照已收集，照样打包。"
  printf '未找到产物。把对应平台的 .com 放到脚本同一文件夹再跑一次。\n平台=%s 期望产物=%s\n注意：只认平台专属名，裸名 ccs-audit 不会被选中（防串台）。\n' \
    "$PLATFORM" "${ARTIFACT_HINT:-未知}" >"$OUT_DIR/20-artifact-missing.txt"
  if [ "$MODE" = "fix" ]; then
    if [ -z "$FIX_REFUSED" ]; then
      FIX_REFUSED="未找到对应平台产物，fix 未执行"
    fi
    printf '%s\n平台=%s 期望产物=%s\n本包只有系统快照，没有 scan 报告（收集包退出码 6，只有快照不当成功）。\n' \
      "$FIX_REFUSED" "$PLATFORM" "${ARTIFACT_HINT:-未知}" >"$OUT_DIR/22-fix-refused.txt"
  fi
elif [ "${SYMLINK_ARTIFACT:-0}" -eq 1 ]; then
  # deep41 B-P1-4: symlinked artifact never executed
  # (no version/show-config/scan/forensics/dry-run/fix);
  # snapshot only, collector exit 6, fix refused
  log "错误：产物是符号链接，拒绝执行（只收快照，收集包 exit 6）；请拷真实 .com 文件后重跑。"
  printf '产物是符号链接，拒绝执行：%s\n本包只有系统快照，没有 scan 报告（收集包退出码 6）。\n' \
    "$ARTIFACT" >"$OUT_DIR/20-artifact-symlink.txt"
  CAPTURE_TIMEOUT=60
  run_capture 20-artifact-sha256 sha256sum "$ARTIFACT"
  run_capture 20-artifact-stat stat "$ARTIFACT"
  if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
    FIX_REFUSED="产物是符号链接，拒绝执行，fix 未执行；请拷真实文件后重跑 --fix"
    printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
  fi
elif [ "${ARTIFACT_HASH_MISMATCH:-0}" -eq 1 ] && ! {
       [ -t 0 ] && printf 'manifest 未核对/不一致。执行未核产物（--version/scan/dry-run，非 root）请输入 run-hash 并回车，其他输入只收快照：' && read -r _run_hash_ans && [ "$_run_hash_ans" = "run-hash" ]; }; then
  log "错误：manifest 未核对且未输入 run-hash 确认，拒绝执行未核产物（只收快照，收集包 exit 6）。"
  printf 'manifest 未核对/不一致且未确认 run-hash，产物未执行。本包只有系统快照（收集包退出码 6）。\n' >"$OUT_DIR/20-artifact-unverified.txt"
  CAPTURE_TIMEOUT=60
  run_capture 20-artifact-sha256 sha256sum "$ARTIFACT"
  run_capture 20-artifact-stat stat "$ARTIFACT"
  if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
    FIX_REFUSED="manifest 未核对且未确认 run-hash，fix 未执行"
    printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
  fi
else
  chmod +x "$ARTIFACT" 2>/dev/null || true
  # deep24 P1-8：scan/forensics 含 apt 模拟+全盘遍历，慢盘 VM 300s 易被杀，统一 900s
  CAPTURE_TIMEOUT=900
  run_capture 20-version "$ARTIFACT" --version
  VERSION_RC=$?
  if [ "$VERSION_RC" -ne 0 ]; then
    log "警告：产物 --version 退出码 $VERSION_RC，产物可能不可执行（noexec 文件系统/串台/损坏）；请把产物拷到家目录再试。"
    if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
      FIX_REFUSED="产物不可执行（--version 退出码 $VERSION_RC），fix 被拒绝"
    fi
  fi
  run_capture 20-artifact-sha256 sha256sum "$ARTIFACT"
  # deep32：manifest 三态核对已提前到启动组装检查（见上方
  # MANIFEST_STATE/MANIFEST_DETAIL），此处不重复判定。
  run_capture 20-artifact-stat stat "$ARTIFACT"
  # deep21 P2-3：show-config 与 scan/fix 同身份（sudo）跑，
  # 画像确认与实际执行不分叉
  # deep38 P1-6：show-config 前刷新 sudo，捕获版不盲等
  refresh_sudo || true
  if [ -n "$SCENARIO_EXEC" ]; then
    run_capture_here 20-show-config "${ART_SUDO[@]}" "$ARTIFACT" show-config --scenario "$SCENARIO_EXEC"
  else
    run_capture_here 20-show-config "${ART_SUDO[@]}" "$ARTIFACT" show-config
  fi
  SHOW_CONFIG_RC=$?
  if [ "$SHOW_CONFIG_RC" -ne 0 ]; then
    log "警告：show-config 退出码 $SHOW_CONFIG_RC（scenario 解析/画像加载可能失败，见 20-show-config.txt 全文）。"
    if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
      FIX_REFUSED="show-config 失败（退出码 $SHOW_CONFIG_RC），scenario/画像未确认，fix 被拒绝"
    fi
  fi
  SELECTED_PROFILE="$(sed -n 's/^selected_profile: *\([^ ]*\).*/\1/p' \
    "$OUT_DIR/20-show-config.txt" 2>/dev/null | head -n 1)"
  log "selected_profile=${SELECTED_PROFILE:-未解析到}（平台期望 ${EXPECTED_PROFILE:-未知}）"
  if [ "${IS_LMDE:-0}" -eq 1 ] && [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
    FIX_REFUSED="LMDE 非 Mint 21 Ubuntu 系，cp-mint 画像不适用，fix 被拒绝（scan 照常；请确认镜像是否为 Mint 21）"
  fi
  if [ -n "$EXPECTED_PROFILE" ] && [ "$SELECTED_PROFILE" = "$EXPECTED_PROFILE" ]; then
    PROFILE_OK=1
  else
    log "警告：selected_profile 与平台期望不一致（产物可能串台或已静默降级），scan 照常收集，fix 将被拒绝。"
    if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
      FIX_REFUSED="selected_profile=${SELECTED_PROFILE:-未知} 与平台期望 ${EXPECTED_PROFILE:-未知} 不一致，fix 被拒绝（防串台）"
    fi
  fi

  # scan（sudo 只读；报告写 ccs-audit-out，事后入包）。
  # scan 前刷新 sudo 时间戳，避免长跑中途在重定向里要密码。
  refresh_sudo || true
  if [ -n "$SCENARIO_EXEC" ]; then
    run_capture_here 21-scan-before "${ART_SUDO[@]}" "$ARTIFACT" scan --scenario "$SCENARIO_EXEC"
  else
    run_capture_here 21-scan-before "${ART_SUDO[@]}" "$ARTIFACT" scan
  fi
  SCAN_RC=$?
  log "scan 退出码 $SCAN_RC（工具口径 0=全清 3=WARN/MANUAL剩余 2=FAIL剩余 1=错误；2/3 是审计结果，不是脚本崩了）"
  # deep21 P2-3：复核 scan 头部 selected_profile 与期望一致，
  # 不一致拒绝 fix（确认屏画像与 fix 画像分叉无人报警的旧口径）
  SCAN_PROFILE="$(sed -n 's/^selected_profile: *\([^ ]*\).*/\1/p' \
    "$OUT_DIR/21-scan-before.txt" 2>/dev/null | head -n 1)"
  if [ -n "$EXPECTED_PROFILE" ] && [ -n "$SCAN_PROFILE" ] && \
     [ "$SCAN_PROFILE" != "$EXPECTED_PROFILE" ]; then
    log "警告：scan 头部 selected_profile=$SCAN_PROFILE 与平台期望 $EXPECTED_PROFILE 不一致，fix 将被拒绝（防串台）。"
    if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
      FIX_REFUSED="scan 画像 $SCAN_PROFILE 与平台期望 $EXPECTED_PROFILE 不一致，fix 被拒绝（防串台）"
    fi
  fi

  # forensics / guesser 只读候选底稿（fix 前收集，免得证据被修掉；
  # 不跑 browser 子命令，不收浏览器数据）
  # deep21 P2-4：五项 rc 逐项记录，任一非 0 进 summary 并判 exit 6
  FORENSICS_RC=0; FORENSICS_DETAIL=""; FORENSICS_FAIL_N=0
  # deep25 A-P2-9：forensics/guesser 单项 300s（五项各 900s
  # 最坏拖 75 分钟），跑完复位防后续项继承
  CAPTURE_TIMEOUT=300
  # deep38 P1-6：forensics 循环前刷新 sudo，捕获版不盲等
  refresh_sudo || true
  for spec in "21-forensics-users forensics users" \
              "21-forensics-find-media forensics find-media" \
              "21-forensics-startup forensics startup" \
              "21-forensics-procs forensics procs" \
              "21-guesser guesser"; do
    set -- $spec
    cap_name="$1"; shift
    run_capture_here "$cap_name" "${ART_SUDO[@]}" "$ARTIFACT" "$@"
    cap_rc=$?
    FORENSICS_DETAIL="$FORENSICS_DETAIL $cap_name=$cap_rc"
    if [ "$cap_rc" -ne 0 ]; then
      FORENSICS_RC="$cap_rc"
      FORENSICS_FAIL_N=$((FORENSICS_FAIL_N + 1))
      log "警告：$cap_name 退出码 $cap_rc（124=超时），取证底稿不完整，收集包 exit 6。"
    fi
  done

  CAPTURE_TIMEOUT=60
  # deep31 A-P2-1：底稿不完整不放行 fix——scan 失败/超时
  # （rc 非 0/2/3）或 forensics 五项全灭时拒绝 fix；forensics
  # 部分失败确认词加 -forensics 并红字警告（见确认屏）。
  if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ]; then
    case "$SCAN_RC" in
      0|2|3) ;;
      *) FIX_REFUSED="scan 底稿不完整（退出码 $SCAN_RC，1=错误/124=超时），fix 被拒绝；请查 21-scan-before.txt 后重跑 --fix，不要在底稿不完整时盲修" ;;
    esac
  fi
  if [ "$MODE" = "fix" ] && [ -z "$FIX_REFUSED" ] && [ "${FORENSICS_FAIL_N:-0}" -ge 5 ]; then
    FIX_REFUSED="forensics/guesser 五项全失败（$FORENSICS_DETAIL），取证底稿全灭，fix 被拒绝；请查各 21-forensics-*.txt 后重跑 --fix"
  fi
  if [ "$MODE" = "fix" ]; then
    if [ -n "$FIX_REFUSED" ]; then
      log "错误：$FIX_REFUSED"
      printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
    else
      # deep28 A-P1-2/A-P2-4：确认词之前先跑捕获版 dry-run
      # 计划（--yes --dry-run 只预览不执行，含高危项计划），
      # 包级 purge/install/服务动作确认屏可见并入包。
      # deep40 B-P1-7: bind dry-run plan to sha recorded
      # BEFORE dry-run; symlink inputs refuse fix
      DRYRUN_ARTIFACT_SHA="$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)"
      DRYRUN_SCENARIO_SHA="$(sha256sum "$SCENARIO" 2>/dev/null | cut -d' ' -f1)"
      # deep42 B-P1-1: manifest-ok verdict binds expected sha
      if [ "$MANIFEST_STATE" = "ok" ] && [ -n "$EXPECTED_ARTIFACT_SHA" ] && \
         [ "$DRYRUN_ARTIFACT_SHA" != "$EXPECTED_ARTIFACT_SHA" ]; then
        FIX_REFUSED="产物在 manifest 核对后已被更换（sha256 与 manifest 期望不一致），fix 被拒绝，请重跑 --fix 重新核对"
        printf '\033[31m错误：%s\033[0m\n' "$FIX_REFUSED"
        log "错误：$FIX_REFUSED"
        printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
      fi
      if [ "${SYMLINK_INPUT:-0}" -eq 1 ]; then
        FIX_REFUSED="产物/scenario/manifest 是符号链接，fix 被拒绝（防 TOCTOU 换文件），请拷真实文件后重跑"
        printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
        log "错误：$FIX_REFUSED"
      fi
      if [ "${SYMLINK_INPUT:-0}" -eq 1 ]; then
        # deep41 B-P1-4: no dry-run execution on symlink inputs
        printf '符号链接输入，dry-run 未执行。\n' >"$OUT_DIR/21b-fix-dry-run.txt"
        DRY_RUN_RC=1
      else
        refresh_sudo || true
        CAPTURE_TIMEOUT=900
        run_capture_here 21b-fix-dry-run "${ART_SUDO[@]}" "$ARTIFACT" fix --dry-run --yes --scenario "$SCENARIO_EXEC"
        DRY_RUN_RC=$?
        CAPTURE_TIMEOUT=60
      fi
      log "dry-run 计划退出码 $DRY_RUN_RC（全文 21b-fix-dry-run.txt；2/3 为计划未完成/WARN 剩余，不等于不能 fix）"
      # deep37 B-P1-4：dry-run rc 白名单 {0,2,3} 外一律
      # 拒绝 fix 且收集包升 6（计划不完整不盲修）。
      case "$DRY_RUN_RC" in
        0|2|3) ;;
        *)
          FIX_REFUSED="dry-run 计划不完整（退出码 $DRY_RUN_RC，不在白名单 0/2/3 内：124=超时/137=被杀/126=不可执行/1=真错误），fix 被拒绝；请查 21b-fix-dry-run.txt，底稿完整后重跑 --fix，不要输普通 fix 强行执行"
          printf '\033[31m错误：%s\033[0m\n' "$FIX_REFUSED"
          log "错误：$FIX_REFUSED"
          printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
          ;;
      esac
      if [ "${SYMLINK_INPUT:-0}" -eq 1 ]; then DRY_RUN_RC=1; fi
      if [ "$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)" != "$DRYRUN_ARTIFACT_SHA" ] || \
         [ "$(sha256sum "$SCENARIO" 2>/dev/null | cut -d' ' -f1)" != "$DRYRUN_SCENARIO_SHA" ]; then
        FIX_REFUSED="dry-run 前后产物/scenario 已变化（sha256 不一致），计划与执行对象不一致，fix 被拒绝，请重跑 --fix"
        printf '\033[31m错误：%s\033[0m\n' "$FIX_REFUSED"
        log "错误：$FIX_REFUSED"
        printf '%s\n' "$FIX_REFUSED" >"$OUT_DIR/22-fix-refused.txt"
        DRY_RUN_RC=1
      fi
      case "$DRY_RUN_RC" in
        0|2|3)
      # --- P0-1：fix 前台直跑，清单/选号/高危确认全部终端可见 ---
      echo ""
      echo "================================================================"
      echo "警告：即将执行 fix，会修改系统。先确认已打虚拟机快照！"
      printf '  产物：    %s\n' "$ARTIFACT" | sanitize_term
      echo "            修改时间 $(stat -c '%y' "$ARTIFACT" 2>/dev/null)，sha256 前缀 $(file_sha_prefix "$ARTIFACT")"
      printf '            版本：%s\n' "$(artifact_version_line)" | sanitize_term
      printf '  scenario：%s\n' "$SCENARIO" | sanitize_term
      echo "            修改时间 $(stat -c '%y' "$SCENARIO" 2>/dev/null)，sha256 前缀 $(file_sha_prefix "$SCENARIO")"
      printf '  画像：    %s\n' "$SELECTED_PROFILE" | sanitize_term
      echo "--- scenario 全部已知声明原文（对照 ReadMe 逐字核对，含 allow_network/external_mail/mail_server、required_cron/at_users、shares/hosts、reset_last_change 等改变修复范围的键） ---"
      scenario_confirm_lines "$SCENARIO" || echo "  （未解析到声明行）"
      # deep29 A-P2-18：SUDO_USER 优先；剥行内注释后 token 精确比对
      OPERATOR_NAME="${SUDO_USER:-$(id -un)}"
      if awk -v op="$OPERATOR_NAME" '
        BEGIN { in_scen = 1 }
        /^[[:space:]]*\[/ {
          in_scen = ($0 ~ /^[[:space:]]*\[[[:space:]]*scenario[[:space:]]*\][[:space:]]*([#;].*)?\r?$/)
          next
        }
        in_scen && /^[[:space:]]*(authorized_users|admins)[[:space:]]*=/ {
          line = $0; sub(/[[:space:]]+#.*$/, "", line); sub(/;.*$/, "", line)
          eq = index(line, "="); val = substr(line, eq + 1)
          n = split(val, toks, /[,[:space:]]+/)
          for (i = 1; i <= n; i++) if (toks[i] == op) found = 1
        }
        END { exit(found ? 0 : 1) }' "$SCENARIO" 2>/dev/null; then
        printf '  当前操作员 %s 在 authorized_users/admins 名单内。\n' "$OPERATOR_NAME" | sanitize_term
      else
        printf '  警告：当前操作员 %s 不在 authorized_users/admins 名单内（名字写错或漏写自己，fix 可能删/摘错账户）！\n' "$OPERATOR_NAME" | sanitize_term
      fi
      echo "--- dry-run 计划退出码：$DRY_RUN_RC（白名单 0/2/3 外已在上方直接拒绝 fix 且收集包升 6；全文见 21b-fix-dry-run.txt） ---"
      # deep41 B-P2: full [dry-run] verb list incl RUN
      echo "--- dry-run 全部计划行 [dry-run]（FS_SET/FS_APPEND/FS_WRITE/FS_COMMENT/FS_INSERT_BEFORE/FS_INSERT_AFTER/FS_BUMP_SUCCESS/FS_STRIP_TOKEN/FS_TOKEN_APPEND/RUN/RUN_REQ/VALIDATE/QUARANTINE/PKG_INSTALL/服务/防火墙/GUARD/CALLBACK/MANIFEST_NOTE，全部列出不截断） ---"
      grep -F '[dry-run]' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无 [dry-run] 计划行）"
      echo "--- dry-run RUN/RUN_REQ 行（全部列出不截断） ---"
      grep -E '\bRUN(_REQ)?\b' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无 RUN 行）"
      echo "--- dry-run purge/remove 行（不可逆，全部列出不截断） ---"
      grep -iE 'purge|remove' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无 purge/remove 行）"
      echo "--- dry-run 服务停止/禁用/屏蔽行（全部列出不截断） ---"
      # deep30 A-P1-1：V_SVC 动作描述为中文，旧英文正则整类
      # 漏 stop/disable 行；中文动词+英文同查且不截断。
      grep -iE '停止服务|禁用服务|屏蔽服务|启用服务|拉起服务|stop|disable|mask' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无服务停止/禁用/屏蔽行）"
      # deep31 A-P1-4：删账户/摘组/隔离/改老化/杀进程/PAM/
      # sudoers/防火墙删除行全量列出不截断（旧确认屏整类漏列，
      # 这些动作不可逆或有锁死风险，必须确认前可见）。
      echo "--- dry-run 删账户/摘组/隔离/账户老化/杀进程/PAM/sudoers/防火墙删除行（全部列出不截断） ---"
      grep -iE 'userdel|deluser|gpasswd|QUARANTINE|隔离|chage|pkill|/etc/pam|/etc/sudoers|ufw.*(delete|删除)|防火墙.*删除|(^|[^a-z])kill([^a-z]|$)' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无删账户/摘组/隔离/老化/杀进程/PAM/sudoers/防火墙删除行）"
      # deep37 B-P2：确认屏补 usermod/passwd -l/groupdel/
      # iptables -F|-D/nft flush/crontab -r/FS_WRITE 敏感
      # 文件行（全部列出不截断）
      echo "--- dry-run 账户/组/防火墙清空/crontab/敏感文件写行（全部列出不截断） ---"
      grep -iE 'usermod|passwd[[:space:]]+(-l|--lock)|groupdel|iptables.*([[:space:]]-F([[:space:]]|$)|[[:space:]]-D([[:space:]]|$)|--flush|--delete)|nft[[:space:]]+flush|crontab[[:space:]]+-r|FS_WRITE.*(/etc/(passwd|shadow|group|gshadow|sudoers|pam\.d|ssh/sshd_config|fstab|hosts))' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无 usermod/passwd -l/groupdel/iptables -F|-D/nft flush/crontab -r/FS_WRITE 敏感文件行）"
      # deep37 B-P2：PKG_INSTALL 全量单列不截断
      echo "--- dry-run PKG_INSTALL 行（全部列出不截断） ---"
      grep -E 'PKG_INSTALL' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term; [ "${PIPESTATUS[0]}" -eq 0 ] || echo "  （无 PKG_INSTALL 行）"
      echo "--- dry-run 其余包级动作（全部列出不截断） ---"
      grep -iE 'install|upgrade|hold|gdm3|lightdm|sddm|grub|reboot|shutdown|update-grub' "$OUT_DIR/21b-fix-dry-run.txt" 2>/dev/null | sed 's/^/  /' | sanitize_term || true
      echo "  （重点核对 cups/bluetooth/openvpn/rsync/avahi/squid/ModemManager 与业务服务 smbd/nmbd、bind9/named、isc-dhcp-server、slapd、dovecot、nfs-server、dnsmasq、nginx、apache2、sshd、postfix、vsftpd 是否为 ReadMe 关键服务：漏声明 required_services 时工具会停用+mask，purge 不可逆）"
      echo "fix 的可修复清单、选号提示、高危逐项确认都会显示在本终端，"
      echo "由你当场回答，脚本不会自动 yes。看不懂的确认先选否/回车跳过。"
      echo "deep23 防线：fix 绝不重启/关机、绝不安装/切换 display manager、grub 只查不改；"
      echo "dry-run 计划或确认清单若出现 gdm3/lightdm/sddm/grub 包安装、update-grub 或重启类动作，一律选否并截图发回。"
      echo "终端记录 typescript 会入包（含 fix 期间全部输入），不要输入密码。"
      echo "fix 中途不要按 Ctrl-C（apt/事务中断风险）；出现补轮提示 = 需再跑一遍 --fix，不是已收尾。"
      print_scan_summary "fix 前 scan 摘要（确认前先核对：FAIL/WARN、scenario_baseline、show-config 警告、画像对不对）" | tee -a "$OUT_DIR/run.log"
      CONFIRM_WORD="fix"
      if [ "$SCENARIO_FALLBACK" -eq 1 ] || [ "$ARTIFACT_FALLBACK" -eq 1 ]; then
        printf '\033[31m警告：scenario/产物不在本文件夹（回落搜索命中），可能是另一台的文件！\033[0m\n'
        CONFIRM_WORD="$CONFIRM_WORD-fallback"
      fi
      if [ "${ARTIFACT_STALE:-0}" -eq 1 ] || [ "${SCENARIO_STALE:-0}" -eq 1 ]; then
        echo "警告：产物或 scenario 超过 1 天未修改（可能陈旧/昨天的）！"
        CONFIRM_WORD="$CONFIRM_WORD-stale"
      fi
      if [ "$VERSION_MISMATCH" -eq 1 ]; then
        echo "警告：系统版本与期望不符（$PLATFORM $DISTRO_VER）！"
        CONFIRM_WORD="$CONFIRM_WORD-version"
      fi
      if [ "${ARTIFACT_HASH_MISMATCH:-0}" -eq 1 ]; then
        printf '警告【manifest %s】：%s！\n' "${MANIFEST_STATE:-未核对}" "${MANIFEST_DETAIL:-产物哈希未核对}" | sanitize_term
        CONFIRM_WORD="$CONFIRM_WORD-hash"
      fi
      if [ "${FORENSICS_FAIL_N:-0}" -gt 0 ]; then
        printf '\033[31m警告：forensics/guesser 有 %s 项失败/超时（%s），取证底稿不完整！\033[0m\n' "$FORENSICS_FAIL_N" "$FORENSICS_DETAIL" | sanitize_term
        CONFIRM_WORD="$CONFIRM_WORD-forensics"
      fi
      # deep42 B-P2-5: mixed folder entries enter confirm gate
      if [ "${MIXED_COM:-0}" -eq 1 ] || [ "${MIXED_MANIFEST:-0}" -eq 1 ] || \
         [ "${MIXED_UNKNOWN:-0}" -eq 1 ]; then
        printf '\033[31m警告：文件夹混放（他平台 .com=%s 他平台 manifest=%s 未知条目=%s），可能组错文件夹！\033[0m\n' \
          "${MIXED_COM:-0}" "${MIXED_MANIFEST:-0}" "${MIXED_UNKNOWN:-0}"
        CONFIRM_WORD="$CONFIRM_WORD-mixed"
      fi
      if [ -n "${SCENARIO_UNKNOWN:-}" ]; then
        printf '警告：scenario 未知键：%s（拼写错误会被工具忽略）\n' "$(printf '%s' "$SCENARIO_UNKNOWN" | tr '\n' ' ')" | sanitize_term
        CONFIRM_WORD="$CONFIRM_WORD-unknown"
      fi
      echo "================================================================"
      # deep35 B-P2-5：确认时记录产物/scenario/manifest 完整
      # sha256，确认后 fix 前复核（防确认与执行之间被换文件）
      CONFIRM_ARTIFACT_SHA="$DRYRUN_ARTIFACT_SHA"
      CONFIRM_SCENARIO_SHA="$DRYRUN_SCENARIO_SHA"
      CONFIRM_MANIFEST_SHA=""
      if [ -n "${MANIFEST_FILE:-}" ] && [ -f "$MANIFEST_FILE" ]; then
        CONFIRM_MANIFEST_SHA="$(sha256sum "$MANIFEST_FILE" 2>/dev/null | cut -d' ' -f1)"
      fi
      printf '确认执行 fix 请输入 %s 并回车，其他任何输入取消：' "$CONFIRM_WORD"
      read -r confirm || confirm=""
      if [ "$confirm" = "$CONFIRM_WORD" ] && [ "${#SUDO[@]}" -gt 0 ]; then sudo -v || true; fi
      if [ "$confirm" != "$CONFIRM_WORD" ]; then
        log "你取消了 fix（未输入 $CONFIRM_WORD）。scan 报告照常打包。"
        printf '用户在确认环节取消 fix。\n' >"$OUT_DIR/22-fix-cancelled.txt"
        FIX_REFUSED="用户取消 fix"
      elif ! verify_exec_inputs || \
           { [ "$MANIFEST_STATE" = "ok" ] && [ -n "$EXPECTED_ARTIFACT_SHA" ] && \
             [ "$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)" != "$EXPECTED_ARTIFACT_SHA" ]; } || \
           [ "$(sha256sum "$ARTIFACT" 2>/dev/null | cut -d' ' -f1)" != "$CONFIRM_ARTIFACT_SHA" ] || \
           [ "$(sha256sum "$SCENARIO" 2>/dev/null | cut -d' ' -f1)" != "$CONFIRM_SCENARIO_SHA" ] || \
           { [ -n "$CONFIRM_MANIFEST_SHA" ] && \
             [ "$(sha256sum "$MANIFEST_FILE" 2>/dev/null | cut -d' ' -f1)" != "$CONFIRM_MANIFEST_SHA" ]; }; then
        # deep35 B-P2-5：确认后文件被换，拒绝 fix
        printf '\033[31m错误：确认后产物/scenario/manifest 已变化（sha256 不一致），fix 被拒绝，请重跑 --fix 重新确认！\033[0m\n'
        log "错误：确认后产物/scenario/manifest sha256 变化，fix 被拒绝（TOCTOU 防线）。"
        printf '确认后文件变化，fix 被拒绝。\n' >"$OUT_DIR/22-fix-refused.txt"
        FIX_REFUSED="确认后文件变化（TOCTOU），fix 被拒绝"
      else
        ART_SUDO=("${SUDO[@]}")
        FIX_CMD=("${ART_SUDO[@]}" "$ARTIFACT" fix --scenario "$SCENARIO_EXEC")
        # sudo 已在 sha 复核前刷新，复核紧贴 exec
        cd "$SCRIPT_DIR" || exit 1
        # deep48 B-P2: background in same process group
        # (tty interaction kept, no job control) +
        # registered PID so the trap can terminate and
        # wait the whole fix tree on Ctrl-C
        if command -v script >/dev/null 2>&1; then
          printf -v FIX_QUOTED '%q ' "${FIX_CMD[@]}"
          script -qec "$FIX_QUOTED" "$OUT_DIR/22-fix.typescript.txt" &
          FIX_CHILD_PID=$!
          wait "$FIX_CHILD_PID"; FIX_RC=$?
          FIX_CHILD_PID=""
        else
          echo "（本机无 script 命令，fix 前台直跑不录制；fix 日志事后从 ccs-audit-out 收集入包）"
          "${FIX_CMD[@]}" &
          FIX_CHILD_PID=$!
          wait "$FIX_CHILD_PID"; FIX_RC=$?
          FIX_CHILD_PID=""
        fi
        {
          printf '$ %s\n' "${FIX_CMD[*]}"
          printf 'scenario: %s\nselected_profile: %s\n' "$SCENARIO" "$SELECTED_PROFILE"
          printf '[fix exit code: %s]\n' "$FIX_RC"
          printf '终端记录见 22-fix.typescript.txt（如有）；fix 日志与备份路径见 ccs-audit-out 清单。\n'
        } >"$OUT_DIR/22-fix.txt"
        redact_inplace "$OUT_DIR/22-fix.typescript.txt" || true
        log "fix 结束，退出码 $FIX_RC（工具口径 0=全清 3=WARN/MANUAL剩余 2=FAIL剩余 1=错误；非零不等于失败，看复扫）。开始复扫。"
        # deep27 A-P1-1：复扫与初扫同规模，显式 900s（旧继承
        # forensics 后的 60s，慢机必被杀误判不完整）；快照项
        # 复位 60s。scan 类一律 900、snapshot 类 60，不靠继承。
        refresh_sudo || true
        CAPTURE_TIMEOUT=900
        run_capture_here 23-scan-after "${ART_SUDO[@]}" "$ARTIFACT" scan --scenario "$SCENARIO_EXEC"
        SCAN_AFTER_RC=$?
        CAPTURE_TIMEOUT=60
        log "复扫退出码 $SCAN_AFTER_RC（工具口径 0=全清 3=WARN/MANUAL剩余 2=FAIL剩余 1=错误）"
        snap_capture 24-listening-after "${SUDO[@]}" ss -tulnp
        snap_capture 25-failed-services-after systemctl --failed --no-pager
        snap_capture 24b-apt-after sh -c 'echo "=== apt-mark showhold ==="; apt-mark showhold 2>/dev/null; echo "=== dpkg --audit ==="; dpkg --audit 2>/dev/null; echo "dpkg --audit 退出码 $?"; echo "=== sources 摘要 ==="; grep -hE "^(deb|URIs:|Suites:)" /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null; true'
      fi
          ;;
      esac
    fi
  fi
fi

collect_ccs_out 26

# deep48 B-P2: cleanup + recursive redact +
# whitelist deletion BEFORE summary/file list, so
# the list matches the bundle (no deleted files,
# post-redact sizes)
# deep34 B-P2-14：打包前删目录内符号链接（不跟随），包 0600
find "$OUT_DIR" -type l -print -delete >>"$OUT_DIR/run.log" 2>/dev/null || true
# deep42 B-P1-2: delete unredacted temps, recursive redact
rm -f "$OUT_DIR/.ccs-out-tmp" "$OUT_DIR"/.timed-pgid-* 2>/dev/null || true
find "$OUT_DIR" -name '*.redact-tmp' -delete 2>/dev/null || true
# deep43 B-P2-5: process substitution keeps the
# CAPTURE_WRITE_FAIL counter in this shell
while IFS= read -r -d '' pf; do
  redact_inplace "$pf" || true
done < <(find "$OUT_DIR" -type f \( -iname '*.txt' -o -iname '*.log' -o -iname '*.inf' -o -iname '*.xml' -o -iname '*.json' -o -iname '*.md' -o -iname '*.conf' -o -iname '*.cfg' -o -iname '*.ini' -o -iname '*.yaml' -o -iname '*.yml' -o -iname '*.csv' \) -print0 2>/dev/null)
  # deep45 B-P2-12: whitelist-out deleted, exec copies never bundle
  rm -f "$OUT_DIR/.exec-artifact.com" "$OUT_DIR/.exec-scenario.txt" 2>/dev/null || true
  find "$OUT_DIR" -type f ! -iname '*.txt' ! -iname '*.log' ! -iname '*.inf' ! -iname '*.xml' ! -iname '*.json' ! -iname '*.md' ! -iname '*.conf' ! -iname '*.cfg' ! -iname '*.ini' ! -iname '*.yaml' ! -iname '*.yml' ! -iname '*.csv' -delete 2>/dev/null || true
# --- 汇总页 ---
{
  printf 'vm-test-collect 报告（collector 版本 deep53-2026-12-22）\n'
  printf '主机: %s\n时间: %s\n模式: %s\n' "$HOST" "$STAMP" "$MODE"
  printf '平台: %s (ID=%s VERSION_ID=%s)\n' "$PLATFORM" "$DISTRO_ID" "$DISTRO_VER"
  printf '产物: %s\n' "${ARTIFACT:-未找到}"
  printf 'manifest 组装检查: %s（%s）\n' "${MANIFEST_STATE:-未核对}" "${MANIFEST_DETAIL:-无}"
  if [ "${MIXED_MANIFEST:-0}" -eq 1 ]; then printf '警告: 同目录有他平台/非期望 manifest 混放（见 run.log，收集包 exit 6）；manifest 副本已脱敏入包 19c-*。\n'; fi
  printf 'selected_profile: %s（期望 %s）\n' "${SELECTED_PROFILE:-未解析到}" "${EXPECTED_PROFILE:-未知}"
  printf 'scenario: %s（有效声明: %s，空值行: %s）\n' "${SCENARIO:-未找到}" "$SCENARIO_OK" "$SCENARIO_EMPTY_COUNT"
  if [ -n "$SCENARIO_EMPTY" ]; then
    printf 'scenario 空值行（fix 已/将被拒绝，请补值或删整行）:\n%s\n' "$SCENARIO_EMPTY"
  fi
  if [ "$(id -u)" -eq 0 ]; then
    printf 'scan 身份: root（直接以 root 运行）\n'
  elif [ "${#SUDO[@]}" -gt 0 ]; then
    printf 'scan 身份: sudo (root)\n'
  else
    printf 'scan 身份: 当前用户（shadow 面可能缺失）\n'
  fi
  printf '\n【工具 ccs-audit 退出码】0=全清 3=WARN/MANUAL剩余 2=FAIL剩余 1=错误（2/3 是审计结果，不是脚本崩了）\n'
  printf '产物 --version 退出码: %s\n' "${VERSION_RC:-未运行}"
  printf 'show-config 退出码: %s\n' "${SHOW_CONFIG_RC:-未运行}"
  printf 'scan 退出码: %s\n' "${SCAN_RC:-未运行}"
  printf 'forensics/guesser 退出码:%s\n' "${FORENSICS_DETAIL:- 未运行}"
  if [ "$MODE" = "fix" ]; then
    printf 'dry-run 计划退出码: %s（白名单 0/2/3 外拒绝 fix 且收集包升 6）\n' "${DRY_RUN_RC:-未运行}"
    printf 'fix 退出码: %s（非零不等于失败，看复扫）\n' "${FIX_RC:-未执行}"
    printf '复扫退出码: %s\n' "${SCAN_AFTER_RC:-未运行}"
  fi
  printf '\n【收集包 vm-test-collect 退出码】0=正常 2=参数错 4=fix拒绝/取消 5=fix非零（不等于失败，看复扫）6=产物缺失/scan/复扫/forensics/guesser失败或超时/show-config失败、包不完整不当成功 7=打包失败 1=无法建报告目录 130=Ctrl-C中断partial 143=TERM中断partial（优先级 7>6>4>5）\n'
  printf '本次收集包退出码: %s（打包失败时改为 7；最终以终端与报告目录 run.log 末尾为准）\n' "$(collector_rc)"
  printf '发包前先看收集包退出码与本页；exit 6 只有快照，不当成功。\n'
  if [ -z "$ARTIFACT" ]; then printf '警告: 未找到产物，本包只有系统快照，没有 scan 报告（exit 6，不当成功）！\n'; fi
  if [ -n "$VERSION_RC" ] && [ "$VERSION_RC" -ne 0 ]; then printf '警告: 产物不可执行（--version 退出码 %s），换到家目录再试！\n' "$VERSION_RC"; fi
  if scan_rc_bad "$SCAN_RC"; then printf '警告: scan 执行失败/超时（工具退出码 %s，124=超时），报告不完整（收集包 exit 6）！\n' "$SCAN_RC"; fi
  if scan_rc_bad "$SCAN_AFTER_RC"; then printf '警告: 复扫执行失败/超时（工具退出码 %s，124=超时），报告不完整（收集包 exit 6）！\n' "$SCAN_AFTER_RC"; fi
  if [ -n "$SHOW_CONFIG_RC" ] && [ "$SHOW_CONFIG_RC" -ne 0 ]; then printf '警告: show-config 失败/超时（退出码 %s），scenario/画像未确认（收集包 exit 6）！\n' "$SHOW_CONFIG_RC"; fi
  if [ -n "${FORENSICS_RC:-}" ] && [ "$FORENSICS_RC" -ne 0 ]; then printf '警告: forensics/guesser 有单项失败/超时（%s），取证底稿不完整（收集包 exit 6）！\n' "$FORENSICS_DETAIL"; fi
  if [ -n "$FIX_RC" ] && [ "$FIX_RC" -ne 0 ]; then printf '注意: fix 退出码非零（%s；3=WARN/MANUAL剩余 2=FAIL剩余 1=错误/日志写失败），不等于 fix 失败，请看复扫 23-scan-after.txt（收集包 exit 5；复扫干净时 exit 5 可能只是日志写失败）！\n' "$FIX_RC"; fi
  if [ -n "$FIX_REFUSED" ]; then printf 'fix 状态: %s\n' "$FIX_REFUSED"; fi
  # deep28 A-P2-5/A-P1-3：补轮保活剩余须再跑一遍 fix；
  # 弱密码 MANUAL 剩余与自动失败区分。
  if [ -f "$OUT_DIR/22-fix.typescript.txt" ] && grep -q '补轮' "$OUT_DIR/22-fix.typescript.txt" 2>/dev/null; then printf '注意: fix 出现补轮保活/补轮项上报，须再跑一遍 --fix 并把两包都发回（第二遍仍有补轮再跑第三遍并说明）。\n'; fi
  if [ -f "$OUT_DIR/23-scan-after.txt" ] && grep -q 'MANUAL.*弱密码\|弱密码.*MANUAL' "$OUT_DIR/23-scan-after.txt" 2>/dev/null; then printf '注意: 复扫仍有弱密码 MANUAL 剩余（人工改密后从 weak_password_users 移除再复扫）；fix 退出码非零先看 findings 明细区分 MANUAL 剩余与自动修复真失败。\n'; fi
  if [ -f "$OUT_DIR/20-version.txt" ]; then printf '产物版本: %s\n' "$(artifact_version_line)"; fi
  # deep27 A-P1-7：选号屏取消时工具返回 3，summary 明示取消
  if fix_cancelled_marker; then printf '注意: 用户在选号屏取消了 fix（fix 未执行，退出码 %s），不要当已修复！\n' "${FIX_RC:-未知}"; fi
  printf '快照单项失败: %s 项（%s；缺面明示，不升 exit 6，分析时注意对应文件）\n' "$SNAPSHOT_FAIL" "${SNAPSHOT_DETAIL:-无}"
  if [ "$CAPTURE_WRITE_FAIL" -gt 0 ]; then printf '警告: %s 个收集文件写盘失败，本包不完整（收集包 exit 6）！\n' "$CAPTURE_WRITE_FAIL"; fi
  printf '说明: 全部输出完整保存、未过滤（scenario/ReadMe/manifest 包内副本行级脱敏，同 ps1 口径，原文件未改）；未收集密码哈希/私钥/浏览器数据；脚本未联网、未开隧道；默认不改系统配置（scan 报告落盘 ccs-audit-out 除外）。\n'
  printf '敏感面提醒: 包内含全进程命令行（ps auxww）、apt 源全文、crontab、passwd/hosts 全量，可能含手敲凭据/token，发包前留意。\n'
  printf '包大小/sha256 在打包后才知道，见终端与报告目录 run.log/00-summary.txt 末尾三行（完成/大小/sha256）；包内副本打包时还没有这三行，属正常。\n'
} >"$OUT_DIR/00-summary.txt"
print_scan_summary "scan 摘要" >>"$OUT_DIR/00-summary.txt"
{
  printf '\n文件清单（递归，相对路径 大小）:\n'
  # deep49 B-P2-5: recursive list incl ccs-audit-out
  ( cd "$OUT_DIR" && find . -type f -printf '%P %s\n' 2>/dev/null | sort )
} >>"$OUT_DIR/00-summary.txt"

BUNDLE="$BUNDLE_DIR/vm-test-report-$HOST-$STAMP.tar.gz"
# deep36 A-P2: disk precheck (report size x2 headroom)
_report_kb="$(du -sk "$OUT_DIR" 2>/dev/null | cut -f1)"
_free_kb="$(df -Pk "$BUNDLE_DIR" 2>/dev/null | awk 'NR==2{print $4}')"
if [ -n "$_report_kb" ] && [ -n "$_free_kb" ] && [ "$_free_kb" -lt $((_report_kb * 2)) ]; then
  log "警告：磁盘可用空间不足（可用 ${_free_kb}KB，报告 ${_report_kb}KB，需 2 倍余量），打包可能失败（退出码 7）。"
fi
redact_inplace "$OUT_DIR/00-summary.txt" || true
redact_inplace "$OUT_DIR/run.log" || true
redact_inplace "$OUT_DIR/22-fix.txt" || true
TAR_OK=0
BUNDLE_SIZE=""
BUNDLE_SHA=""
if [ -L "$BUNDLE" ]; then rm -f "$BUNDLE"; fi
# deep49 B-P2-5: tmp must not be a pre-planted link
BUNDLE_TMP="$(mktemp "$BUNDLE.tmp.XXXXXX" 2>/dev/null)" || BUNDLE_TMP=""
trap '' INT TERM
if [ -n "$BUNDLE_TMP" ] && [ ! -L "$BUNDLE_TMP" ] && \
   (umask 077; tar -czf "$BUNDLE_TMP" -C "$BUNDLE_DIR" "$(basename "$OUT_DIR")") \
     2>>"$OUT_DIR/run.log" && [ ! -L "$BUNDLE_TMP" ] && chmod 600 "$BUNDLE_TMP" 2>/dev/null && mv "$BUNDLE_TMP" "$BUNDLE"; then
  TAR_OK=1
  chmod 600 "$BUNDLE" 2>/dev/null || true
  BUNDLE_SIZE="$(stat -c '%s' "$BUNDLE" 2>/dev/null)"
  BUNDLE_SHA="$(sha256sum "$BUNDLE" 2>/dev/null | cut -d' ' -f1)"
  # 最后三行（完成/大小/sha256）打包后才知道，只能写进报告目录
  # 的 run.log/00-summary.txt 末尾；包内副本没有这三行，属正常。
  log "完成: $BUNDLE"
  log "大小: $BUNDLE_SIZE 字节"
  log "sha256: $BUNDLE_SHA"
  log "把这个包发回聊天即可（发包前先看收集包退出码与 00-summary.txt）。"
else
  rm -f "$BUNDLE"; [ -n "${BUNDLE_TMP:-}" ] && rm -f "$BUNDLE_TMP"
  log "打包失败: tar 错误见上方 run.log，报告目录在这里，整个文件夹发回也行"
  log "报告目录: $OUT_DIR"
fi

FINAL_RC="$(collector_rc)"
if [ "$TAR_OK" -ne 1 ]; then FINAL_RC=7; fi
case "$FINAL_RC" in
  0) FINAL_MSG="正常" ;;
  4) FINAL_MSG="fix 拒绝/取消，报告包已照常生成" ;;
  5) FINAL_MSG="fix 非零（不等于失败，看复扫 23-scan-after.txt），报告包已生成" ;;
  6) FINAL_MSG="产物缺失或 scan/复扫/show-config 失败或超时，本包只有快照/不完整，不当成功" ;;
  7) FINAL_MSG="打包失败，把报告目录整个文件夹发回" ;;
  *) FINAL_MSG="见 00-summary.txt" ;;
esac
log "收集包退出码: $FINAL_RC（$FINAL_MSG）"
if [ "$TAR_OK" -eq 1 ]; then
  {
    printf '\n完成: %s\n大小: %s 字节\nsha256: %s\n' "$BUNDLE" "$BUNDLE_SIZE" "$BUNDLE_SHA"
    printf '收集包退出码: %s（%s）\n' "$FINAL_RC" "$FINAL_MSG"
    printf '（以上为打包后补记，包内 00-summary.txt 副本无此段，属正常）\n'
  } >>"$OUT_DIR/00-summary.txt"
fi
COMPLETED=1
if [ "$FINAL_RC" -ne 0 ]; then
  echo "注意：$FINAL_MSG（收集包退出码 $FINAL_RC）" >&2
  if [ -n "$FIX_REFUSED" ]; then echo "fix 状态：$FIX_REFUSED" >&2; fi
fi
exit "$FINAL_RC"
