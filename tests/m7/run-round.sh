#!/usr/bin/env bash
# run-round.sh — M7 真实练习镜像实测 harness 驱动（设计文档 §7.2 / §6 M7 行）
#
# 用途：编排“准备 → bake → 拷入 → 扫描 → 取证底稿 → 一键/确认修复 →
#       复扫 → 报告/undo”全流程的步骤、产物落盘与退出码判定。
# 本脚本只做编排与记录，不实现产品功能，不接触、不监控、不修改官方
# 评分服务（设计 §7.1 红线）。
#
# 前置条件（任一不满足即在 preflight 失败退出，绝不冒充实测）：
#   1. 真实 CP 官方公开训练镜像文件已提供（--image），且有来源记录
#      与 sha256（--image-sha256 或同名 .sha256 文件）；
#   2. 干净快照已创建（snapshot.sh create），或使用 filecopy 后端且
#      原始镜像副本已封存；
#   3. 虚拟化后端可用（qemu / VMware Workstation Pro / filecopy，
#      见 snapshot-restore.md）；本机无可用虚拟化时 preflight 直接失败；
#   4. 工作树内 make cp-artifact 可跑（selftest 门禁 + APE build +
#      schema validate + pack + 隔离 smoke + manifest）。
#
# 用法：
#   run-round.sh --image <镜像文件> --profile <cp-debian|cp-mint|cp-win11|cp-winsrv> \
#       --round <cp19-tr2|...> --difficulty <base|mid|deep|R1|R2|R3|semifinal|final> \
#       [--team-config <队伍场景配置>] [--artifact <已 bake 产物，缺省现 bake>] \
#       [--transport ssh|vmrun|manual] [--guest-host <ssh 目标>] \
#       [--run-dir <输出目录，缺省 tests/m7/runs/<profile>/<round>-<difficulty>/<时间戳>-<序号>>] \
#       [--dry-run] [--skip-bake] [--auto-yes]
#
#   --dry-run：只打印全流程（每步的命令、输入、输出、退出码判定、
#     前置条件），不执行任何步骤，不碰镜像、不启动虚拟机。
#   --skip-bake：跳过 bake 步，使用 --artifact 指定的已 bake 产物。
#   --auto-yes：一键修复步使用 auto（须 baked config 显式授权
#     [core] auto_fix_authorized=true，否则该步拒绝执行并失败）。
#     不传 --auto-yes 时，修复步只做交互式 fix 入口提示，由选手在
#     靶机上确认（harness 只记录，不代选手确认）。
#
# 退出码：0 = 全流程完成且全部步骤通过；非 0 = 某步失败（失败即停，
#   失败步编号与日志路径打印到 stderr）；2 = 用法/前置条件错误。
# 每步日志：<run-dir>/steps/<NN>-<step>.log；步骤清单：
#   <run-dir>/steps/STEP-INDEX.md（每步命令、退出码、开始/结束时间）。
#
# 诚实边界（设计 §7.1/§7.9）：本脚本的任何输出都不是“满分证明”；
# 满分声明只能由 acceptance-report-template.md 按 §7.9 九条门槛逐条
# 判定后给出；未达标时只能冻结为差距清单，不得用自建靶场或纸面清单
# 冒充真实镜像满分证明。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKTREE="$(cd "$SCRIPT_DIR/../.." && pwd)"
SNAPSHOT_SCRIPT="$SCRIPT_DIR/snapshot.sh"

IMAGE=""
IMAGE_SHA256=""
PROFILE=""
ROUND=""
DIFFICULTY=""
TEAM_CONFIG=""
ARTIFACT=""
TRANSPORT="manual"
GUEST_HOST=""
RUN_DIR=""
DRY_RUN=0
SKIP_BAKE=0
AUTO_YES=0

usage() {
    sed -n '2,40p' "${BASH_SOURCE[0]}"
    exit 2
}

# ---- 参数解析 -------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        --image)          IMAGE="$2"; shift 2 ;;
        --image-sha256)   IMAGE_SHA256="$2"; shift 2 ;;
        --profile)        PROFILE="$2"; shift 2 ;;
        --round)          ROUND="$2"; shift 2 ;;
        --difficulty)     DIFFICULTY="$2"; shift 2 ;;
        --team-config)    TEAM_CONFIG="$2"; shift 2 ;;
        --artifact)       ARTIFACT="$2"; shift 2 ;;
        --transport)      TRANSPORT="$2"; shift 2 ;;
        --guest-host)     GUEST_HOST="$2"; shift 2 ;;
        --run-dir)        RUN_DIR="$2"; shift 2 ;;
        --dry-run)        DRY_RUN=1; shift ;;
        --skip-bake)      SKIP_BAKE=1; shift ;;
        --auto-yes)       AUTO_YES=1; shift ;;
        -h|--help)        usage ;;
        *) echo "run-round.sh：未知参数 $1" >&2; usage ;;
    esac
done

[ -n "$IMAGE" ]      || { echo "run-round.sh：缺少 --image" >&2; usage; }
[ -n "$PROFILE" ]    || { echo "run-round.sh：缺少 --profile" >&2; usage; }
[ -n "$ROUND" ]      || { echo "run-round.sh：缺少 --round" >&2; usage; }
[ -n "$DIFFICULTY" ] || { echo "run-round.sh：缺少 --difficulty" >&2; usage; }

case "$PROFILE" in
    cp-debian|cp-mint|cp-win11|cp-winsrv) ;;
    *) echo "run-round.sh：未知 profile $PROFILE（应为 cp-debian/cp-mint/cp-win11/cp-winsrv）" >&2; exit 2 ;;
esac
case "$TRANSPORT" in
    ssh|vmrun|manual) ;;
    *) echo "run-round.sh：未知 transport $TRANSPORT（应为 ssh/vmrun/manual）" >&2; exit 2 ;;
esac
[ "$SKIP_BAKE" -eq 1 ] && [ -z "$ARTIFACT" ] && {
    echo "run-round.sh：--skip-bake 须同时给 --artifact" >&2; exit 2; }
[ "$TRANSPORT" = "ssh" ] && [ -z "$GUEST_HOST" ] && {
    echo "run-round.sh：--transport ssh 须同时给 --guest-host" >&2; exit 2; }

if [ -z "$RUN_DIR" ]; then
    STAMP="$(date -u +%Y%m%d-%H%M%S)"
    BASE="$SCRIPT_DIR/runs/$PROFILE/$ROUND-$DIFFICULTY"
    n=1
    while [ -e "$BASE/$STAMP-$n" ]; do n=$((n + 1)); done
    RUN_DIR="$BASE/$STAMP-$n"
fi

# 队伍场景配置缺省：出厂模板（configs/profiles/<profile>.conf）。
# 有队伍场景文件时以它为准（bake 前须先过 pack --validate-only）。
if [ -z "$TEAM_CONFIG" ]; then
    TEAM_CONFIG="$WORKTREE/configs/profiles/$PROFILE.conf"
fi
if [ "$SKIP_BAKE" -eq 0 ] && [ -z "$ARTIFACT" ]; then
    ARTIFACT="$WORKTREE/dist/ccs-audit-$PROFILE.com"
fi
MANIFEST="$WORKTREE/dist/manifest.json"

# ---- 步骤表（step 编号固定，dry-run 与实跑共用同一张表） -----------
# 每步：编号 | 名称 | 前置条件 | 命令（$RUN_DIR/$IMAGE 等变量展开后） |
#       产物 | 退出码判定
#
# 00 preflight        镜像文件存在；sha256 可核对；snapshot.sh 存在；
#                     虚拟化后端可用；工作树 make cp-artifact 可用；
#                     步骤 09 正向验证 ID 已在工作树构建注册表内校验（B2）
#                     命令：本脚本内 preflight()；产物：run-manifest.json
#                     判定：任一检查失败 → 退出 2，全流程不开始
# 01 snapshot-restore 干净快照存在（snapshot.sh list 可见）
#                     命令：snapshot.sh restore --image "$IMAGE" --name clean
#                     产物：steps/01-snapshot-restore.log
#                     判定：退出 0 才是干净初始状态；否则失败即停
# 02 boot-wait        虚拟机可启动；guest 可达（transport 决定方式）
#                     命令：vmrun start / qemu 启动 / manual 人工启动后
#                       等待 guest 就绪（ssh 连通或 vmrun getGuestIPAddress）
#                     产物：steps/02-boot-wait.log、guest-ip.txt
#                     判定：超时（缺省 600 秒）未就绪 → 失败即停
# 03 bake             工作树干净；team config 通过 schema 校验
#                     命令：make cp-artifact CP_CONFIG="$TEAM_CONFIG"
#                       CP_ARTIFACT="$ARTIFACT" CP_MANIFEST="$MANIFEST"
#                       （--skip-bake 时跳过，改核对 --artifact 存在且
#                       manifest.json 与其 sha256 一致）
#                     产物：$ARTIFACT、$MANIFEST（artifact/config sha256）
#                     判定：make 退出 0 且 manifest 含 artifact sha256；
#                       随后用 $ARTIFACT 复验步骤 09 正向验证 ID（B2）
# 04 copy-in          guest 就绪；artifact 存在
#                     命令：scp "$ARTIFACT" "$GUEST_HOST":~/ccs-audit.com
#                       或 vmrun CopyFileFromHostToGuest；manual：人工拷入
#                     产物：steps/04-copy-in.log、guest artifact sha256 回读
#                     判定：guest 内 sha256 与 manifest 一致，否则失败即停
#                       （B4：远端路径加引号在 guest 求值；人工 transport
#                       等完成记录 manual/04-copy-in.done 里的 sha256 再比对）
# 05 forensics-baseline  artifact 已拷入；guest 内可执行
#                     命令（guest）：./ccs-audit.com forensics report \
#                       --output ~/m7/forensics-baseline.txt \
#                       --json-output ~/m7/forensics-baseline.json
#                     产物：forensics-baseline.txt/.json（拷回 run-dir）
#                     判定：退出 0 且两份底稿已取回本地才记“已生成”（B4）；
#                       forensics 只读，失败不阻断但须记录
# 06 scan-baseline    同上
#                     命令（guest）：./ccs-audit.com scan --json \
#                       --profile "$PROFILE" > ~/m7/scan-baseline.json
#                       （同时保留文本报告 ./ccs-audit-out/report-*.txt）
#                     产物：scan-baseline.json、report-baseline.txt
#                     判定：scan 退出码 0=全 PASS、2=有 FAIL（两者皆为
#                       “扫描成功”，只记录不失败）；其他退出码 → 失败即停
# 07 fix              baked config 显式授权 auto（auto_fix_authorized=true）
#                     且 --auto-yes；否则只做交互入口提示
#                     命令（guest）：./ccs-audit.com auto --yes
#                       （未授权/未传 --auto-yes：打印交互入口说明，
#                       由选手在靶机上执行 fix 并确认，本步记为 manual）
#                     产物：fix.log（或 manual-fix-note.md）
#                     判定：auto 退出 0；manual 模式下选手确认完成后
#                       由选手在 run-dir 写 manual-fix-note.md 再继续
# 08 rescan           修复已完成
#                     命令（guest）：./ccs-audit.com scan --json \
#                       --profile "$PROFILE" > ~/m7/scan-after.json
#                     产物：scan-after.json、report-after.txt
#                     判定：同 06；并用 diff-scan 比对 baseline/after，
#                       diff 退出 0=一致、1=有差异（预期有差异）、2=用法错
# 09 positive-verify  复扫完成
#                     命令（guest）：定向复扫 required services/software/
#                       accounts（scan --only <各平台注册表真实 ID>，见
#                       文件头 POS_IDS 表；B2）
#                     产物：positive-verify.json（取回 run-dir/guest/）
#                     判定：任一 required 项未通过 → 记为 penalty 风险，
#                       本步失败即停（不得继续出报告）；另核对 JSON 是否
#                       覆盖全部预期检查 ID，缺项即失败
# 10 collect          guest 仍可达
#                     命令：scp/vmrun 取回 ~/m7/*、./ccs-audit-out/*、
#                       备份/隔离区清单（undo manifest）
#                     产物：run-dir 内全部原始产物
#                     判定：任一清单内文件缺失 → 失败即停（B4：人工
#                       transport 先等产物拷入 run-dir/guest/ 再逐项校验）
# 11 shutdown-verify  产物已取回
#                     命令：关机；snapshot.sh verify --image "$IMAGE"
#                       （filecopy 后端：磁盘 sha256 与 pristine 一致；
#                       qemu/vmware 后端：快照仍在且虚拟机已关机）
#                     产物：steps/11-shutdown-verify.log
#                     判定：verify 失败 → 镜像疑似被污染，失败即停
# 12 report-scaffold  全部产物齐全
#                     命令：cp tests/m7/cp19-tr2-comparison.csv 为
#                       run-dir/comparison.csv（结果列待填）；
#                       cp tests/m7/acceptance-report-template.md 为
#                       run-dir/acceptance-report.md（判定栏待填）
#                     产物：comparison.csv、acceptance-report.md、
#                       run-manifest.json（补全 artifact/config/image
#                       sha256、commit、日期、每步退出码）
#                     判定：文件齐全即完成；本步不做任何满分判定
# ---------------------------------------------------------------------

STEP_NAMES="preflight snapshot-restore boot-wait bake copy-in
forensics-baseline scan-baseline fix rescan positive-verify
collect shutdown-verify report-scaffold"

log_step() { # $1=编号 $2=名称 $3=退出码 $4=备注
    printf '%s | %s | rc=%s | %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$2" "$3" "$4" \
        >> "$RUN_DIR/steps/STEP-INDEX.md"
}

run_logged() { # $1=编号 $2=名称；其余为命令
    local n="$1" name="$2"; shift 2
    local log="$RUN_DIR/steps/$n-$name.log"
    echo "--- step $n $name：开始 $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$log"
    echo "--- 命令：$*" | tee -a "$log"
    set +e
    "$@" >>"$log" 2>&1
    local rc=$?
    set -e
    echo "--- step $n $name：结束 rc=$rc $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$log"
    log_step "$n" "$name" "$rc" "见 $log"
    return "$rc"
}

fail() { echo "run-round.sh：$*" >&2; exit "${2:-1}"; }

# ---- guest 命令执行抽象（见 tests/m7/guest-transport.sh） ---------------
# ssh：ssh "$GUEST_HOST" <命令>；vmrun：vmrun -T ws runProgramInGuest；
# manual：打印命令，由选手在靶机上执行，harness 不代执行。
# B4：远端路径一律在 guest 求值——调用方必须把远端路径加引号
# （如 '~/m7/scan-baseline.rc'），不得让控制机 shell 先展开 `~`；
# manual/vmrun 每步须经完成记录（manual/<step>.done）回读退出码与产物，
# 不得在回读前就记“已生成/已完成”。
. "$SCRIPT_DIR/guest-transport.sh"

# ---- 09 正向验证检查 ID（B2） ------------------------------------------
# 各平台注册表中的真实 ID（步骤 09 只用这些；旧写法里的
# required_group_members / required_software 在 Linux 注册表不存在，
# scan --only 会直接退出 1，required_services 也没跑成）：
#   Linux（Debian 12 / Mint 21）：required_services,group_members,required_software
#   Windows（Windows Server 2022）：win_required_services,win_group_membership,win_required_software
# 目标平台为 Windows Server 2022 / Mint 21 / Debian 12；Win11 Answer Key
# 只是训练参考，不作为目标平台。
case "$PROFILE" in
    cp-debian|cp-mint)  POS_PLATFORM="linux";   POS_IDS="required_services,group_members,required_software" ;;
    cp-win11|cp-winsrv) POS_PLATFORM="windows"; POS_IDS="win_required_services,win_group_membership,win_required_software" ;;
esac

# validate_positive_ids <二进制>：校验步骤 09 的 ID 全部存在于该二进制的
# 注册表（list-checks --platform）；缺失则返回 2。preflight 用工作树构建
# 先验（碰镜像前拦下），步骤 03 后再用实际要拷入的 artifact 复验。
validate_positive_ids() {
    local bin="$1"
    [ -x "$bin" ] || { echo "run-round.sh：校验正向验证 ID 失败：二进制不存在或不可执行：$bin" >&2; return 2; }
    local ids
    ids="$("$bin" list-checks --platform "$POS_PLATFORM" 2>/dev/null | awk 'NR>1 && $1 != "共" {print $1}')"
    [ -n "$ids" ] || { echo "run-round.sh：校验正向验证 ID 失败：list-checks 无输出：$bin" >&2; return 2; }
    local missing="" id old_ifs="$IFS"
    IFS=','
    for id in $POS_IDS; do
        printf '%s\n' "$ids" | grep -qx "$id" || missing="$missing $id"
    done
    IFS="$old_ifs"
    if [ -n "$missing" ]; then
        echo "run-round.sh：正向验证 ID 不存在于 $bin（平台 $POS_PLATFORM）：$missing" >&2
        echo "run-round.sh：请先修注册表/步骤 09 ID 表，勿用未注册 ID 跑实测（B2）" >&2
        return 2
    fi
    return 0
}

# ---- dry-run：打印全流程，不执行 ------------------------------------
if [ "$DRY_RUN" -eq 1 ]; then
    cat <<EOF
run-round.sh --dry-run（不执行，只打印全流程）
  image:      $IMAGE
  profile:    $PROFILE
  round:      $ROUND
  difficulty: $DIFFICULTY
  team-config: $TEAM_CONFIG
  artifact:   $ARTIFACT
  transport:  $TRANSPORT
  run-dir:    $RUN_DIR
  auto-yes:   $AUTO_YES

EOF
    sed -n '/^# ---- 步骤表/,/^# ---.*$/p' "${BASH_SOURCE[0]}" | sed 's/^# //;s/^#$//'
    echo
    echo "dry-run 结束：未执行任何步骤，未碰镜像，未启动虚拟机。"
    exit 0
fi

# ---- 00 preflight ----------------------------------------------------
mkdir -p "$RUN_DIR/steps"
{
    echo "# run-round 步骤索引"
    echo
    echo "- image: $IMAGE"
    echo "- profile: $PROFILE"
    echo "- round: $ROUND"
    echo "- difficulty: $DIFFICULTY"
    echo "- team-config: $TEAM_CONFIG"
    echo "- artifact: $ARTIFACT"
    echo "- transport: $TRANSPORT"
    echo "- run-dir: $RUN_DIR"
    echo "- 开始：$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
} > "$RUN_DIR/steps/STEP-INDEX.md"

echo "step 00 preflight：检查镜像、sha256、快照、虚拟化后端、工作树"
[ -f "$IMAGE" ] || fail "镜像文件不存在：$IMAGE" 2
if [ -z "$IMAGE_SHA256" ] && [ -f "$IMAGE.sha256" ]; then
    IMAGE_SHA256="$(awk '{print $1}' "$IMAGE.sha256")"
fi
[ -n "$IMAGE_SHA256" ] || fail "未提供镜像 sha256（--image-sha256 或 <镜像>.sha256 文件）" 2
echo "$IMAGE_SHA256  $IMAGE" | sha256sum -c - || fail "镜像 sha256 不符，拒绝实测" 2
[ -x "$SNAPSHOT_SCRIPT" ] || fail "snapshot.sh 不可执行：$SNAPSHOT_SCRIPT" 2
"$SNAPSHOT_SCRIPT" status --image "$IMAGE" >/dev/null \
    || fail "虚拟化后端不可用或镜像后端无法识别（见 snapshot-restore.md）" 2
"$SNAPSHOT_SCRIPT" list --image "$IMAGE" | grep -q '^clean$' \
    || fail "干净快照 clean 不存在：先跑 snapshot.sh create --image $IMAGE --name clean" 2
[ -f "$TEAM_CONFIG" ] || fail "队伍场景配置不存在：$TEAM_CONFIG" 2
(cd "$WORKTREE" && ./ccs-audit pack --validate-only "$TEAM_CONFIG" >/dev/null) \
    || fail "队伍场景配置 schema 校验失败：$TEAM_CONFIG" 2
# B2：准备镜像前先校验步骤 09 的检查 ID（工作树构建先验；缺失即拦下）。
validate_positive_ids "$WORKTREE/ccs-audit" \
    || fail "preflight 失败：步骤 09 正向验证 ID 未通过注册表校验" 2
log_step "00" "preflight" 0 "镜像 sha256 通过；干净快照 clean 存在；team config 校验通过；步骤 09 正向验证 ID 已校验（$POS_PLATFORM：$POS_IDS）"

{
    echo "{"
    echo "  \"image\": \"$IMAGE\","
    echo "  \"image_sha256\": \"$IMAGE_SHA256\","
    echo "  \"profile\": \"$PROFILE\","
    echo "  \"round\": \"$ROUND\","
    echo "  \"difficulty\": \"$DIFFICULTY\","
    echo "  \"team_config\": \"$TEAM_CONFIG\","
    echo "  \"artifact\": \"$ARTIFACT\","
    echo "  \"transport\": \"$TRANSPORT\","
    echo "  \"run_dir\": \"$RUN_DIR\","
    echo "  \"started_utc\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"ccs_audit_commit\": \"$(cd "$WORKTREE" && git rev-parse HEAD 2>/dev/null || echo unknown)\""
    echo "}"
} > "$RUN_DIR/run-manifest.json"

# ---- 01 snapshot-restore：恢复干净镜像 -------------------------------
run_logged 01 snapshot-restore "$SNAPSHOT_SCRIPT" restore --image "$IMAGE" --name clean \
    || fail "步骤 01 snapshot-restore 失败：无法恢复干净镜像，失败即停"

# ---- 02 boot-wait：启动并等待 guest 就绪 -----------------------------
# 注意：启动方式取决于后端与 transport；manual 模式下由选手启动后
# 在 run-dir 写 guest-ready 标记文件再继续（harness 只等标记，不代启动）。
if [ "$TRANSPORT" = "manual" ]; then
    echo "step 02 boot-wait [manual]：请启动虚拟机，guest 就绪后执行：touch $RUN_DIR/guest-ready"
    echo "等待 guest-ready 标记（最长 3600 秒）…"
    waited=0
    while [ ! -f "$RUN_DIR/guest-ready" ] && [ "$waited" -lt 3600 ]; do sleep 10; waited=$((waited + 10)); done
    [ -f "$RUN_DIR/guest-ready" ] || fail "步骤 02 boot-wait 超时：未见 guest-ready 标记" 1
    log_step "02" "boot-wait" 0 "manual：guest-ready 标记已见"
else
    run_logged 02 boot-wait "$SNAPSHOT_SCRIPT" boot --image "$IMAGE" \
        || fail "步骤 02 boot-wait 失败" 1
    if [ "$TRANSPORT" = "ssh" ]; then
        waited=0
        until ssh -o BatchMode=yes -o ConnectTimeout=5 "$GUEST_HOST" true 2>/dev/null; do
            [ "$waited" -ge 600 ] && fail "步骤 02 boot-wait 超时：ssh 600 秒未连通 $GUEST_HOST" 1
            sleep 10; waited=$((waited + 10))
        done
        echo "$GUEST_HOST" > "$RUN_DIR/guest-ip.txt"
        log_step "02" "boot-wait" 0 "ssh 已连通 $GUEST_HOST"
    fi
fi

# ---- 03 bake ----------------------------------------------------------
if [ "$SKIP_BAKE" -eq 1 ]; then
    [ -f "$ARTIFACT" ] || fail "步骤 03 bake 跳过但 artifact 不存在：$ARTIFACT" 1
    log_step "03" "bake" 0 "skip-bake：使用既有 artifact $ARTIFACT"
else
    run_logged 03 bake make -C "$WORKTREE" cp-artifact \
        "CP_CONFIG=$TEAM_CONFIG" "CP_ARTIFACT=$ARTIFACT" "CP_MANIFEST=$MANIFEST" \
        || fail "步骤 03 bake 失败：make cp-artifact 未通过" 1
fi
# B2：用实际要拷入的 artifact 复验步骤 09 的 ID（与 preflight 的工作树先验一致）。
validate_positive_ids "$ARTIFACT" \
    || fail "步骤 03 bake 后复验失败：artifact 内步骤 09 正向验证 ID 缺失" 1

# ---- 04 copy-in -------------------------------------------------------
# B4：远端路径一律加引号，~ 在 guest 求值。人工 transport 也要回读核对，
# 不在回读前记成功。
manifest_sha_of() {
    python3 -c "import json;print(json.load(open('$MANIFEST'))['artifact_sha256'])" 2>/dev/null || echo ""
}
case "$TRANSPORT" in
    ssh)
        run_logged 04 copy-in scp -o BatchMode=yes "$ARTIFACT" "$GUEST_HOST:~/ccs-audit.com" \
            || fail "步骤 04 copy-in 失败" 1
        guest_sha="$(guest_run sha256sum '~/ccs-audit.com' | awk '{print $1}')"
        manifest_sha="$(manifest_sha_of)"
        [ -n "$manifest_sha" ] && [ "$guest_sha" = "$manifest_sha" ] \
            || fail "步骤 04 copy-in 失败：guest 内 artifact sha256 与 manifest 不一致（guest=$guest_sha manifest=$manifest_sha）" 1
        log_step "04" "copy-in" 0 "guest sha256 与 manifest 一致"
        ;;
    *)
        guest_run "echo 请把 artifact 拷入 guest 为 ~/ccs-audit.com 并核对 sha256"
        echo "step 04 copy-in [$TRANSPORT]：请在靶机上执行 sha256sum ~/ccs-audit.com，完成后写完成记录：" >&2
        echo "  printf 'rc=0\\nsha256=<guest 的 sha256>\\n' > $RUN_DIR/manual/04-copy-in.done" >&2
        copy_rc="$(guest_rc '~/ccs-audit.com' 04-copy-in)" \
            || fail "步骤 04 copy-in 失败：未收到人工完成记录" 1
        [ "$copy_rc" = "0" ] || fail "步骤 04 copy-in 失败：人工完成记录 rc=$copy_rc" 1
        guest_sha="$(manual_done_value 04-copy-in sha256)"
        manifest_sha="$(manifest_sha_of)"
        [ -n "$guest_sha" ] && [ -n "$manifest_sha" ] && [ "$guest_sha" = "$manifest_sha" ] \
            || fail "步骤 04 copy-in 失败：人工记录的 guest sha256 与 manifest 不一致（guest=$guest_sha manifest=$manifest_sha）" 1
        log_step "04" "copy-in" 0 "$TRANSPORT：人工记录的 guest sha256 与 manifest 一致"
        ;;
esac

# ---- 05 forensics-baseline（只读，先取证再修复） ----------------------
# B4：guest 命令写 rc 文件；只有回读 rc==0 且两份底稿都已取回本地，
# 才记“取证底稿已生成”——不得在结果回读前就记已生成。
mkdir -p "$RUN_DIR/guest"
guest_run "mkdir -p ~/m7 && ./ccs-audit.com forensics report --output ~/m7/forensics-baseline.txt --json-output ~/m7/forensics-baseline.json; echo \$? > ~/m7/forensics-baseline.rc" \
    > "$RUN_DIR/steps/05-forensics-baseline.log" 2>&1 || {
    echo "步骤 05 forensics-baseline 失败（guest 命令执行失败），失败即停" >&2
    log_step "05" "forensics-baseline" 1 "见 steps/05-forensics-baseline.log"
    exit 1
}
manual_completion_hint 05-forensics-baseline forensics-baseline.txt forensics-baseline.json
fore_rc="$(guest_rc '~/m7/forensics-baseline.rc' 05-forensics-baseline)" \
    || fail "步骤 05 forensics-baseline 失败：无法回读 guest 退出码/人工完成记录" 1
guest_get '~/m7/forensics-baseline.txt' "$RUN_DIR/guest/forensics-baseline.txt" >> "$RUN_DIR/steps/05-forensics-baseline.log" 2>&1 \
    || fail "步骤 05 forensics-baseline 失败：取不回 guest 底稿 ~/m7/forensics-baseline.txt" 1
guest_get '~/m7/forensics-baseline.json' "$RUN_DIR/guest/forensics-baseline.json" >> "$RUN_DIR/steps/05-forensics-baseline.log" 2>&1 \
    || fail "步骤 05 forensics-baseline 失败：取不回 guest 底稿 ~/m7/forensics-baseline.json" 1
if [ "$fore_rc" != "0" ]; then
    echo "步骤 05 forensics-baseline 失败（只读底稿未生成，guest 退出码 $fore_rc），失败即停" >&2
    log_step "05" "forensics-baseline" 1 "见 steps/05-forensics-baseline.log"
    exit 1
fi
log_step "05" "forensics-baseline" 0 "取证底稿已生成并取回（guest ~/m7/forensics-baseline.*，rc=0）"

# ---- 06 scan-baseline --------------------------------------------------
guest_run "./ccs-audit.com scan --json --profile $PROFILE > ~/m7/scan-baseline.json 2> ~/m7/scan-baseline.err; echo \$? > ~/m7/scan-baseline.rc" \
    > "$RUN_DIR/steps/06-scan-baseline.log" 2>&1
manual_completion_hint 06-scan-baseline scan-baseline.json
scan_rc="$(guest_rc '~/m7/scan-baseline.rc' 06-scan-baseline)" \
    || fail "步骤 06 scan-baseline 失败：无法回读 scan 退出码/人工完成记录" 1
case "$scan_rc" in
    0|2) log_step "06" "scan-baseline" "$scan_rc" "scan 完成（0=全 PASS，2=有 FAIL）" ;;
    *)   fail "步骤 06 scan-baseline 失败：scan 退出码 $scan_rc（非 0/2）" 1 ;;
esac

# ---- 07 fix（一键/确认修复） ------------------------------------------
if [ "$AUTO_YES" -eq 1 ]; then
    guest_run "./ccs-audit.com auto --yes > ~/m7/fix.log 2>&1; echo \$? > ~/m7/fix.rc" \
        > "$RUN_DIR/steps/07-fix.log" 2>&1
    manual_completion_hint 07-fix fix.log
    fix_rc="$(guest_rc '~/m7/fix.rc' 07-fix)" \
        || fail "步骤 07 fix 失败：无法回读 auto 退出码/人工完成记录" 1
    [ "$fix_rc" = "0" ] || fail "步骤 07 fix 失败：auto 退出码 $fix_rc（未授权时 auto 应拒绝并退出 1）" 1
    log_step "07" "fix" 0 "auto --yes 完成"
else
    cat > "$RUN_DIR/manual-fix-note.md" <<EOF
# 手动修复记录（step 07，transport=$TRANSPORT，未传 --auto-yes）

请在靶机上执行交互式修复（零参数安全分诊会先扫描再询问一次是否进入
修复菜单；或直接运行 \`./ccs-audit.com fix --profile $PROFILE\`），
完成后在本文件下方写明：执行人、开始/结束时间、fix 退出码、是否出现
需要人工裁决的项（--override/--exclude/dismissed），然后继续 harness。
EOF
    log_step "07" "fix" 0 "manual：已写 manual-fix-note.md，待选手在靶机上确认修复"
    echo "step 07 fix [manual]：请按 $RUN_DIR/manual-fix-note.md 在靶机上修复，完成后按回车继续"
    read -r _ < /dev/tty || true
fi

# ---- 08 rescan + diff-scan --------------------------------------------
guest_run "./ccs-audit.com scan --json --profile $PROFILE > ~/m7/scan-after.json 2> ~/m7/scan-after.err; echo \$? > ~/m7/scan-after.rc" \
    > "$RUN_DIR/steps/08-rescan.log" 2>&1
manual_completion_hint 08-rescan scan-after.json
rescan_rc="$(guest_rc '~/m7/scan-after.rc' 08-rescan)" \
    || fail "步骤 08 rescan 失败：无法回读 scan 退出码/人工完成记录" 1
case "$rescan_rc" in
    0|2) log_step "08" "rescan" "$rescan_rc" "复扫完成（0=全 PASS，2=有 FAIL）" ;;
    *)   fail "步骤 08 rescan 失败：scan 退出码 $rescan_rc（非 0/2）" 1 ;;
esac
guest_run "./ccs-audit.com diff-scan ~/m7/scan-baseline.json ~/m7/scan-after.json > ~/m7/diff-scan.txt 2>&1; echo \$? > ~/m7/diff-scan.rc" \
    >> "$RUN_DIR/steps/08-rescan.log" 2>&1
manual_completion_hint 08-diff-scan diff-scan.txt
diff_rc="$(guest_rc '~/m7/diff-scan.rc' 08-diff-scan)" \
    || fail "步骤 08 diff-scan 失败：无法回读 diff-scan 退出码/人工完成记录" 1
case "$diff_rc" in
    0|1) echo "diff-scan rc=$diff_rc（0=一致，1=有差异，属修复后预期）" >> "$RUN_DIR/steps/08-rescan.log" ;;
    *)   fail "步骤 08 diff-scan 失败：退出码 $diff_rc" 1 ;;
esac

# ---- 09 positive-verify（required 正向验证，失败即停） ---------------
# B2：只用各平台注册表中的真实 ID（文件头 POS_IDS 表；preflight 与步骤 03
# 后均已校验）；跑完取回 JSON，核对是否覆盖全部预期检查 ID，缺项即失败。
guest_run "./ccs-audit.com scan --json --profile $PROFILE --only $POS_IDS > ~/m7/positive-verify.json 2> ~/m7/positive-verify.err; echo \$? > ~/m7/positive-verify.rc" \
    > "$RUN_DIR/steps/09-positive-verify.log" 2>&1
manual_completion_hint 09-positive-verify positive-verify.json
pos_rc="$(guest_rc '~/m7/positive-verify.rc' 09-positive-verify)" \
    || fail "步骤 09 positive-verify 失败：无法回读 scan 退出码/人工完成记录" 1
guest_get '~/m7/positive-verify.json' "$RUN_DIR/guest/positive-verify.json" >> "$RUN_DIR/steps/09-positive-verify.log" 2>&1 \
    || fail "步骤 09 positive-verify 失败：取不回 guest 文件 ~/m7/positive-verify.json" 1
python3 - "$RUN_DIR/guest/positive-verify.json" "$POS_IDS" <<'PYEOF' >> "$RUN_DIR/steps/09-positive-verify.log" 2>&1 \
    || fail "步骤 09 positive-verify 失败：JSON 未覆盖全部预期检查 ID（见 steps/09-positive-verify.log）" 1
import json, sys
data = json.load(open(sys.argv[1]))
have = {f.get("id") for f in data if isinstance(f, dict)}
want = sys.argv[2].split(",")
missing = [i for i in want if i not in have]
if missing:
    print("positive-verify JSON 缺失检查项：%s（已有：%s）" % (missing, sorted(h for h in have if h)))
    sys.exit(1)
print("positive-verify JSON 已覆盖全部预期检查项：%s" % want)
PYEOF
case "$pos_rc" in
    0) log_step "09" "positive-verify" 0 "required 正向验证全部通过（JSON 已覆盖 $POS_IDS）" ;;
    2) fail "步骤 09 positive-verify 失败：有 required 项未通过（penalty 风险），失败即停" 1 ;;
    *) fail "步骤 09 positive-verify 失败：scan 退出码 $pos_rc" 1 ;;
esac

# ---- 10 collect：取回全部产物 ------------------------------------------
mkdir -p "$RUN_DIR/guest"
COLLECT_FILES="forensics-baseline.txt forensics-baseline.json scan-baseline.json \
         scan-baseline.err scan-after.json scan-after.err diff-scan.txt \
         fix.log positive-verify.json"
if [ "$TRANSPORT" != "ssh" ]; then
    # B4：人工 transport 先等操作员把产物拷入 run-dir/guest/，再逐项校验。
    echo "step 10 collect [$TRANSPORT]：请把 guest ~/m7 下列文件拷入 $RUN_DIR/guest/：" >&2
    for f in $COLLECT_FILES; do echo "  - ~/m7/$f" >&2; done
    echo "  （另请把 ./ccs-audit-out/report-*.txt 一并拷入 run-dir/guest/）" >&2
    wait_args=()
    for f in $COLLECT_FILES; do wait_args+=("$RUN_DIR/guest/$f"); done
    wait_local_files 3600 "${wait_args[@]}" \
        || fail "步骤 10 collect 失败：3600 秒内未见全部产物拷入 run-dir/guest/" 1
fi
for f in $COLLECT_FILES; do
    guest_get "~/m7/$f" "$RUN_DIR/guest/$f" >> "$RUN_DIR/steps/10-collect.log" 2>&1 \
        || fail "步骤 10 collect 失败：取不回 guest 文件 ~/m7/$f" 1
done
# 文本报告（./ccs-audit-out/report-*.txt）与 undo/隔离区清单
guest_run "ls ./ccs-audit-out/report-*.txt" > "$RUN_DIR/steps/10-collect.log" 2>&1 || true
log_step "10" "collect" 0 "guest 产物已取回 run-dir/guest/（文本报告与 undo 清单见 10-collect.log）"

# ---- 11 shutdown-verify：关机并校验镜像未被污染 -----------------------
guest_run "shutdown -h now" >> "$RUN_DIR/steps/11-shutdown-verify.log" 2>&1 || true
sleep 15
run_logged 11 shutdown-verify "$SNAPSHOT_SCRIPT" verify --image "$IMAGE" \
    || fail "步骤 11 shutdown-verify 失败：镜像疑似被污染或快照异常" 1

# ---- 12 report-scaffold：对照表与验收报告骨架 -------------------------
cp "$SCRIPT_DIR/cp19-tr2-comparison.csv" "$RUN_DIR/comparison.csv"
cp "$SCRIPT_DIR/acceptance-report-template.md" "$RUN_DIR/acceptance-report.md"
python3 - "$RUN_DIR/run-manifest.json" <<'PYEOF'
import json, sys
p = sys.argv[1]
m = json.load(open(p))
m["finished_utc"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
m["status"] = "harness-complete-awaiting-comparison"
json.dump(m, open(p, "w"), indent=2, sort_keys=True)
PYEOF
log_step "12" "report-scaffold" 0 "comparison.csv 与 acceptance-report.md 已落盘（结果/判定栏待填）"

echo
echo "run-round.sh 完成：$RUN_DIR"
echo "下一步：按 tests/m7/repeat-run-procedure.md 填 comparison.csv（逐项对照"
echo "官方 answer key），再按 acceptance-report-template.md 逐条判定 §7.9 九条门槛。"
echo "注意：本脚本的完成不等于满分；满分声明只能由验收报告按 §7.9 给出。"
