#!/usr/bin/env bash
# snapshot.sh — M7 干净镜像快照/恢复工具（设计 §7.2 基线固化）
#
# 子命令：
#   status  --image <镜像>            检测本机可用后端并报告（不改动任何文件）
#   create  --image <镜像> --name <快照名>   创建快照（缺省名 clean）
#   restore --image <镜像> --name <快照名>   恢复到指定快照（缺省 clean）
#   list    --image <镜像>            列出该镜像已有的快照名
#   verify  --image <镜像> [--name <快照名>] 校验镜像未被污染
#   boot    --image <镜像>            启动虚拟机（qemu/vmware 后端；filecopy 后端拒绝）
#
# 后端选择（按镜像后缀与工具可用性自动判定，优先级 qemu > vmware > filecopy）：
#   qemu    镜像为 .qcow2，且 qemu-img 可用：用 qemu-img snapshot 创建/恢复
#           内部快照（qcow2 原生，不复制整个磁盘文件）。
#   vmware  镜像为 .vmx/.vmdk 且 vmrun 可用：用 vmrun snapshot / revertToSnapshot。
#   filecopy 任何镜像文件：把原始文件完整复制一份封存为 <镜像>.pristine，
#           恢复 = 用封存副本覆盖工作副本；创建时记录 sha256。
#
# 诚实边界：本机（2026-12-02 核查）没有任何可用虚拟化后端（见
# snapshot-restore.md），因此本机上 status 会直接失败并说明缺什么；
# create/restore/boot 在无后端时拒绝执行，绝不假装能跑虚拟机。
# filecopy 后端不依赖虚拟化，可在本机做“封存/恢复/校验”闭环，但它
# 不能启动虚拟机——boot 步仍须在有虚拟化能力的机器上执行。
#
# 用法示例：
#   snapshot.sh status --image /data/cp19-tr2-debian12.vmdk
#   snapshot.sh create --image /data/cp19-tr2-debian12.qcow2 --name clean
#   snapshot.sh restore --image /data/cp19-tr2-debian12.qcow2 --name clean
#   snapshot.sh verify --image /data/cp19-tr2-debian12.qcow2 --name clean
#
# 退出码：0 成功；1 操作失败；2 用法/前置条件错误。

set -euo pipefail

CMD="${1:-}"; shift || true
IMAGE=""
NAME="clean"

while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="$2"; shift 2 ;;
        --name)  NAME="$2"; shift 2 ;;
        *) echo "snapshot.sh：未知参数 $1" >&2; exit 2 ;;
    esac
done

[ -n "$IMAGE" ] || { echo "snapshot.sh：缺少 --image" >&2; exit 2; }

meta_dir() { # 存放快照元数据的目录：与镜像同目录的 .m7-snapshots/
    echo "$(dirname "$IMAGE")/.m7-snapshots"
}

detect_backend() {
    # 输出 qemu | vmware | filecopy | none，并把原因写到 stderr。
    case "$IMAGE" in
        *.qcow2)
            if command -v qemu-img >/dev/null 2>&1; then echo qemu; return 0; fi
            echo "snapshot.sh：镜像为 qcow2 但本机无 qemu-img，回落 filecopy" >&2
            echo filecopy; return 0 ;;
        *.vmx|*.vmdk)
            if command -v vmrun >/dev/null 2>&1; then echo vmware; return 0; fi
            echo "snapshot.sh：镜像为 VMware 格式但本机无 vmrun，回落 filecopy" >&2
            echo filecopy; return 0 ;;
        *)
            echo filecopy; return 0 ;;
    esac
}

require_image() {
    [ -f "$IMAGE" ] || { echo "snapshot.sh：镜像文件不存在：$IMAGE" >&2; exit 2; }
}

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

# ---- qemu 快照名判读（B3） --------------------------------------------
# qemu-img snapshot -l（QEMU 11 样式）：
#   Snapshot list:
#   ID        TAG                     VM SIZE                DATE       VM CLOCK  ICOUNT
#   1         clean                   1.0M 2026-12-10 17:00:00   00:00:00.000           0
# 快照名只在 TAG 列（第 2 列）；行尾是 ICOUNT 数值，DATE/VM SIZE 等列
# 也含数字与空格，因此：
#   - 绝不能用行尾匹配（旧 verify 的 grep " $NAME\$"：存在的 clean 判缺失，
#     ICOUNT 值 0 反而会被误判为名为 0 的快照）；
#   - 绝不能依赖固定行号（旧 list 的 NR>2：输出前多一行告警即把表头 TAG
#     当成快照名）。
# 严格规则：只取首字段为纯数字 ID 的数据行，第 2 列即 TAG；存在性用
# 固定串整行比对（-F -x），前缀/子串/别列值均不得误判。
qemu_snapshot_names() { # $1=镜像；stdout 逐行输出 TAG
    qemu-img snapshot -l "$1" | awk '$1 ~ /^[0-9]+$/ && $2 != "" {print $2}'
}

qemu_snapshot_exists() { # $1=镜像 $2=快照名；存在返回 0
    qemu_snapshot_names "$1" | grep -qxF "$2"
}

case "$CMD" in
    status)
        echo "snapshot.sh status：镜像 $IMAGE"
        echo "后端判定：$(detect_backend)"
        echo "虚拟化工具核查（2026-12-02 本机实测，供参考）："
        for t in qemu-system-x86_64 qemu-img kvm VBoxManage virsh vmrun vmware docker podman; do
            if command -v "$t" >/dev/null 2>&1; then echo "  $t：可用 ($(command -v "$t"))";
            else echo "  $t：缺失"; fi
        done
        if [ -e /dev/kvm ]; then echo "  /dev/kvm：存在"; else echo "  /dev/kvm：不存在"; fi
        if grep -qiE 'vmx|svm' /proc/cpuinfo 2>/dev/null; then
            echo "  CPU 虚拟化标志（vmx/svm）：有"
        else
            echo "  CPU 虚拟化标志（vmx/svm）：无（本机为无硬件虚拟化标志的 VM）"
        fi
        BACKEND="$(detect_backend 2>/dev/null)"
        if [ "$BACKEND" = "filecopy" ]; then
            echo "结论：本机只能用 filecopy 后端做封存/恢复/校验；启动虚拟机（boot）不可用。"
            echo "要在本机跑完整实测，缺：任一 hypervisor（qemu-kvm 或 VMware"
            echo "Workstation Pro）+ 硬件虚拟化（/dev/kvm）+ 8GB 以上可用内存。"
            echo "备选：他机跑（见 snapshot-restore.md §4）或云主机。"
        else
            echo "结论：后端 $BACKEND 可用，可执行 create/restore/boot。"
        fi
        ;;
    create)
        require_image
        BACKEND="$(detect_backend)"
        mkdir -p "$(meta_dir)"
        case "$BACKEND" in
            qemu)
                qemu-img snapshot -c "$NAME" "$IMAGE" \
                    || { echo "snapshot.sh：qemu-img 创建快照失败" >&2; exit 1; }
                echo "snapshot.sh：qcow2 内部快照 $NAME 已创建：$IMAGE"
                ;;
            vmware)
                vmrun -T ws snapshot "$IMAGE" "$NAME" \
                    || { echo "snapshot.sh：vmrun 创建快照失败" >&2; exit 1; }
                echo "snapshot.sh：VMware 快照 $NAME 已创建：$IMAGE"
                ;;
            filecopy)
                PRISTINE="$(meta_dir)/$(basename "$IMAGE").pristine"
                cp -a -- "$IMAGE" "$PRISTINE" \
                    || { echo "snapshot.sh：封存副本复制失败" >&2; exit 1; }
                sha256_of "$IMAGE" > "$PRISTINE.sha256"
                echo "$NAME" > "$(meta_dir)/$(basename "$IMAGE").snapshot-name"
                echo "snapshot.sh：filecopy 封存完成：$PRISTINE"
                echo "snapshot.sh：sha256=$(cat "$PRISTINE.sha256")"
                ;;
        esac
        ;;
    restore)
        require_image
        BACKEND="$(detect_backend)"
        case "$BACKEND" in
            qemu)
                qemu-img snapshot -a "$NAME" "$IMAGE" \
                    || { echo "snapshot.sh：qemu-img 恢复快照失败" >&2; exit 1; }
                echo "snapshot.sh：已恢复到 qcow2 快照 $NAME：$IMAGE"
                ;;
            vmware)
                vmrun -T ws revertToSnapshot "$IMAGE" "$NAME" \
                    || { echo "snapshot.sh：vmrun 恢复快照失败" >&2; exit 1; }
                echo "snapshot.sh：已恢复到 VMware 快照 $NAME：$IMAGE"
                ;;
            filecopy)
                PRISTINE="$(meta_dir)/$(basename "$IMAGE").pristine"
                [ -f "$PRISTINE" ] || { echo "snapshot.sh：封存副本不存在，请先 create：$PRISTINE" >&2; exit 1; }
                cp -a -- "$PRISTINE" "$IMAGE" \
                    || { echo "snapshot.sh：从封存副本恢复失败" >&2; exit 1; }
                echo "snapshot.sh：已从封存副本恢复：$IMAGE"
                ;;
        esac
        ;;
    list)
        require_image
        BACKEND="$(detect_backend)"
        case "$BACKEND" in
            qemu)   qemu_snapshot_names "$IMAGE" ;;
            vmware) vmrun -T ws listSnapshots "$IMAGE" ;;
            filecopy)
                f="$(meta_dir)/$(basename "$IMAGE").snapshot-name"
                [ -f "$f" ] && cat "$f" || echo "(无 filecopy 封存)"
                ;;
        esac
        ;;
    verify)
        require_image
        BACKEND="$(detect_backend)"
        case "$BACKEND" in
            qemu)
                qemu_snapshot_exists "$IMAGE" "$NAME" \
                    || { echo "snapshot.sh verify：快照 $NAME 不存在" >&2; exit 1; }
                qemu-img check "$IMAGE" >/dev/null \
                    || { echo "snapshot.sh verify：qcow2 一致性检查失败" >&2; exit 1; }
                echo "snapshot.sh verify：快照 $NAME 存在，qcow2 一致性通过"
                echo "注意：qcow2 内部快照无法用文件 sha256 判定干净；干净性以"
                echo "“恢复后 guest 内无 ccs-audit-out、无隔离区、无改动痕迹”复核为准。"
                ;;
            vmware)
                vmrun -T ws listSnapshots "$IMAGE" | grep -qx "$NAME" \
                    || { echo "snapshot.sh verify：快照 $NAME 不存在" >&2; exit 1; }
                echo "snapshot.sh verify：VMware 快照 $NAME 存在"
                ;;
            filecopy)
                PRISTINE="$(meta_dir)/$(basename "$IMAGE").pristine"
                [ -f "$PRISTINE" ] || { echo "snapshot.sh verify：封存副本不存在" >&2; exit 1; }
                [ -f "$PRISTINE.sha256" ] || { echo "snapshot.sh verify：封存 sha256 记录不存在" >&2; exit 1; }
                now="$(sha256_of "$IMAGE")"
                want="$(cat "$PRISTINE.sha256")"
                [ "$now" = "$want" ] \
                    || { echo "snapshot.sh verify：镜像 sha256 与封存不一致（疑似被污染）" >&2; exit 1; }
                echo "snapshot.sh verify：镜像 sha256 与封存一致，未被污染"
                ;;
        esac
        ;;
    boot)
        require_image
        BACKEND="$(detect_backend)"
        case "$BACKEND" in
            qemu)
                echo "snapshot.sh boot：qemu 后端启动命令须由运行方按镜像配置补全"
                echo "（示例：qemu-system-x86_64 -enable-kvm -m 4096 -drive file=$IMAGE,format=qcow2 -net user,hostfwd=tcp::2222-:22 -display none -daemonize）"
                echo "snapshot.sh：本脚本不代启动 qemu（启动参数与 guest 网络因镜像而异）" >&2
                exit 2 ;;
            vmware)
                vmrun -T ws start "$IMAGE" nogui \
                    || { echo "snapshot.sh：vmrun 启动失败" >&2; exit 1; }
                echo "snapshot.sh：VMware 虚拟机已启动：$IMAGE"
                ;;
            filecopy|*)
                echo "snapshot.sh boot：filecopy 后端不能启动虚拟机（本机无 hypervisor）" >&2
                echo "请在有虚拟化能力的机器上启动，或见 snapshot-restore.md §4 备选方案。" >&2
                exit 1 ;;
        esac
        ;;
    *)
        echo "snapshot.sh：未知子命令 $CMD（应为 status/create/restore/list/verify/boot）" >&2
        exit 2 ;;
esac
