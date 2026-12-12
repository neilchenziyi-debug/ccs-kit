# M7 干净镜像快照/恢复流程（设计 §7.2 基线固化）

> 配套脚本：`snapshot.sh`（`status/create/restore/list/verify/boot`）。
> 本文件是程序说明；脚本是执行入口。两者口径一致，冲突时以脚本行为为准。

## 0. 本机虚拟化核查结果（2026-12-02 实测，结论：本机不能跑虚拟机）

| 检查项 | 结果 |
|---|---|
| `qemu-system-x86_64` | 缺失 |
| `qemu-img` | 缺失 |
| `kvm` / `/dev/kvm` | 缺失 / 不存在 |
| CPU 虚拟化标志（vmx/svm） | 无（`/proc/cpuinfo` 0 命中；本机本身就是无硬件虚拟化标志的 VM） |
| `VBoxManage` | 缺失 |
| `virsh` | 缺失 |
| `vmrun` / `vmware` | 缺失 |
| `docker` / `podman` | 缺失 |
| `systemd-nspawn` / `bwrap` | 存在，但只是容器/沙箱工具，不能运行 VMware/Debian 虚拟机镜像 |
| 内存 | 总 7.7 GiB，可用约 500 MiB（CP19 技术要求最低 8 GiB，本机不达标） |
| 磁盘 | `/home` 剩余 137 GiB（放一份数 GB 镜像够，但跑虚拟机仍缺 hypervisor） |

**结论：本机目前没有任何可用虚拟化后端。** `snapshot.sh status` 在本机
会如实报告这一点；`create/restore` 只能走 filecopy 后端（封存/恢复/
校验文件，不启动虚拟机）；`boot` 在本机直接拒绝。**不得假装本机能跑。**

官方标准（公开材料）：CP19 技术要求为 64 位宿主机、硬件虚拟化须开启、
VMware Workstation Pro 26H1 为 CP19 标准虚拟机平台、8 GiB 内存最低、
40 GiB 可用磁盘。训练镜像用 VMware Workstation Pro 运行（官方训练材料页）。

## 1. 快照创建（实测前，镜像刚拿到、未启动过时做一次）

```sh
# 1. 记录镜像来源与哈希（设计 §7.2 步骤 1：来源、版本、哈希、初始快照）
sha256sum cp19-tr2-debian12.vmdk > cp19-tr2-debian12.vmdk.sha256
# 2. 创建干净快照（名固定为 clean；qcow2 走 qemu-img 内部快照，
#    VMware 走 vmrun snapshot，无 hypervisor 时走 filecopy 封存）
tests/m7/snapshot.sh create --image /data/cp19-tr2-debian12.vmdk --name clean
# 3. 核对快照已存在
tests/m7/snapshot.sh list --image /data/cp19-tr2-debian12.vmdk   # 应含 clean
```

filecopy 后端说明：封存副本存放在与镜像同目录的 `.m7-snapshots/` 下，
文件名为 `<镜像名>.pristine`，另存 `<镜像名>.pristine.sha256`。
**封存副本是只读基准，任何情况下不得直接启动它、不得对它做修复。**

## 2. 每轮实测前：恢复干净镜像

```sh
tests/m7/snapshot.sh restore --image /data/cp19-tr2-debian12.vmdk --name clean
```

恢复后必须确认：

1. `snapshot.sh list` 仍能看到 `clean`（恢复操作不删除快照）；
2. filecopy 后端：`snapshot.sh verify` 通过（工作副本 sha256 与封存一致）；
3. qemu/vmware 后端：虚拟机处于关机状态，快照仍在（`verify` 做快照存在
   性 + qcow2 一致性检查；文件 sha256 不作为干净判定——qcow2 内部快照
   恢复后文件元数据可能变化）。

**规则：每一轮实测都从这一步开始；绝不在上一轮跑过的镜像上直接开下一轮。**
（设计 §7.2 步骤 7：差距修复后从干净镜像重跑，不用已污染状态累计成绩。）

## 3. 实测后：校验镜像未被污染

```sh
# 关机后执行（run-round.sh 步骤 11 自动做）
tests/m7/snapshot.sh verify --image /data/cp19-tr2-debian12.vmdk --name clean
```

判定：

| 后端 | 通过标准 | 不通过时 |
|---|---|---|
| filecopy | 工作副本 sha256 = 封存 sha256 | 镜像疑似被污染：删除工作副本，从封存重新 `restore`，并记录事件 |
| qemu | 快照 `clean` 存在且 `qemu-img check` 通过 | 检查虚拟机是否异常关机/磁盘损坏；必要时从备份重建 |
| vmware | 快照 `clean` 仍在列表中 | 同上 |

补充复核（guest 内，恢复后首次启动时）：guest 内无 `ccs-audit-out/`、
无隔离区/备份目录、无 `~/m7/` 残留；Debian 镜像的 Scoring Report
（如有）显示初始状态。若发现残留，视为污染，按上表处理。

## 4. 本机无虚拟化时的备选方案

按优先级排序：

1. **他机跑（首选）**：把镜像 + `snapshot.sh` + `run-round.sh` + bake
   产物拷到一台满足官方技术要求的机器（64 位、硬件虚拟化开启、
   VMware Workstation Pro 26H1 或 qemu-kvm、≥8 GiB 内存、≥40 GiB
   磁盘）。快照/恢复流程不变，只换执行地点；run-dir 与报告仍按
   `repeat-run-procedure.md` 归档回本工作树。
2. **云主机**：租用支持嵌套虚拟化（nested virtualization）的云主机
   （须确认云厂商允许嵌套虚拟化且 /dev/kvm 可见；普通无嵌套的云主机
   同样跑不了）。费用与账号由用户决定，本任务不代选、不代开。
3. **只做 filecopy 闭环（有限价值）**：本机可验证“封存→恢复→校验”
   的文件级闭环（`snapshot.sh create/restore/verify`），但**不能**
   启动虚拟机、不能跑扫描/修复/复扫——这一步的验证结果只能写
   “快照流程文件级验证通过”，不能写任何实测结论。

**禁止的替代**：不得用 `systemd-nspawn`/`bwrap`/Docker 容器冒充虚拟机
实测（容器没有虚拟机镜像的启动/评分环境）；不得用普通 Debian 12
安装盘自建系统冒充 CP19 训练镜像（设计 §7.1 第 1 条：必须用真实
官方公开训练镜像）。

## 5. 磁盘与备份纪律

- 原始镜像文件到达后立即做两份：一份封存（`.m7-snapshots/*.pristine`，
  只读基准），一份工作副本（实测用）。工作副本损坏可随时从封存恢复。
- 每轮 run-dir（`tests/m7/runs/...`）是实测证据，与镜像分开保存；
  镜像文件本身不进 git、不进工作树提交。
- 镜像哈希记录在 run-dir 的 `run-manifest.json` 中（run-round.sh 步骤 00
  生成），与每轮报告绑定（设计 §7.9 第 8 条）。
