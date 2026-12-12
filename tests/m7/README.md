# tests/m7 — M7 真实练习镜像实测准备（harness、快照、对照、验收、重复运行）

> 状态：**准备工作已完成，实测尚未开始**。实测阻塞于：CP19 TR2 Debian 12
> 训练镜像尚未提供（用户提供后方可实测）；本机无可用虚拟化后端
> （见 `snapshot-restore.md` §0），完整实测须在他机或云主机上跑。
> 本目录的任何文件都不是实测成绩、不是满分证明。

## 目录结构

```text
tests/m7/
  README.md                      # 本文件
  run-round.sh                   # A1 实测 harness 驱动（参数化，--dry-run）
  snapshot.sh                    # A2 快照/恢复配套脚本（qemu/vmware/filecopy 后端）
  snapshot-restore.md            # A2 干净镜像快照/恢复流程 + 本机虚拟化核查结果
  cp19-tr2-comparison.csv        # A3 CP19 TR2 22 评分项 + 1 penalty 逐项对照表（结果列待填）
  cp19-tr2-comparison.md         # A3 对照表说明 + §7.2 公式口径
  acceptance-report-template.md  # A4 按轮次/难度分层的验收报告模板（§7.9 九条门槛）
  repeat-run-procedure.md        # A5 从干净镜像重跑的完整程序与归档规则
  runs/                          # 每轮实测的 run-dir（harness 自动创建；目前为空）
```

## 快速开始（镜像到位后）

```sh
# 1. 核对本机/他机虚拟化后端与镜像
tests/m7/snapshot.sh status --image /data/cp19-tr2-debian12.vmdk

# 2. 封存干净快照（镜像刚拿到、未启动过时做一次）
sha256sum /data/cp19-tr2-debian12.vmdk > /data/cp19-tr2-debian12.vmdk.sha256
tests/m7/snapshot.sh create --image /data/cp19-tr2-debian12.vmdk --name clean

# 3. 先 dry-run 核对全流程，再实跑
tests/m7/run-round.sh --image /data/cp19-tr2-debian12.vmdk \
  --profile cp-debian --round cp19-tr2 --difficulty base --dry-run
tests/m7/run-round.sh --image /data/cp19-tr2-debian12.vmdk \
  --profile cp-debian --round cp19-tr2 --difficulty base \
  --transport ssh --guest-host user@<guest-ip> --auto-yes

# 4. 对照与验收（run-dir 内）
#    - 按官方 answer key 逐项填 comparison.csv（result/penalty 列）
#    - 按 acceptance-report-template.md 逐条判定 §7.9 九条门槛
#    - 未达标 → 差距清单 + 下一轮迭代计划；修复后按 repeat-run-procedure.md 重跑
```

## Harness 用法（run-round.sh）

```text
run-round.sh --image <镜像文件> --profile <cp-debian|cp-mint|cp-win11|cp-winsrv>
    --round <轮次名，如 cp19-tr2> --difficulty <base|mid|deep|R1|R2|R3|semifinal|final>
    [--team-config <队伍场景配置，缺省为出厂模板 configs/profiles/<profile>.conf>]
    [--artifact <已 bake 产物，缺省现 bake 到 dist/>]
    [--transport ssh|vmrun|manual] [--guest-host <ssh 目标>]
    [--run-dir <输出目录，缺省 tests/m7/runs/<profile>/<round>-<difficulty>/<时间戳>-<序号>>]
    [--dry-run] [--skip-bake] [--auto-yes]
```

- `--dry-run`：只打印全流程（每步的命令、输入、输出、退出码判定、前置条件），
  不执行任何步骤，不碰镜像、不启动虚拟机。
- 步骤编排（失败即停）：00 preflight → 01 snapshot-restore →
  02 boot-wait → 03 bake → 04 copy-in → 05 forensics-baseline（只读）→
  06 scan-baseline → 07 fix（一键 auto 或交互确认）→ 08 rescan + diff-scan →
  09 positive-verify（required 正向验证）→ 10 collect → 11 shutdown-verify →
  12 report-scaffold（对照表与验收报告骨架落盘）。
- 退出码：0 = 全流程完成；非 0 = 某步失败（失败即停）；2 = 用法/前置条件错误。
  注意：scan 退出码 0=全 PASS、2=有 FAIL，两者皆为“扫描成功”，只记录不失败。
- `--auto-yes` 不传时，修复步只做交互入口提示，由选手在靶机上确认修复，
  harness 不代选手确认。
- 每步日志在 `<run-dir>/steps/`，步骤索引 `STEP-INDEX.md`；产物命名与归档
  规则见 `repeat-run-procedure.md` §3。

## 快照/恢复（snapshot.sh + snapshot-restore.md）

- 后端自动判定：`.qcow2` + qemu-img → qemu 内部快照；`.vmx`/`.vmdk` +
  vmrun → VMware 快照；其他/无 hypervisor → filecopy 封存
  （`.m7-snapshots/<镜像名>.pristine` + sha256 记录）。
- 每轮实测前必须 `restore --name clean`；实测后 `verify` 校验镜像未被污染。
- **本机核查结果（2026-12-02）：无任何可用虚拟化后端**——qemu/kvm/
  VirtualBox/VMware/Docker 全部缺失，CPU 无 vmx/svm 标志，`/dev/kvm`
  不存在，内存仅 7.7 GiB（官方最低 8 GiB）。本机只能做 filecopy
  封存/恢复/校验，不能启动虚拟机；完整实测须在他机或云主机上跑
  （备选方案见 `snapshot-restore.md` §4）。

## 对照与验收

- `cp19-tr2-comparison.csv`：设计 §7.3 的 22 项 + 1 penalty 逐项对照，
  `result`/`penalty` 两列实测前留空；说明与 §7.2 公式口径见同名 `.md`。
  分母口径：Q1/Q2 为 forensics 题，不计入 machine_item_success_rate；
  分母为 Q3–Q22 共 20 项。
- `acceptance-report-template.md`：按轮次/难度分层的验收报告模板，含
  §7.2 量化表、§7.9 九条门槛逐条判定栏、差距清单与下一轮迭代计划栏。
  未达标时只能冻结为差距清单，**不得用自建靶场或纸面清单冒充真实镜像
  满分证明**。
- `repeat-run-procedure.md`：重复运行程序——恢复→bake→拷入→扫描→
  修复→复扫→对照→报告，含产物命名与归档规则、轮次推进规则
  （base 未 100% 不进 mid；每层独立报告；缺材料层标 `not-assessed`）。

## 官方公开训练镜像可获得性核查（A6，2026-12-02）

- 官方训练材料页（https://www.uscyberpatriot.org/competition/training-materials，
  抓取于 2026-06-23）：**不提供任何可直接下载的镜像链接**。只列出既往
  使用过的镜像 OS（Windows 10/11、Server 2019/2022、Ubuntu 22、Mint 21——
  无 Debian 12），说明镜像用 VMware Workstation Pro 运行，训练轮“Answer
  keys provided with images”。无镜像名、无大小/格式、无下载 URL。
- 官方计分页面（https://www.uscyberpatriot.org/challenges-and-scoring-values/，
  抓取于 2026-11-30）：CP19 Training Round 2（2026-10-30 至 2027-01-19）
  列出 Windows 11、**Debian 12**、Mint 21，并标注“*Answer Keys Provided”。
  该页同样**无任何下载链接**。
- 公开资料表明：每轮镜像下载链接由教练在轮次前一周收到（非公开张贴），
  须注册队伍/教练身份后经官方渠道获取；未发现 CP19 TR2 Debian 12 的
  公开直链。**结论：官方公开页面上拿不到可直接下载的 CP19 TR2 Debian 12
  训练镜像；仍须用户提供其合法持有的镜像与官方 Answer Key。**
  不得自行注册/登录，不得使用来路不明镜像、live-round 私有镜像或任何
  非授权答案材料；不得按 CP18 的 S3 链接模式猜测 CP19 的 URL。

## 已知限制（尤其：因缺镜像/缺虚拟化而无法在本机闭环验证的步骤）

1. **缺镜像**：CP19 TR2 Debian 12 镜像与官方 Answer Key 均未提供——
   harness 全流程、快照恢复、对照填写、验收判定均无法实跑验证，
   只能以 `--dry-run` 打印流程核对步骤编排。
2. **缺虚拟化**：本机无 hypervisor、无 /dev/kvm、无 CPU 虚拟化标志、
   内存不足 8 GiB——`snapshot.sh boot` 与 guest 交互（ssh/vmrun）
   路径无法在本机闭环验证；filecopy 后端的封存/恢复/校验可在本机验证。
3. **脚本验证范围**：`run-round.sh` 与 `snapshot.sh` 已通过
   `bash -n` 语法检查与 `--dry-run` / `status` 演练；guest 内命令
   （scan/forensics/auto/diff-scan 的实际退出码与产物落盘）须等真实
   镜像到位后在第一轮实测中验证，届时按实测结果修订 harness。
4. **transport 覆盖**：`ssh` 为主路径；`vmrun` 的 guest 内命令执行与
   文件取回目前只记录指令文件（`vmrun-guest-cmds.txt`），须在有
   VMware 的机器上按实测补全；`manual` 全程人工执行、harness 只记录。
5. **Q9 "notify" 含义未解**（M2 已知限制）：对照时若 answer key 要求
   与本表期望值不一致，该项标 `uncertain`，不得计入通过。
