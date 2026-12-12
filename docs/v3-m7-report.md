# v3-M7 里程碑报告（2026-12-02）——准备就绪说明，非实测报告

**本报告不是真实镜像实测报告。** M7 的实测部分被阻塞，未执行任何真
实练习镜像测试，本报告不声明任何满分率、不冒充任何实测结果。以下只记
录：已完成的全部准备工作、阻塞原因与证据、镜像一到即可执行的程序、已
知限制与 M1–M7 总收尾。

基线：M6 收尾状态（`docs/v3-m6-report.md`；`make gcc` 零警告，selftest
分组口径 5504 PASS / 0 FAIL，umask 022；`make cp-artifact` 已真实跑通，
产物自包含）。设计文档依据：§7 全章（§7.2 量化公式、§7.3 CP19 TR2
映射、§7.9 九条验收门槛）、§6 的 M7 行。北星不变：写完 config → pack
→ 发送到靶机 → 运行 → 一键满分（取证题不算）；满分是目标不是承诺，唯
一可信证明是真实公开练习镜像实测 + answer key/writeup 对照 +
penalty 0。

## 阻塞声明

- **实测阻塞于缺少 CP19 TR2 Debian 12 训练镜像。** 首选黄金锚点（22
  个评分项 + 1 个 penalty，§7.3 映射）需要用户合法持有并提供镜像文件。
  官方公开页面上拿不到可直接下载的该镜像（核查见下节），仍须用户提供
  其合法持有的镜像与官方 Answer Key。
- **本机不能跑虚拟机。** 无 qemu/kvm/VirtualBox/virsh/vmrun/docker，
  无 `/dev/kvm`，CPU 无 vmx/svm 标志；内存 7.7 GiB（官方最低 8 GiB，不
  达标）；磁盘剩余 137 GiB。即使镜像现在送到，也须在他机（64 位 + 硬件
  虚拟化 + VMware Workstation Pro 26H1 或 qemu-kvm + ≥8 GiB 内存 +
  ≥40 GiB 磁盘）或支持嵌套虚拟化的云主机上执行，harness 已为此设计
  transport（ssh/vmrun/manual）。

## 已完成的准备工作（M7-A）

全部交付物在 `tests/m7/` 下，只新建了该目录内文件，未碰产品代码与既
有自检。

| 交付物 | 内容 |
|---|---|
| `tests/m7/run-round.sh` | harness 驱动（可执行，`bash -n` 通过，`--dry-run` 实测可用）。参数化：`--image/--profile/--round/--difficulty/--team-config/--artifact/--transport ssh\|vmrun\|manual/--guest-host/--run-dir/--skip-bake/--auto-yes`。13 步编排（00 preflight → 01 snapshot-restore → 02 boot-wait → 03 bake（`make cp-artifact`）→ 04 copy-in（guest sha256 与 manifest 比对）→ 05 forensics-baseline（只读）→ 06 scan-baseline → 07 fix（auto 须 baked 授权，否则交互入口）→ 08 rescan + diff-scan → 09 positive-verify（required 项失败即停）→ 10 collect → 11 shutdown-verify → 12 report-scaffold），失败即停，每步日志 + `STEP-INDEX.md`，scan 退出码 0/2 均视为扫描成功。`--dry-run` 只打印全流程，不执行、不碰镜像 |
| `tests/m7/README.md` | harness 用法、目录结构、A6 结论、已知限制 |
| `tests/m7/snapshot.sh` + `tests/m7/snapshot-restore.md` | `status/create/restore/list/verify/boot`；后端自动判定：qcow2+qemu-img → qemu 内部快照；.vmx/.vmdk+vmrun → VMware 快照；无 hypervisor → filecopy 封存（`.m7-snapshots/<名>.pristine` + sha256 记录）。每轮必先 `restore --name clean`，实测后 `verify` 校验未污染 |
| `tests/m7/cp19-tr2-comparison.csv` + `.md` | 按 §7.3 逐项核对：23 行数据（Q1、Q2、3–22、P1），9 列（题号/类别/评分项/分值/期望检查 id/期望值/结果/penalty/备注）；分值合计 100 分（与官方每镜像 100 分一致）；`result`/`penalty` 两列 23/23 全部留空；公式说明：分母为 Q3–Q22 共 20 项（Q1/Q2 forensics 不计入），`machine_item_success_rate=100%` 且 `penalty_events=0` 为必要条件。未推测任何非公开评分细则。协调员复核：分值合计 100、行数 23、结果列全空均已验证 |
| `tests/m7/acceptance-report-template.md` | 报告头（镜像/config/artifact sha256、commit、日期）、§7.2 分层量化表、§7.9 九条门槛逐条判定栏、差距清单（7 类归因）、下一轮迭代计划栏；明确写清未达标只能冻结为差距清单，不得用自建靶场或纸面清单冒充真实镜像满分证明 |
| `tests/m7/repeat-run-procedure.md` | 13 步重跑程序、run-dir 命名（`runs/<profile>/<round>-<difficulty>/<UTC时间戳>-<序号>/`）与冻结/归档纪律、轮次推进规则（base 未 100% 不进 mid、每层独立报告、缺材料层标 `not-assessed`） |
| `tests/m7/runs/` | 空目录，轮次产物落盘根 |

## 官方公开训练镜像可获得性核查（M7-A，2026-12-02；协调员独立复核训练材料页）

- 训练材料页 https://www.uscyberpatriot.org/competition/training-materials
  （协调员独立抓取，页面爬取于 2026-06-23）：**不提供任何可直接下载
  的镜像链接**。只列既往镜像 OS（Windows 10/11、Server 2019/2022、
  Ubuntu 22、Mint 21——无 Debian 12），说明镜像用 VMware Workstation
  Pro 运行，训练轮“Answer keys provided with images”。无镜像名、无大
  小/格式、无下载 URL。
- 计分页 https://www.uscyberpatriot.org/challenges-and-scoring-values/
  （M7-A 核查，抓取于 2026-11-30）：CP19 Training Round 2（2026-10-30
  至 2027-01-19）列出 Windows 11、**Debian 12**、Mint 21，标注
  “*Answer Keys Provided”，**同样无下载链接**。
- 公开资料表明镜像下载链接由教练在轮次前一周收到（非公开张贴）；未发
  现 CP19 TR2 Debian 12 的公开直链，也未按 CP18 的 S3 链接模式猜测
  CP19 的 URL。
- **结论：官方公开页面上拿不到可直接下载的 CP19 TR2 Debian 12 训练
  镜像；仍须用户提供其合法持有的镜像与官方 Answer Key。无可直接下载
  的公开镜像，故无下载命令与校验方法可给。** 核查全程只用官方公开页
  面，未注册/登录，未使用来路不明镜像、live-round 私有镜像或任何非授
  权答案材料。

## 镜像一到即可执行的程序

1. 用户提供：CP19 TR2 Debian 12 训练镜像文件 + sha256 + 官方 Answer
   Key（注明轮次/难度）。
2. 在有虚拟化的机器上按 `tests/m7/repeat-run-procedure.md` 执行：
   `snapshot.sh create --name clean` → `run-round.sh --image <镜像>
   --profile cp-debian --round TR2 --difficulty base`（harness 全程编
   排：bake → 拷入 → 扫描 → 取证底稿 → 确认修复 → 复扫 → 报告/undo）。
3. 按 `tests/m7/cp19-tr2-comparison.csv` 逐项对照官方 Answer Key 填
   写 `result`/`penalty`，计算 §7.2 公式；按
   `tests/m7/acceptance-report-template.md` 写分层验收报告，逐条判定
   §7.9 九条门槛。
4. 差距进入 config/check/plugin 迭代闭环，从干净镜像重跑（每轮必先
   `snapshot.sh restore --name clean`）。
5. 验收门槛按 §7.9 九条；达不到只写差距与下一步迭代，绝不用自建靶场
   或纸面清单冒充真实镜像满分证明。

## 已知限制（无法在本机闭环验证的步骤）

1. **缺镜像**：CP19 TR2 镜像与官方 Answer Key 均未提供——harness 全流
   程、快照恢复、对照填写、验收判定均无法实跑，只能以 `--dry-run` 核
   对步骤编排（M7-A 已做，`--dry-run` 实测可用）。
2. **缺虚拟化**：`snapshot.sh boot` 与 guest 交互（ssh/vmrun）路径无法
   在本机验证；filecopy 后端的封存/恢复/校验可在本机验证。
3. 脚本只通过 `bash -n` 与 `--dry-run`/`status` 演练；guest 内命令的实
   际退出码与产物落盘须等真实镜像到位后在第一轮实测中验证，届时按实
   测结果修订 harness。
4. `vmrun` transport 的 guest 内命令执行与文件取回目前只记录指令文件
   （`vmrun-guest-cmds.txt`），须在有 VMware 的机器上按实测补全；
   `manual` 全程人工执行、harness 只记录。
5. Q9 "notify" 含义未解（M2 已知限制）：对照时若 answer key 要求与本
   表期望值不一致，该项标 `uncertain`，不得计入通过。

## M1–M7 总收尾

| 里程碑 | 状态 | 终验自检（分组口径，umask 022） | 报告 |
|---|---|---|---|
| M0 设计冻结 | 完成 | — | 设计文档 |
| M1 config-defined profile/detect/schema 骨架 | 完成 | 1919 PASS / 0 FAIL | `docs/v3-m1-report.md` |
| M2 Linux 共享缺口 + Mint + CP19 对齐 + Linux forensics 核心 | 完成 | 2803 PASS / 0 FAIL；CP19 22 项静态夹具 22/22 PASS | `docs/v3-m2-report.md` |
| M3 Debian 差异 | 完成 | 3198 PASS / 0 FAIL | `docs/v3-m3-report.md` |
| M3S Windows Server profile | 完成 | 3670 PASS / 0 FAIL | `docs/v3-m3s-report.md` |
| M4 Windows 宽度批 A + forensics/guesser 核心 | 完成 | 4355 PASS / 0 FAIL | `docs/v3-m4-report.md` |
| M5 Windows 宽度批 B + 决赛深度取证扩展 | 完成 | 5154 PASS / 0 FAIL | `docs/v3-m5-report.md` |
| M6 Config bake-in 与单文件分发加固 | 完成 | 5504 PASS / 0 FAIL | `docs/v3-m6-report.md` |
| M7 真实练习镜像实测与冻结 | **准备完成，实测阻塞** | 终态复核 5504 PASS / 0 FAIL（M7 未改产品代码） | 本报告 |

- 终态复核（2026-12-02，协调员）：`make gcc` 零警告；`make selftest`
  （umask 022）**5504 PASS / 0 FAIL**（`^PASS` 行 5287）；`make
  cp-artifact` rc=0，`dist/ccs-audit-cp-debian.com` + `dist/manifest.json`
  （artifact sha256 `d51551093a475547…`，embedded_entries 4 条，
  cosmocc 4.0.2，schema v3-m1）。
- 注册表终态：Linux 共享 + Mint + Debian + Windows 共享 20 项 + 角色
  3 项 + 批 A 8 项 + 批 B 7 项 = Windows 表 38 项；cp-win11 启用 35 项，
  cp-debian 启用 112 项（M3），cp-mint、cp-winsrv 见各里程碑报告。
- 全程纪律：每批 `make gcc` -Wall -Wextra -Wpedantic 零警告；每批
  `make selftest`（umask 022）0 FAIL；deep 项 §5.5 独立终审 + 变异自
  证（M4/M5/M6 变异全部转红，日志在 `/tmp/m5-mutations/`、
  `/tmp/m5b-mutations/`、`/tmp/m6-mutations/`——`/tmp` 易失， durable
  记录在本系列报告中）；destructive 默认保守、隔离/确认；
  disabled/dismissed/overridden/excluded 全部可见。

## 遗留事项总清单（带入 M7 实测与后续工作）

- **首要阻塞**：CP19 TR2 Debian 12 训练镜像 + 官方 Answer Key 待用户
  提供；本机无虚拟化，实测须在他机或云主机上执行。
- **设计口径偏差**：Windows 注册表实测 20 项共享（非设计 §1.2/§3.6
  称的 41 项）；cp-win11 为 35 项，距设计 "58±5" 仍差约 23 项。§3.7
  末尾 4 项“升级而非新增”（win_hosts、win_autologon、
  win_defender_exclusions、win_name_resolution）未做。是否追加检查项以
  接近 58，请主控按覆盖率复核再定夺——北星是真实镜像对照，不是数字本身。
- **M1–M3 独立审查快照**：`~/workspace/ccs-kit-v3-review/`（报告
  `docs/review-m1-m3-report.md`）共 31 个 bug（P0×3、P1×17、P2×11），
  修复按报告 §6 文件清单逐 hunk 合入正式树，正式树不可整树覆盖。其中
  P0“fix_tier 默认表从未被加载”已由 M6-B 按设计语义接入生产路径（与快
  照修复是否逐 hunk 一致，合入时由主控复核）。
- **M2 已知限制仍未解**：§7.3 Q9 trio 的 "notify" 含义未解（M2 用
  preauth/authfail/authsucc；如真实键不同，只改模板值）；`cfg_add_sourced`
  纯 last-write-wins（M6-B 复核结论：不改）；facts-cache 生产 release
  调用点已由 M6-B 补上。
- **全部 Windows 语义只用 fake 文本/解析器/假根验证**：需 M7 真实
  Windows 11/Server 镜像复核（PS 5.1 输出格式、非英文编码/执行策略、
  组 SID、DISM 功能名、`net localgroup` 本地化、注册表值类型、ADSI 强
  制改密、wevtutil/tasklist/schtasks 真机分支、WMI `Format-List` 真实
  输出、IFEO/AppInit/Winlogon 真实格式、RecordID 缺口与 1102/104 真实
  事件文本、Update COM 搜索耗时、防火墙逐规则调用耗时、服务验签耗时、
  ACL 备份命名、`win_b_service_is_masquerade` 精确名比对、`/zip` 读取
  在 Windows 上的行为）。另：`src/engine/windows.c` 是 643 行完整
  `_WIN32` 引擎（非 stub），缺口是未做真机验证；PE fallback 只有真机跑
  通后才能宣称。
- 测试环境 ctime 退化（utime 改不了 ctime）；Linux 安装时间是
  `/etc/machine-id` mtime 代理值；Guesser 每次重走全盘收集；链
  user=unknown（tasklist `DOMAIN\user` 与路径派生裸用户名不匹配）；
  全量 leak 检测的 4074 字节既有泄漏未修。
- `cp-artifact` 默认产物无 `--bake-marker`（opt-in）；是否进默认产物
  请主控决定。`CFG_SRC_CLI` 目前无任何代码写入配置值。cosmocc 上游无
  官方 sha256。打包机上找不到 `fix_tier_defaults.conf` 时 pack 只警告
  不拒绝。zero-match 回落底座 `generic` 未嵌入。
- 自检纪律：原生与 APE 自检一律 umask 022；J/D 组只在
  `./ccs-audit.com` 新鲜时运行，否则 SKIP。
- `V3_PLAN.md` 的状态更新不在本次工作树内（计划文件只读，须由主控更新）。
