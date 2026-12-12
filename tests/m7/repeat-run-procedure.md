# M7 重复运行程序（从干净镜像重跑）

> 依据：设计 §7.2（实测流程 7 步 + 差距修复后从干净镜像重跑）、
> §7.9 第 6 条（同一镜像干净副本至少重复一次得到一致结果）、
> §6 M7 行（每层独立报告，不用汇总平均掩盖 deep 缺口）。
> 执行入口：`tests/m7/run-round.sh`；快照入口：`tests/m7/snapshot.sh`。

## 1. 适用情形

- 同一镜像/同一 config 的重复验证（§7.9 第 6 条要求至少两次一致结果）；
- 差距修复后的回归重跑（改 config / 改检查实现 / 改修复实现之后）；
- 换难度层（base → mid → deep）或换 profile（cp-debian → cp-mint 等）
  时的下一轮实测。

**任何情形下都不允许**在上一轮跑过的镜像上直接开下一轮；不允许把
两轮的结果相加、平均或互相补分。

## 2. 单轮完整程序（每轮必做，顺序固定）

| 步 | 动作 | 命令 / 依据 | 产物落盘 |
|---|---|---|---|
| 1 | 恢复干净镜像 | `snapshot.sh restore --image <镜像> --name clean`（流程见 `snapshot-restore.md` §2） | `steps/01-snapshot-restore.log` |
| 2 | 校验干净 | `snapshot.sh verify --image <镜像> --name clean`；guest 内复核无残留 | `steps/11-shutdown-verify.log`（首尾各一次） |
| 3 | bake | `make cp-artifact CP_CONFIG=<队伍场景配置> CP_ARTIFACT=<产物> CP_MANIFEST=<manifest>`（或 `run-round.sh` 步骤 03） | `dist/<产物>.com`、`dist/manifest.json`（artifact/config sha256） |
| 4 | 拷入 | scp / vmrun / 人工拷入 guest，核对 guest 内 sha256 与 manifest 一致 | `steps/04-copy-in.log` |
| 5 | 取证底稿（只读，先取证再修复） | guest：`./ccs-audit.com forensics report --output ~/m7/forensics-baseline.txt --json-output ~/m7/forensics-baseline.json` | `guest/forensics-baseline.*` |
| 6 | 基线扫描 | guest：`./ccs-audit.com scan --json --profile <profile> > ~/m7/scan-baseline.json` | `guest/scan-baseline.json`、文本报告 |
| 7 | 一键/确认修复 | guest：`./ccs-audit.com auto --yes`（须 baked config 显式授权；否则交互式 fix，由选手确认） | `guest/fix.log` 或 `manual-fix-note.md` |
| 8 | 复扫 | guest：`./ccs-audit.com scan --json --profile <profile> > ~/m7/scan-after.json`；`diff-scan` 比对 baseline/after | `guest/scan-after.json`、`guest/diff-scan.txt` |
| 9 | 正向验证 | guest：定向复扫 required services/software/accounts | `guest/positive-verify.json` |
| 10 | 取回产物 | scp / vmrun 取回 `~/m7/*`、文本报告、undo/隔离区清单 | `run-dir/guest/` |
| 11 | 关机并校验镜像未被污染 | `snapshot.sh verify --image <镜像> --name clean` | `steps/11-shutdown-verify.log` |
| 12 | 对照 | 按官方 answer key 逐项填 `comparison.csv`（`result`/`penalty` 列） | `run-dir/comparison.csv` |
| 13 | 验收报告 | 按 `acceptance-report-template.md` 逐条判定 §7.9 九条门槛 | `run-dir/acceptance-report.md` |

上述 13 步即 `run-round.sh` 的步骤 00–12（00 为 preflight，01–12
与上表 1–13 对应）。手工执行时按上表逐项打勾；推荐直接用 harness：

```sh
tests/m7/run-round.sh --image /data/cp19-tr2-debian12.vmdk \
  --profile cp-debian --round cp19-tr2 --difficulty base \
  --team-config configs/profiles/cp-debian.conf \
  --transport ssh --guest-host user@192.168.x.x --auto-yes
```

先用 `--dry-run` 打印全流程核对一遍，再实跑。

## 3. 产物命名与归档规则

### 3.1 run-dir 命名

```text
tests/m7/runs/<profile>/<round>-<difficulty>/<YYYYMMDD-HHMMSS>-<序号>/
```

- `<YYYYMMDD-HHMMSS>` 为 UTC 开始时间；`<序号>` 从 1 起，同秒内多轮递增。
- 例：`tests/m7/runs/cp-debian/cp19-tr2-base/20261202-120000-1/`
- 同一镜像的重复验证轮：同一父目录下序号递增，不得复用已有 run-dir。

### 3.2 run-dir 内固定结构

```text
<run-dir>/
  run-manifest.json        # 镜像/config/artifact sha256、commit、日期、状态
  comparison.csv           # 本轮逐项对照结果（从 cp19-tr2-comparison.csv 复制后填写）
  acceptance-report.md     # 本轮验收报告（从模板复制后填写）
  manual-fix-note.md       # 仅 manual 修复模式时有
  guest-ready              # 仅 manual transport 时有（启动标记）
  guest/                   # 从 guest 取回的全部原始产物
    forensics-baseline.txt / .json
    scan-baseline.json / scan-after.json
    diff-scan.txt / fix.log / positive-verify.json
  steps/                   # 每步日志与步骤索引
    STEP-INDEX.md          # 每步命令、退出码、起止时间
    00-preflight.log … 12-report-scaffold.log
```

### 3.3 归档纪律

1. **run-dir 一经写完即冻结**：不得事后改写已填的 `comparison.csv` 与
   `acceptance-report.md`；发现填错时在原文件下方追加“更正记录”，
   或开新一轮重跑。
2. **旧报告原样保留**：新一轮用新 run-dir；不得用新结果覆盖旧报告。
3. **镜像文件不进 run-dir、不进 git**：run-dir 只存哈希与日志，
   不存数 GB 的镜像副本。
4. **重复运行一致性判定**：两次 run-dir 的 `comparison.csv` 逐项
   `result` 列完全一致，且 `penalty_events` 一致，才算“重复一次得到
   一致结果”（§7.9 第 6 条）；不一致时记入差距清单，不得挑好的一次报。

## 4. 轮次推进规则

- **base 未 100% 不进 mid**：同一镜像上，base 层 `machine_item_success_rate`
  未到 100% 或 `penalty_events` 非 0 时，不得用 mid/deep 轮次掩盖 base 差距。
- **每层独立报告**：R1/R2 主要看 base，R3 增加 mid，半决赛报告 mid/deep
  与 Server 适用面，决赛报告 deep、Server 与取证/反取证辅助面
  （设计 §7.8）；各层各一份验收报告，不做跨层平均。
- **缺材料层标 `not-assessed`**：没有公开材料支撑的难度层不得写通过/不通过，
  只写 `not-assessed` 并记缺什么材料。
- **差距修复后重跑**：按 §2 从步骤 1（恢复干净镜像）完整重跑；
  只改 config 的轮次也须重跑 bake（步骤 3）与之后全部步骤，不得只重跑
  修复步。
