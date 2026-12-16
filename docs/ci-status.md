# CI 运行状态与已知缺口（D4-P1-13，worker E，2026-12-07）

本文是 CI 运行状态的唯一集中记录。结论先说清楚：**CI 从未在
GitHub Actions 上实际运行过；仓库也没有 remote。**不要声称 CI
跑过、不要编造 remote、不要把 YAML 语法校验当作“CI 通过”。

## 现状

- `git remote -v` 为空（2026-12-07 本机核实：本副本与主树均无
  remote；`e/` 副本本身不是 git 仓库）。
- `.github/workflows/ci.yml` 历次改动（L2 pin、D4-P2-40～44、P1-10
  断言、P2-42 artifact job、P2-47 attestation）只做过 YAML 语法
  校验（`python3 -c "import yaml; yaml.safe_load(...)"`）与逐项
  内容核对，从未在 GitHub runner 上跑过。
- 因此以下结论仍是“应能”，不是“已验证”：windows job 的 MinGW
  构建、windows-sanitizers job 的 MinGW ASan、artifact job 的
  `make cp-artifact` 全程、attestation 生成、MSYS2 `ln -s` 行为
  下的 cli-smoke 符号链接用例、macos job 的 cosmocc APE 交叉构建
  与 `--version` 验证。首次 CI 运行很可能需要调
  整——先修 CI 本身，不要为让 CI 变绿而删用例。
- 2026-12-09 新增 `macos` job（macos-14）：只做 Homebrew gmake +
  cosmocc APE 交叉构建与 `--version` / check-cosmocc 门禁验证；
  macOS 原生构建（`make gcc` / `make selftest`）按设计不受支持，
  不在 job 覆盖内（见 docs/macos-build.md）。同样未在 runner 上
  跑过。

## 已核实（不依赖 CI 运行）

- 全部第三方 action 的 pin SHA 均经 GitHub API 直查核实
  （2026-12-07，worker E）：
  - `actions/checkout@v4` → `11d5960a326750d5838078e36cf38b85af677262`
    （`refs/tags/v4`，type=commit）；
  - `msys2/setup-msys2@v2` → `3c51bf698df1e37b2261f53cb67797b97761185c`
    （`refs/tags/v2.34.0`，type=commit；D4-P2-48 已证实——此前
    `git ls-remote` 两次挂起、API 直查 403 均未能核实；同日
    `git ls-remote` 再试一次仍挂起（25 秒超时未返回），以 API
    结果为准）；
  - `actions/attest-build-provenance@v2` →
    `e8998f949152b193b063cb0ec769d69d929409be`（`refs/tags/v2` 为
    annotated tag `96b4a1ef…`，其 object 即本 commit）。
- CI job 的 Linux 部分命令已在本机等价跑过（非 runner 环境）：
  `make gcc`（警告 0）、`make selftest`（FAIL 0，见下）、
  `tests/cli-smoke.sh`、`tests/ci-list-checks.sh`、`make cp-artifact`
  全程、`make check-cosmocc`（含安装树哈希复核）。Windows 部分
  无法在本机跑，未验证。

## 首次跑通 CI 需要做的事

1. 给仓库配 remote（须有权限的人操作；remote 地址不要编造，
   以实际 GitHub 仓库为准），push 后在 GitHub Actions 里看首次
   运行结果。
2. 按首次运行的红绿逐项修：优先修 Windows 构建/-Werror 下的警告
   与 MinGW ASan，其次是 artifact job（`make cp-artifact` 在
   runner 上的表现）与 attestation 生成，再次是 macos job 的 APE
   交叉构建（`gmake cosmo` 在 runner 上的表现）。
3. 首次跑通后更新本文：写明首次运行的日期、run 链接、各 job
   结果；把“CI 从未跑过”改为“首次跑通于某日”，并把
   `docs/release-signing.md` 的 attestation 状态同步改掉。
4. 此后每次改 CI workflow 都以一次真实 CI 运行为准，不再只凭
   YAML 语法校验认领。

## 本地等价验证怎么做（CI 跑通前的替代办法）

- `python3 -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml'))"`：
  只验 YAML 语法，不验任何 job 逻辑。
- Linux job 的命令按 `ci.yml` 的顺序在本机重跑一遍（`make gcc`
  → `selftest` → `cli-smoke` → `list-checks` → `make cosmo` →
  `make cp-artifact`），是目前唯一能做的实质验证；跑通也不等于
  “CI 跑过”。
- Windows 相关 job 在本机无法验证——不要用“Linux 上等价跑过”
  来认领 Windows 覆盖。

## 自检的环境要求（F2，2026-12-09）

- 自检必须单独跑：`scan`/`guesser`/`forensics` 等子命令取系统级单实例锁（root 为
  `/run/ccs-audit/instance.lock`），同一台机器上两个自检（或任何 `ccs-audit` 实例）并发时，
  后到的子进程以 rc=1 退出（“已有另一个 ccs-audit 实例正在运行”），表现为
  `scan_runtimes`/`watch_runtimes`/`newline_filename` 等成簇 FAIL；不是产品缺陷。
  2026-12-09 本机实测：并发跑 28 FAIL，单独重跑遗留簇全过。
- root 要求：部分断言只在 root 下成立（如 P1-12 的 0770 单用户组、high1 的特权拒绝项），
  非 root 时对应断言 SKIP，不计 FAIL。
- 防火墙工具：P2-15 按固定系统 PATH（`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`）
  上实际存在的工具动态断言（ufw > firewall-cmd > nft）；三种工具皆无时该两项 SKIP。
- python3：runtimes 清点要求固定 PATH 上有 python3（期望串 `python3: Python` 只含主版本前缀，
  与 3.11/3.12 无关）；缺失时该组会 FAIL，不是 SKIP——无 python3 的宿主上不要认领该组通过。
- umask：`make selftest` 已强制 umask 022；直接跑 `./ccs-audit selftest` 时也请用 umask 022
  （0007 下 test_config 信任路径已知段错误）。

## 2026-12-12 同步（外部审查 P1-7）
GitHub 已接通（公开仓库 neilchenziyi-debug/ccs-kit），首轮 CI 已运行：
6 个 job 无一全过（Windows MinGW 编译、Linux selftest、macOS runner
标签、脚本权限等问题）。上文“从未运行/无 remote”为 2026-12-07
口径，已过时；当前口径：**CI 已跑过但未跑通**，不作质量证据。
ci.yml 须用户网页端手动同步（App 无 workflows 权限）。
