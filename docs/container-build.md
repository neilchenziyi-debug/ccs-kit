# Linux 容器内可重复构建与 selftest 证明（P1-5，2026-12-06）

## 文件

- `Containerfile`：可重复构建定义（选 Containerfile 而非 Dockerfile 的
  理由见文件头注释：podman 原生约定名，`docker build -f` 同样可用，
  一份文件覆盖两种运行时）。
- `.dockerignore`：构建上下文排除项（不拷构建产物、`.git`、本地工具链）。
- `tool/repro-container.sh`：一键复现脚本（探测 podman→docker，构建镜像，
  日志写 `verify-logs/container-build.log`）。

## 复现方法

```sh
# 在仓库根目录执行；优先用 podman，没有则用 docker
tool/repro-container.sh
# 强制不用缓存重建：
tool/repro-container.sh --no-cache
# 手动等价命令：
podman build -f Containerfile -t ccs-audit-repro .   # 或 docker build
```

构建成功即证明完成：`Containerfile` 的最后一步就是
`RUN make gcc && make selftest`，镜像构建通过 = 容器内原生构建通过
+ 全量自检通过。日志见 `verify-logs/container-build.log`。

## 基础镜像与依赖

- 基础镜像：`debian:bookworm-slim`（Debian 12，与 CP Debian 12 靶机同
  大版本系；bookworm 是固定大版本 tag，不用 latest）。
- 构建依赖与 `.github/workflows/ci.yml` linux job 的 apt 列表同口径：
  `gcc make zip unzip libcrypt-dev`，另加 `ca-certificates`、`git`
  （git 仅供核对源码版本，构建本身不依赖 `.git`）与 `python3`
  （manifest JSON 生成 `tools/cp-manifest-json.py` 需要，U6）。
- 自检 umask：`Makefile` 的 `selftest` 目标内部已强制 `umask 022`；
  基线已知：默认 umask 0007 下 `test_vendor_extended` 附近段错误
  （exit 139），与本次改动无关，容器内直接调 `make selftest` 即可。

## APE 产物不在本容器证明内

本容器只证明原生 gcc 构建 + selftest。`make cosmo` /
`make cp-artifact` 需要锁定版 cosmocc 4.0.2 工具链，容器内须另行按
`tools/cosmocc/VERSION` 安装（官方 URL 与 sha256 见该文件），或把已
有的锁定安装挂进容器并设 `COSMOCC_HOME`；macOS 上的容器化构建命令
见 `docs/macos-build.md`（该文件“一整套工具”旧表述已随本轮 Containerfile
的新增而更新，见下文）。

## 本机实测结果（2026-12-11，deep9 P1-18/P2-42 复测）

本机已装 Docker 26.1.4（userns-remap，subuid `1000:64536`），容器
`--network=none`、`/proc` 为宿主的、无 cgroup 限制。无网络不能
`docker build`（apt 拉不到），故用等价路径验证 Containerfile 的
RUN 步骤：`gcc:12-bookworm` 镜像（Debian 12、gcc 12.5.0）bind 挂载
源码到 `/work`，`umask 022; make gcc && make selftest`。该镜像无
systemd（无 systemctl、无 `/run/systemd/system`）、无
lsb_release、无 zip，有 python3/unzip/git/unshare/flock。

- 修前（79307e4）容器 root：构建 0 警告；自检 **34 FAIL**
  （m2_shared/m3s_roles 依赖宿主 systemd 共 28、m1_detect
  lsb_release 与 hostname -f 各 1、high1 chown-to-nobody 4），
  9797 PASS 行 / SKIP 22。Containerfile 的
  `RUN make gcc && make selftest` 在此类环境必然失败（P1-18）。
- 修后容器 root：构建 0 警告；自检 **0 FAIL**，9852 PASS 行 /
  SKIP 31，容器 `/tmp` 无 `ccs-*` 残留。SKIP 增长逐项：
  lsb_release、hostname -f 各 1（环境前提缺失）；chown-to-nobody
  7（userns-remap 的 subuid `1000:64536` 不覆盖 65534，nobody
  未映射，chown 必然失败——试过 widening 到 `1000:65536`，超出
  宿主 userns 上限，容器创建报 gid_map EPERM，故本机无法靠改
  subuid 覆盖，SKIP 是诚实标注而非已修复）；其余为既有 SKIP
  （APE 探针组无 baked `.com`、win-only、sqlite3 CLI 缺失、
  firewall 工具缺失、降权子进程不可用等）。
- 修后容器非 root（uid 501、umask 022）：构建 0 警告；自检
  **0 FAIL**，9947 PASS 行 / SKIP 33。首跑曾有 15 FAIL
  （txn 符号链接跟随类）：txn 对用户可控命名空间（`/tmp/`、
  `/var/tmp/`、`$HOME/` 前缀）强制不跟随符号链接是安全语义，
  非 root 沙箱硬编码 /tmp 使跟随断言前提缺失。修法是夹具侧
  沙箱父目录选择（`ccs_test_sandbox_mkdtemp`，见
  `tests/selftest.h`）：非 root 优先可信 TMPDIR / 非用户可控
  CWD（容器内 /work），回落 /tmp 时跟随断言等量 SKIP 并注明
  前提；生产谓词未动。容器 `/tmp` 仅剩单实例锁目录
  `ccs-audit-501`，无自检沙箱残留。
- systemd 依赖的修法不是 SKIP：fake systemctl 桩组经测试专用
  svc 注入（`eng_probe_inject_svc`，仅 `CCS_SELFTEST_BUILD`）
  驱动，28 条断言在无 systemd 容器内真实 PASS；生产探测不变
  （仍要求 systemctl 存在且 `/run/systemd/system` 存在）。
- nft netlink 在本容器不可用（`--network=none`），自检无断言
  依赖 nft 实际下发规则，故不产生 FAIL/SKIP；此前提仅记录，
  不构成覆盖。
- APE 探针组（shardd B 组、m6_bake、artifact probes）在容器内
  因无 baked `.com` 仍 SKIP——未覆盖，不是已修复；覆盖靠宿主
  `make cp-artifact` 门禁。
- manifest JSON 生成（U6）依赖 python3，Containerfile 已加
  `python3`；缺 python3 时 cp-manifest fail-closed，不回落
  shell printf 拼接。

## 本机实测结果（2026-12-06，历史记录）

**当时容器执行未在本机跑通。** 检查结果：

```text
$ command -v docker podman nerdctl buildah
docker：未安装
podman：未安装
nerdctl：未安装
buildah：未安装
$ ls /run/docker.sock /run/podman/podman.sock
均不存在
```

即：本机既无 Docker（与审查 deep3 §一所述“Docker 连接卡住”一致，
本机现在是根本未安装），也无 Podman（machine 未初始化的前提是先有
podman 本体，本机连本体都没有）。因此 `tool/repro-container.sh` 在本机
运行会如实记录上述结果并退出 2，绝不谎称跑过。

待办（2026-12-11 更新）：本机已用等价路径跑通（见上节）；仍待在
有网络的机器上真跑 `docker build -f Containerfile`（含 apt 步骤）
并把 `verify-logs/container-build.log` 存档。

## 与 docs/macos-build.md 的关系

`docs/macos-build.md` 原文曾写“容器本身不由本项目提供镜像/Dockerfile：
只用上游 Debian 镜像 + 上述一条命令，不为容器化另写一整套工具”——
本轮新增 `Containerfile` + `tool/repro-container.sh` 后，该表述已过时，
macos-build.md 已同步改为指向本文件与 Containerfile（L1 相关段落除外，
仍以 macos-build.md 为准）。
