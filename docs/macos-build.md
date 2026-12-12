# macOS 构建说明（P1-3，2026-12-05 Devin 审查）

本文是 macOS 相关构建问题的**唯一说明位置**（Makefile 只有指向本文的
简短注释，不另散说明）。

## 支持矩阵

| 路线 | 状态 |
| --- | --- |
| Linux 原生构建（`make gcc` / `make selftest`） | 支持（唯一验证过的原生路线） |
| macOS 原生构建（`make gcc`） | **不受支持**，见下文 |
| macOS 作构建 host，容器化 Linux 构建 | 支持（推荐，见“容器化 Linux 构建”） |
| macOS 作构建 host，Homebrew `gmake` + cosmocc 交叉构建 APE | 意图支持，但**未在 macOS 真机上验证**（本机无 macOS） |
| BSD 原生构建（`make bsd-native`） | 仅 BSD 主机，macOS 不适用 |

## GNU Make >= 4.x

本项目要求 **GNU Make >= 4.x**。

macOS 自带的 `/usr/bin/make` 是 GNU Make 3.81。3.81 在解析 Makefile 约
145 行的 `SCHEMA_VERSION := $(shell sed ...)` 行（`$(shell ...)` 参数内
含括号）时报：

```text
unterminated call to function `shell': missing `)'
```

Makefile 顶部有一道版本检查（放在所有 `$(shell ...)` 展开之前），在
3.81 下应以干净的 `$(error)` 退出并指引 `gmake`。但该拦截**未在真实
Make 3.81 上验证过**（本机无 macOS、无 3.81）：若 3.81 在读到检查前仍
先报上述解析错，不要试图修那一行——直接装 Homebrew make：

```sh
brew install make
gmake gcc        # 此后一律用 gmake，不用 /usr/bin/make
```

## 为什么 macOS 原生构建不受支持

Devin 在 macOS 真机上实测：Homebrew `gmake` 4.4.1 可以解析 Makefile，
但原生编译继续失败，依次遇到：

1. `O_NOFOLLOW` / `flock` 初始不可见；
2. 加 `_DARWIN_C_SOURCE` 后又遇到 `st_atim` / `st_mtim`；
3. 再适配后 `ops.c` 的 Linux `utmp` 结构不兼容。

逐项打补丁等于把 Linux 专属代码移植到 Darwin，且无真机可回归验证，
本次不做。`make gcc` / `make selftest` 在 Darwin 上会 fail-fast 退出
（L1，2026-12-06：Makefile 解析期检查，见 Makefile 的 _NATIVE_GOALS；
`$(BIN)` 规则内的运行时检查保留作后备），并指回本文，而不是给出晦涩
的编译错。注意：该解析期检查**未在 macOS 真机验证**（本机无 macOS）；
可用 `make gcc UNAME_S=Darwin` 在 Linux 上模拟触发。
`make cosmo`（cosmocc 交叉构建）不受该检查影响。
跨编译例外（deep7 F6）：检查按目标平台而非宿主平台判断——
`CC` 含 mingw 时（MINGW=1，如 `make gcc CC=x86_64-w64-mingw32-gcc`）
跳过 Darwin 检查，只拦原生 macOS 构建；否则 macOS 上唯一可行的
Windows 构建路径会被误杀。Linux 上模拟对照：
`make gcc UNAME_S=Darwin` 仍报 Darwin 错误；
`make gcc UNAME_S=Darwin CC=x86_64-w64-mingw32-gcc` 不再报 Darwin
错误（随后因本机无真实 MinGW 编译器而失败是预期的，只确认
Darwin 错误不再出现）。

## 容器化 Linux 构建（macOS 推荐路线）

在 macOS 上用容器跑 Linux 构建，不需要改源码、不需要装 Linux 工具链：

```sh
# 在仓库根目录执行（把当前目录挂进容器；镜像用任一 Debian/Ubuntu 皆可）
docker run --rm -v "$PWD:/work" -w /work debian:bookworm-slim \
  bash -c 'apt-get update -qq && apt-get install -y -qq gcc make unzip \
    && umask 022 && make gcc && make selftest'
```

说明：

- `umask 022` 是自检的前置要求（见 Makefile `selftest` 目标注释；默认
  umask 下 `test_config` 的信任校验路径会段错误，是已知前置缺陷）。
- 需要 APE 产物（`make cosmo` / `make cp-artifact`）时，容器内还须按
  `tools/cosmocc/VERSION` 安装锁定版 cosmocc 4.0.2（官方 URL 与 sha256
  见该文件），或把已有的锁定安装挂进容器并设 `COSMOCC_HOME`。
- 可重复构建定义见仓库根目录的 `Containerfile` 与一键复现脚本
  `tool/repro-container.sh`（P1-5，2026-12-06；说明见
  `docs/container-build.md`）。上述一条命令仍可用作最小手工等价命令。

## 未验证事项（待办，不宣称已验证）

- 上述版本检查在真实 Make 3.81 下的拦截行为。
- Homebrew `gmake` + cosmocc 在 macOS 上的交叉构建与产物可用性。
- macOS 上 `selftest` 的行为（APE selftest 在 macOS 上崩溃是 P1-4，
  另一分片范围；本文件不覆盖）。
