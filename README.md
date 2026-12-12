# ccs-audit（ccs-kit v3）

CyberPatriot 场景的系统加固审计工具。目标平台：**Windows Server 2022、
Mint 21、Debian 12**（Win11 仅为训练参考，不是目标平台）。

## ⚠ Windows 目标目前没有可运行产物（deep9 P0-1，最大残余）

先说清，避免误解：

- 包内名为 win 的 `.com`（`dist/ccs-audit-cp-win11.com`，
  `make cp-artifact-win` 产物）**不是 Windows 程序**。它是只含
  POSIX 引擎的 Cosmopolitan APE，仅换了 Windows baked 配置；
  在 Windows 宿主上执行 scan/list-checks 等检查会被**明确拒绝**
  （fail-closed，提示“检测到 Windows 宿主，但本构建不含原生
  Windows 引擎”），不会静默按 Linux 扫描。`--version` /
  `show-config` 等不跑检查的子命令不受限。
- 其 manifest（`dist/manifest-win11.json`）写明
  `windows_runtime_engine: none`、`windows_runnable_on_windows:
  false` 与 `windows_artifact_status: NOT a runnable Windows
  artifact...`。**不得把该 .com 作为 Windows 构建交付。**
- 真正的 Windows 产物需要**原生 MinGW 构建 + Windows 真机验证**，
  两者**均未做**：真实 MinGW 编译从未验证通过（本机无工具链、
  无 Windows 机器/VM，CI windows job 从未在 GitHub Actions 上
  跑过）。`make win32-syntax-check` 只是 Linux 本机桩头语法检查
  （`-fsyntax-only`，不链接、不运行），**绝不代表 MinGW 编译
  验证通过，也绝不代表 Windows 真机验证通过**。
- 这是当前**最大残余**，需要用户决定路线：(a) 在有 MinGW 与
  Windows VM 的机器/CI 上做原生构建与真机验证；或 (b) 明确把
  Windows 排除出交付范围并同步文档。在决策前，Windows 代码只做
  代码级修复 + 桩头语法检查，Windows 检查项的判定正确性未在
  真机验证。**本文不擅自把 Windows 排除出交付范围**——目标平台
  仍含 Windows Server 2022，只是目前没有可运行产物。
- 未验证项的集中清单见 `docs/release-checklist.md`（RB-2）；
  B1 的 34 条 MinGW 错误清单口径见 `docs/win32-b1-34-errors.md`。

## Linux（Mint 21 / Debian 12）

原生构建与自检：

```sh
make gcc        # 原生构建 ./ccs-audit
make selftest   # 内置自检
make cp-artifact  # CP artifact（APE + baked 配置 + manifest，产物进 dist/）
```

Answer Key 覆盖对照表：`tests/m7/b2-answer-key-coverage.csv`
（校验：`bash tests/m7/b2-check-coverage.sh ./ccs-audit`）。
其中标 PROCEDURE 的行是人工复核项，工具不判定，备注写明分值影响；
标 PARTIAL 的行是近似/代理覆盖，备注写明边界。

## Windows 代码门禁（仅语法）

```sh
make win32-syntax-check
```

从 Makefile 解析 SRC + M1_TEST_SRC 全量 .c 文件做桩头
`-Werror` 语法检查（107 GATED + 1 INFO 桩头缺口，当前共 108）。再次强调：
**只验语法，绝不代表 MinGW/真机验证通过。**
