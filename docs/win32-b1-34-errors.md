# B1：真实 MinGW 34 条错误——清单口径与复核脚本（deep9 P2-44）

## 先说结论

- **真实 MinGW 编译验证未做**（本机无工具链、无 Windows 真机，
  CI windows job 从未跑过）。本文与 `win32-syntax-check` 都只是
  代码级/桩头语法层面的记录，**绝不代表 MinGW 编译通过**。
  这是 deep9 P0-1 的最大残余，需用户决定 Windows 路线。
- deep8 提交 `5ba3a34` 的“Stub -Werror pass over all 45
  windows-job files: 45/45 PASS”口径不准确且不可复现：45 只是
  Makefile `SRC` 字面量个数，漏了 `M1_TEST_SRC` 的 62 个文件，
  树内也无该复核的脚本或日志。口径澄清：CI windows job 在
  MSYS2/MinGW 下 `MINGW=1`，`M1_TEST_SRC` 被条件排除，实际
  编译 45 个文件；Linux/APE 构建编译全部（当前 108 个）。自 deep9 起
  门禁扩到全量文件（当前 108 个，超集），复核脚本即
  `tests/win32-syntax-check.sh`（从 Makefile 解析文件表，
  `make win32-syntax-check` 可重跑）。

## 34 条错误的已知信息（审查原文口径，不编造）

来源：deep8 审查 B1（真实 x86_64 MinGW-w64 GCC 16.2.0，
Windows job 的 `-Werror` 参数从头编译得 34 条错误、涉及 6 个
源文件）与 deep8 修复报告 `docs/fix-report-2026-12-10k.md`。
**34 条的逐条清单从未入树**，审查原文只给了以下可核对信息，
本文如实收录，不补造其余条目：

| 已知项 | 内容 |
|---|---|
| 总数 | 34 条错误，6 个源文件 |
| 其中 | 23 条在 `tests/selftest.c` |
| 其余 | 未使用函数/变量、带符号比较等（deep8 报告原文） |
| 行号引用 1 | `src/core/txn.c:460`（deep8 审查 B1 引用） |
| 行号引用 2 | `src/vendor/windows/checks.c:1554`（同上） |
| 默认参数 | 能链接为 PE32+（交叉链接成功不计为 Windows 运行通过） |

deep8 的处置（代码级，未验证）：桩头补齐（direct.h/io.h/
aclapi.h/wincrypt.h 等）、3 处 missing-braces、pathutil.c 补
direct.h；报告明言“不声称 34 条已全修”。

## deep9 全量桩头复核（可重跑）

```sh
make win32-syntax-check
# win32-syntax-check: Makefile SRC=45 M1_TEST_SRC=63 unique=108
# win32-syntax-check: gated 107/107 PASS, informational 1 file(s)
```

- 修前（79307e4）同口径复核为 105/107：FAIL 为
  `src/vendor/linux/checks.c`（桩头缺口：局部变量 `unix` 与宿主
  gcc 预定义宏冲突，真实 MinGW 不预定义 `unix`，留 INFO）与
  `tests/selftest_fix20261209j_win.c:53`（`_WIN32` 下不包含
  `<sys/stat.h>` 却在参数表用 `struct stat`，疑似真实 MinGW
  `-Werror` 同样报错；deep9 已改为无条件包含）。
- 修后 GATED 全过（当前 107/107，含 deep9 新增自检文件）+ INFO 1。再次强调：桩头通过
  **不等于**真实 MinGW 通过——桩头会把 glibc 才有的符号当成
  可用，LLP64 格式差异、windows.h 宏冲突等问题桩头查不到。

## 残余

1. 真实 MinGW 编译：未验证（最大残余，见 P0-1）。
2. Windows 真机运行：未验证。
3. 34 条逐条清单：审查侧未提供、树内无存档，无法逐条销账；
   只能以全量桩头门禁 + 代码审查维持，待真实 MinGW 环境
   出现时从头编译重新计数。
