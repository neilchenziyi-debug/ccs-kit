# CI windows job near 宏修复 + 全 TU 收集打法（2026-12-16bi）

## 故障
CI run #20 windows job 原生构建死在 src/vendor/linux/checks.c:8102：
变量 `near` 被真实 windows.h（windef.h）的对象式空宏展开，
`expected expression before ')' token`。同文件 7937 还有第二处。

## 根因（为什么本地门禁没抓）
1. 桩头 tests/win32stub/windows.h 没复刻 windows.h 的宏污染
   （near/far/IN/OUT/OPTIONAL/CONST/VOID/ERROR 对象式宏、
   min/max 函数式宏），本地编译看不见这类错误。
2. checks.c 因宿主 gcc 预定义宏 `unix` 与局部变量 unix 冲突，
   被 win32-syntax-check.sh 列为 INFO 豁免——恰好是含 near 的
   文件被豁免，错误一路漏到 CI。

## 修复
- checks.c 两处 `near` 改名 `near_name`（7937/8094 两组共 8 处
  标识符，语义不变）。
- 同类全扫：含 windows.h 的生产文件里 near/far/pascal/cdecl/
  ERROR/IN/OUT/OPTIONAL/CONST/VOID/FAR/NEAR/PASCAL/CDECL/
  WINAPI/CALLBACK/APIENTRY/UNALIGNED 作标识符仅 near 两处；
  min/max 为函数式宏，字段名 .min 与变量 min 安全，min(/max(
  调用在含 windows.h 文件中无。forensics.c 词表字符串 "near"
  不受影响。
- 桩头 windows.h 复刻宏污染：near/far/NEAR/FAR/IN/OUT/
  OPTIONAL/CONST/VOID/ERROR + min/max（NOMINMAX 守卫）。
- win32-syntax-check.sh：编译加 -Uunix（真实 MinGW 不预定义
  unix），INFO 集清空，checks.c 回到 GATED；新增 near/far
  标识符 grep 门禁（覆盖暂未 include windows.h 的文件，
  字符串/注释放行）。负测：桩头下 `const char *near` 编译
  报错与 CI 同类；grep 门禁干净。

## 全 TU 收集（不再一处一推）
- 本机无 MinGW sysroot/zig，clang --target=x86_64-windows-gnu
  无头文件可用。等效两遍：
  1. 强化桩头 + gcc -Uunix -D_WIN32 -DCCS_WIN32STUB -Werror：
     SRC+M1_TEST_SRC 178/178 gated PASS，SRC 45/45
     object-compile PASS（含 checks.c）。
  2. clang windows-gnu 目标（LLP64）借 glibc 头路径对 SRC 45
     个 TU 逐个 -fsyntax-only -Wall -Wextra -Wpedantic 收集：
     0 error；warning 残余全为 glibc 头噪声（stdint 在 LLP64
     下 uint64_t/intptr_t typedef 宽度错误致 constant-
     conversion/shift-count/pointer-cast 误报，真实 MinGW
     头中均为 64 位；include_next 扩展警告），无真问题。
- 结论：本地可收集的 Windows 专属编译问题已清零；真实
  MinGW 独有差异（CRT 声明细节、链接）仍只能由 CI 暴露，
  链接步（ws2_32 等）此前从未跑到，是下一类风险。

## 门禁
- gcc CI 同款 CFLAGS -Werror 全树 rc=0、0 警告。
- 串行 selftest rc=0，FAIL 0、SKIP 20、SKIP-GROUP 0 组。
- win32-syntax-check 178/178 gated、45/45 object、CRT
  重声明门禁与 near/far 门禁 PASS。
