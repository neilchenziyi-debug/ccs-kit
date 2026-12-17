# fix-report 2026-12-16bg — CI windows job %zu 格式修复

## 背景
CI run #17 windows job（MSYS2/MinGW64，`-Werror`）在
`src/core/txn.c:18294` 停住：`sb_addf(&sb, "FS_WRITE %s（%zu 字节）",
a->path, a->text ? strlen(a->text) : 0)` 被 format 检查拦下。
上轮（bf）给 str_fmt/sb_addf/fprintf_term/findings_add 新加
`format(printf)` 属性；MinGW GCC 下该属性按 ms_printf 原型检查，
不认 `%z` 长度修饰符（树内未定义 `__USE_MINGW_ANSI_STDIO`）。
三元本身类型为 size_t、语义无误，红的是 %zu 与 ms_printf 的关系；
只改一处，下一个 TU 还会继续红。

## 同类全扫（双全新只读审查）
A 类：src+tests 全部 `%z/%t/%j` 格式共 22 处 %zu（%zd/%td/%ju 等
零处），实参全为 size_t（含三元 strlen?:0、sizeof-1、n-20），
语义匹配但检查面同源：CCS_FMT_ATTR 面 9 处、系统 printf 家族
12 处、无属性 schema_warn 1 处。
B 类：clang --target=x86_64-windows-gnu（long 32 位）+ win32stub
对 Makefile SRC 45 文件及全树 182 个 .c 跑 -Wformat 零警告；
%lu 传 size_t、%lld 传 long、%d 传 long/size_t 等 LLP64 错配
无残留；%h/%hh/%L/位置参数零处；scanf 家族无错配。

## 修复
- 22 处 %zu 一律改 %llu + (unsigned long long) 强转（7 文件：
  txn/config/schema/forensics/checks/checks_debian/selftest_compat），
  输出文本不变。
- 预防：schema_warn/schema_err/logf_ 三个 variadic 转发入口补
  CCS_FMT_ATTR，全树格式入口无盲区。

## 回归
- selftest_compat LLP64 块新增 %llu 三元渲染断言（4/0）。

## 门禁
- gcc CI 同款 CFLAGS（-Werror -Wpedantic）全树 rc=0 0 警告。
- 串行 selftest rc=0，总计 FAIL 0、SKIP 20、SKIP-GROUP 0 组。
- 真实 MinGW 以推送后 CI windows job 为准；Windows 真机自动
  修复仍未验证，不算完成。
