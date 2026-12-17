# fix-report-2026-12-16bk — CI run #25 windows 原生构建根因（gcc16 format-truncation）

基线 82d8009（远端 head 1e98afc）。run #25 windows job 死在
「原生构建（MinGW gcc，警告即失败）」步 33 秒，exit code 2，
公开 annotations 无编译器原文；windows-sanitizers 步 77 秒
（该步无 -Werror 且含 selftest，与 windows 步不同因，见残余）。

## 根因定位（不再猜）

CI 的 MSYS2 mingw64 现为 gcc 16.2.0 + mingw-w64 headers
14.0.0.r777（repo.msys2.org mingw64.db 实查），本地
gcc-mingw-w64 13 + headers 11 差三代，此前 82d8009 按
clang 猜的死存储/S_ISUID 不是 run #25 的死因。

复现：下载 Arch mingw-w64-gcc 16.2.0-2（Linux 版，与 MSYS2
同版本）+ MSYS2 headers/crt/winpthreads 14.0.0.r777 包提取
sysroot，CI 同款 CFLAGS 对全部 45 TU 一次收齐。仅 2 个 TU
报错，共 6 处，全部 -Werror=format-truncation：

- src/vendor/linux/checks.c：sudoers_fp_file 的
  `%.500s/%.500s`、`%.3800s/%.200s`，pam_stack_denied_rec2
  的 `"/etc/pam.d/%s"`×2、`"%s"`（target[512]/module[256]）。
- tests/selftest.c:3802：`snprintf(g_sandbox, "%s", tmpl)`，
  tmpl[1024]。

共同根因：MinGW PATH_MAX=260（MAX_PATH），按 Linux
PATH_MAX=4096 设计的路径缓冲（char[PATH_MAX]）在 Windows
构建下缩水到 260，源串上限 512/1024/精度 500/3800 必然
截断，gcc 16 的 -Wformat-truncation 分析报出并被 -Werror
拦下；gcc 13（本地 MinGW 与 Linux CI）分析较弱不报，
clang 23 同 flags 亦不报，故此前本地全绿、CI 独红。
windows 步 33 秒与死在第 27 个 TU（linux/checks.c）吻合
（run #20/#21 同文件死点 43/27 秒）。

## 修复

- checks.c 新增 CCS_LINUX_PATH_BUF（PATH_MAX<4096 时 4096）：
  本文件路径一律 Linux 语义，缓冲定宽不小于 4096。同类全扫
  该文件 incbuf/ipath/dir×2/child/key/tpath×3 共 9 处
  char[PATH_MAX] 全换定宽。Linux 上 PATH_MAX 本为 4096，
  行为不变；Windows 上这些 Linux 检查不执行，仅编译。
- selftest.c g_sandbox 改 char[PATH_MAX<1024?1024:PATH_MAX]：
  Windows 对齐 tmpl[1024]，Linux 对齐 tmpl[PATH_MAX]=4096，
  两边都不截断（只定宽 1024 会在 Linux 反向触发同警告，
  已实测并修正）。

## 门禁

- gcc 16.2.0 + MSYS2 headers 14 sysroot，CI 同款 CFLAGS：
  45 TU 全过 0 警告；scratch 全量 `make gcc` 编译+链接
  rc=0 出 ccs-audit.exe（binutils 用本地 mingw 2.42，
  MSYS2 为 2.47，此点未完全同构）；`make production
  LDFLAGS=-static` rc=0、0 警告，PE32+ ccs-audit-prod.exe。
- 本地 gcc-mingw-w64 13 全量 make gcc rc=0、0 警告。
- Linux gcc CI 同款 CFLAGS -Werror 全树 0 警告；串行
  selftest 见 CURRENT_STATUS 本轮条目。
- win32-syntax-check gated 178/178、object 45/45。

## 残余

- windows job 后续步（Windows selftest/cli-smoke/
  list-checks/PowerShell 冒烟/artifact 上传）从未跑到，
  推送后以 CI 为准；exe 出来不等于 Windows 自动修复已
  验证，须 Win11 真机。
- windows-sanitizers 步（无 -Werror、含 selftest）run #25
  77 秒失败，疑构建过后死在 ASan selftest/链接，与本
  根因无关，不阻断 exe artifact；待 windows job 绿后
  再定位。
- linux job selftest run #25 exit 11、artifact job 同步
  失败，为既有环境面问题，与本修复无关。
