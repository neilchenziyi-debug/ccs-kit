# CI windows selftest 34 FAIL 根因修复（run #28/#30，2026-12-18bn）

## 现象
run #27 FAIL 45 → 2ee430d 后 run #28/#30 exit 34。探针版 4de9846
的 ::error 注解（run #30）列全 34 名：全在主组 test_txn_fs /
test_bump_guard / test_custom(_v1)，且探针日志钉死单点：
`[snapshot] manifest 追加失败 errno=22 (Invalid argument)`，
FS_SET 与 FS_WRITE_NEW 两路同死于此 → 快照失败 → 动作回滚 →
txn_commit 返回 1 → 内容断言连环 FAIL。winengine/compat 11 个
已清零，2ee430d 那部分有效；主组与路径形态（混合分隔符/盘符）
无关，2ee430d 的 rename/二进制/规范化加固未命中真失败点。

## 根因
manifest 摘要文件 `.manifest.sha256` 经 `ccs_fopen_nofollow`
以 `fopen(path, "wbx")` 独占创建。CI 的 MINGW64 工具链链
msvcrt.dll，其 fopen 不认 C11 的 'x' 模式字符、恒返回
EINVAL（gnulib fopen 可移植性表：mingw with MSVCRT 不支持
'x'；UCRT 支持）。摘要写失败使 `round_manifest_append_line`
整体失败。Wine 的 msvcrt 支持 'x'（本地微探针实测 wbx/wx
均成功），故 Wine 自检永远测不出——本地绿、CI 红的又一例。

## 修复（同类全扫）
全树 fopen/fdopen 模式串普查：仅 3 处 "wbx"，其余均为
r/rb/w/wb/ab/w+/w+b（msvcrt 全支持）。3 处 Windows 独占创建
统一改 `open(O_WRONLY|O_CREAT|O_EXCL|_O_BINARY,0600)` +
`fdopen(fd,"wb")`，fdopen 失败关 fd 并删刚建文件：
- src/util.c `ccs_fopen_nofollow`（manifest 摘要/快照镜像/
  报告等共用入口，本次真凶）；
- src/core/forensics.c report 输出打开；
- src/main.c init-config 输出打开。
_O_BINARY 保持二进制口径（LF 不转 CRLF，摘要/镜像哈希不漂移）；
O_EXCL 保持独占语义（竞态重建即 EEXIST 拒绝，与旧 "x" 等价）。
forensics/main 的 _WIN32 分支补 <io.h>（_O_BINARY）/main 补
<fcntl.h>（O_EXCL）；util.c Windows 分支关 fd 用 _close
（桩头口径）。旧注释中 "wx" 字样同步改为 O_EXCL 表述。
探针 ::error 注解保留，CI 若仍红可直接读新名单。

## 回归与门禁
- tests/win32-syntax-check.sh 新增 fopen 模式 x/e 门禁：src/tests
  内 fopen/fdopen 模式串含 x/e 即 FAIL（注释行放行），防再引入
  msvcrt 不认的模式字符。
- win32 桩头 gated 178/178、object 45/45。
- Linux gcc 构建 0 警告；串行 selftest FAIL 0 / SKIP 20。
- 本地 MinGW 13 全量构建 rc=0、0 警告；Wine selftest 余
  FAIL 7 与 2ee430d 时逐项相同（winengine powershell/sc 桩 5 +
  check_one want_n 1 + test_custom_v1 f7 1），txn 组零 FAIL。

## 残余
- 真实 msvcrt 行为无法本地复现（Wine 支持 'x'），修复正确性
  待 CI run 验证；探针注解已保留兜底。
- linux/sanitizers/artifact job 另有 sub=11 FAIL，与 windows
  job 无关，未在本轮处理。
