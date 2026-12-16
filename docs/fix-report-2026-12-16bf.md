# fix-report 2026-12-16bf — CI windows job LLP64 编译失败修复

## 背景
CI run #13 windows job（MSYS2/MinGW64，`-Werror`）在
`src/core/guesser.c:151` 停住：`seed = 0x9e3779b97f4a7c15ul`
在 Windows LLP64 下 `unsigned long` 为 32 位，64 位常量转换
溢出 `-Werror=overflow`。LP64 本机与 win32 桩头检查（宿主
LP64）均不暴露。

## 同类全扫（双全新只读审查 A/B）
A 类：ul/ULL 常量、unsigned long 承载 64 位、long 时间/文件
大小/指针差/移位。B 类：%lu/%lx 格式配对、strtol 家族值域。
P1 发现：diff.c idl_hash 32 位右移 33 UB；util.c 中央格式化
%z/%t 用 long 取参 va_arg 不匹配 UB；DWORD 存 signed long
高位变负致 CIS ≤ 判定误 PASS（AllowTelemetry 等）、EventLog
MaxSize ≥2GiB 误 FAIL 且 fix 可能改小、NTLM 掩码写回负数；
时间预算秒→毫秒强转超 32 位 long UB；ps_value_timespan_sec
天数乘法 signed overflow 可绕弱化拦截；ISO 时间 days*86400
溢出；winutil 无界数字累加 UB；bsd passwordtime 乘 365 溢出；
GlobalFlag strtol 饱和误报 SilentProcessExit；WIN_PS_PIPE_ESCAPE_FN
裸 % 拼入格式串 vararg UB（三处）。
P2：guesser/apt/sudoers/txn 哈希指纹截断 32 位；RecordID/
audit seq/InstallDate/uid/gid strtol 饱和或变负；socket inode
截断；SUID 去重键先截断再拼；pack 指纹大小 long；大日志
ftell >2GiB 失败；config/custom 行长 (unsigned long) 回绕。

## 修复
- 哈希/指纹全链 uint64_t + ull 常量：guesser gr_hash_str、
  diff idl_hash、posix apt 指纹、linux sudoers 指纹、txn
  strset 哈希；SUID 键完整 64 位混合。
- util.c 中央格式化 %z/%t 独立取 size_t/ssize_t/ptrdiff_t；
  str_fmt/fprintf_term/sb_addf/findings_add 加 format(printf)
  属性让编译器查格式（顺带修 forensics 一处 %s 可能 NULL）。
- DWORD 判定守卫：win_d CIS verdict 与 server CIS verdict
  负值（真实值 >LONG_MAX）仅 ≥ 达标；EventLog MaxSize 负值
  视为超大满足下限、fix 不改小、min_kb 乘法 long long 并钳
  写回；全部 q_reg_dword 写回 %lu 无符号。
- GlobalFlag 改 unsigned long + have 标记 + strtoul。
- 时间预算上限 2147483 秒（毫秒 fits 32 位 long），env/CLI
  超限回落/拒绝；timespan 改 long long + strtoll + 钳制；
  ISO 时间 long long；winutil 累加有界；bsd passwordtime
  long long 乘法钳制。
- RecordID/audit seq/InstallDate/uid/gid 改 long long +
  strtoll + %lld；socket inode 改 unsigned long long；
  pack 指纹大小 long long；大日志尾部 _fseeki64/fseeko；
  config/custom 行长 size_t 比较。
- PowerShell 转义函数三处改 "%s%s" 传参，不再拼入格式串。

## 回归
- selftest_compat 新增 LLP64 块（64 位常量/乘法/PRIu64/
  64 位移位）；m5_deep_forensics 记录号 3000000000 级缺口；
  forensics_budget 超限回落与边界 2147483。

## 门禁
- gcc CI 同款 CFLAGS（-Werror -Wpedantic）全树 rc=0 0 警告。
- 串行 selftest 全输出：rc=0，PASS 行 59325，FAIL 0，SKIP 20。
- win32 桩头检查：forensics _fseeki64 显式声明后待复跑；
  桩头为 LP64 宿主，不证明 LLP64，真实 MinGW 以 CI 为准。

## 残余（未改，明示）
- DWORD 全链仍 long 传递，靠判定守卫与无符号写回兜底；
  显示面个别 %ld 可能显负数（cosmetic）。
- Linux/BSD uid/gid 多处 strtol 站点（Windows 不编译/不执行
  该面）未全改；epoch 秒存 long 的 2038 面、compat 偏移
  long、nlink 上限为 P3 潜在项。
- 真实 MinGW 编译与 Windows 真机均未验证，以推送后 CI
  windows job 与 artifact 为准。
