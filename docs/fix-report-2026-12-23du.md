# fix-report 2026-12-23du CIS 注册表整键缓存（速度）

Server 审查 P1-5：CIS 四表 271 行逐行 reg.exe，单轮
auto 约 800+ 子进程。cis_scan_rows/cis_fix_rows 内
启用整键缓存：每 distinct 键一次 reg query 整键枚举，
内存解析各值；sweep 结束释放，复扫不读陈旧。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
真机速度收益待 CCS_TIMING 实测，不承诺秒数。
