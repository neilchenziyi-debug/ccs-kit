# fix-report 2026-12-23do 引擎/流程 P1+P2

全新上下文引擎审查：
1. 空 findings 中央补 UNSUPPORTED（auto/复扫/补轮/
   分诊不再假 PASS）。
2. RELOAD 契约：Windows 已停服务 no-op 不拉起；
   POSIX 查询失败（超时/exec）返回 -1 不当未运行。
8. facts 释放同处 eng_probe_refresh，装包后平台
   事实不过期。
9. POSIX fill_diag 拷 truncated，服务查询截断 -1。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
