# fix-report 2026-12-23dp dry-run/回滚/分诊退出码

引擎审查 P2/P3：
6. dry-run partial 原因入 remain 并计 partial，退出
   码与真跑同口径（fix/auto 两循环）。
7. 回滚未完全成功中止本轮剩余修复（未知中间态），
   不再叠加后续项。
12. 分诊场景验证按严重度返回（FAIL/UNSUP=2，
    WARN/MANUAL=3）并与 fix_rc 取更严重者。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
