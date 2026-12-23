# fix-report 2026-12-23dq 中断/deadline

引擎审查 P2：
3. fix/auto 中断 handler 提前到初扫前安装（子进程
   不再成孤儿）；补轮每项开头查中断。
5. 补轮保活解除 txn deadline（装包不再被整轮
   deadline 拒绝，与保活承诺一致）。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
