# fix-report 2026-12-23dy UFW 默认策略/journald 低层 drop-in

7. UFW inactive 无 Default 行时 enable 前无条件排
   default deny incoming/routed。
8. journald/coredump 后序坏 drop-in 注释扩 /usr/lib
   与 /lib 层。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
