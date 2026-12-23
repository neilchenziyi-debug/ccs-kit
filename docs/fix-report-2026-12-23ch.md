# fix-report 2026-12-23ch systemd drop-in 有效值

审查 P2-1：journald/coredump 只读主文件，conf.d
drop-in 覆盖假 PASS。加 v2_dropin_kv/v2_effective_kv
（字典序末值胜、空值重置）；journald/coredump scan
判有效值，fix 另写 99-zzz drop-in 好值压过坏 drop-in。
system.conf/timesyncd drop-in 待续。make gcc 0 警告。
