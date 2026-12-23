# fix-report 2026-12-23cn later drop-in 注释

审查 P2-6：99-zzz 输给字典序更靠后坏 drop-in 永不收敛。
journald/coredump/limits.d 写 99-zzz 后统一
ccs_comment_later_dropins 注释靠后坏键；limits 补 root 行。
make gcc 0 警告。
