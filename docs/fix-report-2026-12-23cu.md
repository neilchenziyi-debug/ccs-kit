# fix-report 2026-12-23cu sudoers/fstab/TMOUT 顺序语义

sudoers use_pty/logfile 解析 =false/空值。
fstab 挂载选项末值胜（exec/suid/dev 反覆盖）。
TMOUT fix 写 zzz-ccs-timeout.sh 靠后。
make gcc 0 警告。
