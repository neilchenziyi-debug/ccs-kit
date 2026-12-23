# fix-report 2026-12-23cq timesync fix 对齐 + ssh.socket 主 unit

fix_time_synchronization 认 chrony sources/conf.d 与
timesyncd.conf.d 有效 NTP，不再误装 chrony 删 timesyncd。
ssh.socket/sshd.socket 主 unit 与 drop-in 全读。
auditd.conf/useradd 改末值胜。make gcc 0 警告。
