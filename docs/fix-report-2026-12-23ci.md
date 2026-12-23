# fix-report 2026-12-23ci rsyslog.d imtcp/imudp

审查 P2-4 部分：imtcp/imudp 只查主文件，rsyslog.d
drop-in 漏检。scan 增扫 rsyslog.d，fix 注释含模块的
drop-in 文件。$FileCreateMode 顺序语义待续。
make gcc 0 警告；此前 selftest FAIL 0 SKIP 20。
