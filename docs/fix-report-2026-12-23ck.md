# fix-report 2026-12-23ck rsyslog.d FileCreateMode 坏值

审查 P2-4：rsyslog.d $FileCreateMode 0666 假 PASS。
scan 增查 drop-in 有效值过宽 FAIL；fix 就地改坏
drop-in 为 0640。make gcc 0 警告。
