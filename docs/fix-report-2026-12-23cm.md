# fix-report 2026-12-23cm pwquality drop-in 有效值

审查 P1-4：credit/maxrepeat/difok 等只查主文件，
drop-in 弱化假 PASS 且 fix 不收敛。scan/fix 判定改
pwquality_conf_long 有效值，fix 注释 drop-in 同键。
login.defs UMASK 改末值胜。make gcc 0 警告。
