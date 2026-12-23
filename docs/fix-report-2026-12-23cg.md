# fix-report 2026-12-23cg limits.d core 覆盖

审查 P3-1：limits.d/99-x.conf core unlimited 覆盖
limits.conf hard core 0 假 PASS。coredump_disabled
scan 增查 limits.d core unlimited/-1 FAIL；fix 写
limits.d/99-zzz-ccs-audit-core.conf * hard core 0
（字典序末值胜）。make gcc 0 警告。
