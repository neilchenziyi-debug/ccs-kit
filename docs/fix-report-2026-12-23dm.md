# fix-report 2026-12-23dm Linux P2 五项

8. kernel_modules：/etc/modules 注释 pattern 补 -/_
   变体；modprobe.d install 劫持行注释（除自有黑名单）。
9. user_password_age min 窗口抑制设 partial skip
   reason，不再静默返回 2。
10. fail2ban 真实优先级合并（jail.conf、jail.d conf、
    jail.local、jail.d local）；fix 写 zzz-ccs-audit
    .local；jail port 走 sshd Include 展开。
11. coredump v1 fix 条件含 ProcessSizeMax 不合规。
12. UMASK 末值、TMOUT 按 sourcing 顺序有效值（profile
    后 profile.d 字典序后胜）、PATH FAIL 设 partial
    skip reason。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
