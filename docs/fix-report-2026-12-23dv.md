# fix-report 2026-12-23dv 防火墙预定义规则/SYSVOL

Server 审查 P2/P3：
8. 必需端口覆盖认系统程序/服务限定预定义规则
   （dns.exe/lsass/W3SVC），采集 ServiceFilter；
   DC 默认规则齐全不再永远 MANUAL。
12. SYSVOL/NETLOGON 共享 ACL 两共享都须读到才 PASS。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
