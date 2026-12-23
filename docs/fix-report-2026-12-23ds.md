# fix-report 2026-12-23ds Server/Win P1

全新上下文 Server 审查：
1. SNMP 社区串解析截断 |RIGHTS= 后缀，public/private
   真检出（旧永不相等假 PASS）。
3. CIS rights 只有裸名/BUILTIN/NT AUTHORITY 映射
   内置 SID，外域同名组不冒充。
4. IFEO 裸名调试器不豁免；白名单全路径条目只全路径
   匹配，裸名条目才 basename。
6. Defender MAPS Basic→Advanced 期望 fix 写值；
   BlockAtFirstSeen/ScriptScanning 未知维写安全值。
7. BitLocker 豁免卷已加密 PASS。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
