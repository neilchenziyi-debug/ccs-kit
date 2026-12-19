# fix-report-2026-12-19bv Win11 92pts fix5 残余

真机：新 exe（bf0e0be）fix5 后仍 92/100，wyatt/
SeSecurityPrivilege、darius/SeTakeOwnershipPrivilege 仍未摘，
Deny Guests 亦未追加。

诊断（fix5.txt user_rights 段）：
- holder ctx 采集失败 rc=-1 admin_ok=0 user_ok=0 svc_ok=0。
  根因：ctx PowerShell 脚本括号错位——嵌套组展开段多一个
  `}`，`'ADMIN_OK=1'}else{...}` 的 else 无主，整脚本解析
  失败，ctx 恒不可用（scenario 兜底使 scan 仍判可摘）。
- fix 面：scan 已判两持有者可自动收回，但 secedit 改写步
  未生效（Deny Guests 同步未追加证明整步未执行/失败）。
  改写脚本用 switch 子句无分隔拼接生成
  （`continue }'SeSecurityPrivilege' {...}default {...}`），
  真机 PowerShell 解析脆弱。

修复：
- ctx 脚本括号修正（`catch{}}}};` → `catch{}}};`），
  ADMIN_OK 回到外层 if 内。
- fix_user_rights 改写脚本改 server 已用的 hashtable 模式：
  $revoke 赋值逐条 ';' 分隔、Unicode 字节读写
  （ReadAllBytes/WriteAllText）、secedit.exe /quiet、
  备份先导出校验后改写、Deny Guests 同一遍追加。
- 回归：源码锁禁 switch 生成、锁 ctx 正确嵌套、
  锁导出备份→改写→configure 顺序。
