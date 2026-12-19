# fix-report-2026-12-19bu Win11 92pts 残余与速度

真机：新 exe fix 后 89→92（LimitBlankPasswordUse 修好 +3），
剩 darius/SeTakeOwnershipPrivilege、wyatt/SeSecurityPrivilege
两项特权（8 分）仍 MANUAL。fix4.txt 尾部汇总完整，进程实际
已结束；提示符久不回含 PowerShell Select 模式暂停与输出重定向
不可见。整轮约 5 分钟，慢因每检查项单独起 PowerShell 且
scan/fix/复扫重复采集。

修复：
- schema EV 注册表补 auto_revoke_nonadmin（user_rights /
  win_server_cis_user_rights）与 force_expire_aged，消未知键警告。
- holder ctx：ADMIN 面 SID 形失败按名重试、嵌套组展开一层；
  SVC 面只采非系统登录账户去重，防全量服务枚举截断/超时拖垮
  ctx；SVC 失败标记未知 fail-closed；ctx 进程内缓存，
  scan/fix/复扫共用，省重复 PowerShell 采集。
- scan 诊断 finding 区分 auto_gate 未开 / ctx 采集失败原因。
- scenario 兜底：ctx 失败或分类拒绝时，持有者为 scenario
  authorized_users 内、非 admins、非 operator 的裸名用户仍
  自动收回（win11 + server 同扫）；SID 形/域前缀不走兜底。
