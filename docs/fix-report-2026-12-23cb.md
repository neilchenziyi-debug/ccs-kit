# fix-report 2026-12-23cb：Server exempt 双槽 + revoke 标注对齐

全新审查坐实两项：
- exempt 键位错位：Server 画像启用 win_server_cis_user_rights，
  豁免只读 user_rights 名下 EV，schema/画像无 server 槽位。
  修复：schema 注册 server exempt_holders、画像/baked 补空槽位、
  win_e_holder_exempt 双槽读取——仅 user_rights 面未声明且无
  EV（NULL）时读 server EV，scenario 显式空声明（""）不回落，
  铁律面单判一次。expected_holders 逐权限面 Server 不接
  （CIS 允许集为表驱动），不留假槽位。
- revoke 双门空门：标注宣称 server revoke+destructive 部分
  门控，代码从不读双门。fail-closed 对齐：移除 fix_tier
  server revoke 标注行、画像注释明示摘权只有
  auto_revoke_nonadmin 一条路、管理员/组/服务恒 MANUAL；
  实现双门全摘待 Server 真机。
门禁：make gcc 0 警告、串行 selftest FAIL 0/SKIP 20。
