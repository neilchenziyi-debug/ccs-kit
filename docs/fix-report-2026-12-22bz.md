# fix-report 2026-12-22bz：DC scan/fix 对齐

全新审查坐实：fix 侧 DC/身份未知不本地写 secedit
（GPO MANUAL），scan 侧却承诺 fix 自动收回/追加，
且白采 holder ctx。修复（fail-closed 方向）：
- scan_win_server_cis_rights：dc!=0 跳过 holder ctx
  采集，Deny 缺 SID 两面 F_FAIL 降 F_MANUAL 并写明
  GPO 路径；removable 因 ctx_ok=0 自然归零走 MANUAL。
- cis_security_special_scan：dc!=0 三值不达标降
  F_MANUAL（Default Domain Controllers Policy）。
- Win11 scan_user_rights 同型：dc!=0 跳过 ctx、Deny
  缺 Guests 降 MANUAL、加 DC 提示 WARN。
门禁：make gcc 0 警告、串行 selftest FAIL 0/SKIP 16。
残余：DC/成员均未真机验证；exempt 双槽、revoke 双门
标注、速度打点/补轮合并为后续轮次（优化到圣诞节）。
