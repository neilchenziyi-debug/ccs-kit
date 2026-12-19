# Win11 89/100 残余 3 项修复（2026-12-18bs）

真机 89/100 剩 3 项定位确认后同类全扫修复。新 exe 无需
`--exclude win_account_password_state` 即可安全跑 fix。

## 1. LimitBlankPasswordUse=0 未修

根因：`win_account_password_state` fix 把 LimitBlankPasswordUse
写在账户枚举之后，枚举失败/DC 早退都挡住它；真机为防 chowe
强制改密整项 `--exclude`，这一分连带丢掉。

修复（checks_win_a.c）：

- LimitBlankPasswordUse=1 恒修且最先排队，与账户枚举成败、
  DC 身份无关；枚举失败时已排队的注册表写照常提交并报 partial。
- 强制下次登录改密（PasswordExpired）改显式开门、默认关：
  EV `win_account_password_state.force_expire_aged=1` 或
  `[windows.password] force_expire_aged=true`。CP 镜像账户密码
  年龄普遍数百天（真机 473 天），全员强制改密不得分（年龄面
  非计分项，89 分残余只有 LimitBlank），却让每个授权账户下次
  登录被迫改密。scan 超期/未设置默认 WARN+MANUAL 路径，开门
  才 FAIL+fix。cp-win11/cp-server2022 画像 EV 显式写 0。
- operator 豁免补全：旧口径只豁免超期，passwordreq:yes 与
  PasswordNeverExpires 仍会改 operator；现 scan/fix 密码面
  全豁免（只 INFO）。

## 2/3. user_rights 特权持有者 MANUAL 双门

wyatt 持 SeSecurityPrivilege、darius 持
SeTakeOwnershipPrivilege，旧口径移除须 revoke_rights+destructive
双开，baked destructive=false 下永远 MANUAL。

修复（checks_win_e.c + 画像 EV）：

- cp-win11 画像 EV `user_rights.auto_revoke_nonadmin=1` 开门：
  基线外持有者中只自动收回「已解析为本地普通用户」者
  （secedit 导出→备份→改写保留清单→configure，备份路径进
  manifest，与旧双门路径同一脚本）。
- 分类器 `win_e_holder_auto_revocable` fail-closed：管理员
  （Administrators 含嵌套组时无法证明非管理员，全员不摘）、
  组、服务账户（Win32_Service StartName）、SYSTEM/虚拟/内置
  SID（RID 500–504）、域账户（本地用户表无此 SID）、
  operator、未知主体一律不自动摘，仍 MANUAL/双门。
  scenario `exempt_holders`/`expected_holders` 先行放行保留。
- 上下文采集（Administrators 成员/本地用户/本地组/服务登录
  账户）任一关键面失败即不自动摘。
- 同类 bug 顺带修：旧口径 Deny Guests 追加路径会经
  win_e_filter_holders 顺带摘掉全部违规者（绕过双门）；现逐
  持有者判定，Deny 追加不摘不可摘者。
- scan 同步分类：可自动收回判 FAIL（fix 将收回），其余 MANUAL。

## 同类全扫

- Server 口径 `win_server_cis_user_rights`（checks_server.c）：
  cp-server2022 画像 EV
  `win_server_cis_user_rights.auto_revoke_nonadmin=1`，非 Deny
  行基线外本地普通用户持有者自动收回，同一分类器；Deny 行
  只追加 Guests 不移除；DC 仍 GPO MANUAL；exempt 保留。
- 全部 10 项审计特权（SeDebug/SeTakeOwnership/SeLoadDriver/
  SeRestore/SeBackup/SeTcb/SeCreateToken/SeSecurity/
  SeSystemEnvironment/SeImpersonate）与 CIS 2.2 非 Deny 行
  同一路径，无逐特权特例。
- PasswordExpired/passwordreq 全树仅 win_account_password_state
  一处（域用户面只报告 MANUAL，不写）。

## 门禁

- gcc -Werror 变更 TU 全过（中途抓到 force_expire 未用变量，
  即强制改密门未接上的真 bug，已修）。
- make gcc rc=0；selftest 见 CURRENT_STATUS 当轮条目；
  ci-list-checks 过。
- 分类器自检新增 17 条（wyatt/darius 型、管理员/服务/域/
  operator/内置/嵌套组/组名碰撞）。

## 残余

- 真机未复测：新 exe 跑 fix 后应收 LimitBlank + 两特权共 3 分
  至 92（其余残余不在本轮定位内）；Administrators 含嵌套组
  或组员枚举失败时特权面 fail-closed 仍 MANUAL，scan 会明示。
- Server CIS rights 自动收回未真机验证（成员服务器口径；
  DC 仍 MANUAL）。
