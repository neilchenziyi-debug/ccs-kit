# fix-report 2026-12-19bx：stale 缓存 epoch 化 + Server P0 三项 + 同项去重

## 1. stale 缓存：提交纪元（epoch）

根因：fix 只排队、txn_commit 在同进程执行、随后同进程复扫，但三处采集缓存整进程有效，复扫读提交前的值：

- `secedit_pw_snapshot`（checks.c）：PasswordComplexity/ClearTextPassword 快照 `done` 后永不重采，fix 写好后复扫仍报旧值假 FAIL。
- holder ctx（checks_win_e.c）：管理员/用户/组/服务登录面缓存 + 失败缓存整进程有效；前项 commit 摘组/禁用账户后，后项分类仍用旧面；采集失败一次整进程不再重试。
- reg 缺失探针（checks_win_a.c `win_reg_query_classify_key`）：缓存「键缺失」结论，fix 提交建键/写值后复扫仍判缺失假 FAIL（旧注释称「只缓存 -1 故不 stale」不成立，缺失本身即会 stale）。

修复：`txn_commit_epoch()`（core/txn.h/.c）——每次非 dry-run `txn_commit`（含失败/回滚/中断：状态可能已变）与非 dry-run `txn_undo` 后递增；dry-run 不递增。三处缓存以纪元为键，纪元变化即失效重采（holder ctx 连失败缓存与诊断一并清），同一纪元内仍只采一次，保留 bw 的省采集收益。

同类评估（不改，有据）：facts 缓存已在三处 commit 后 `facts_cached_release()`；win_token_user 为进程令牌身份、不可变；win_server_host_is_dc 的 ProductType 变更须提升+重启且未知不缓存；Linux sudoers visudo 缓存以文件指纹为键。客户端 user_rights Deny 基线为 Guests-only（deep16 设计），与 Server CIS 表含 113/114 不同，未擅自扩客户端基线。

## 2. Server P0

- **RelaxMinimumPasswordLengthLimits 方向统一 =1**：CIS 1.1.6 为 Enabled（=1，允许最小长度 >14），checks_server.c 行目标 1 正确；checks.c 旧口径 scan 要求 0、fix 主动写 0，与 Server 互相矛盾且把客户端写成非 CIS 值。checks.c scan/fix 改 =1，文案同步。全树 grep 无 `=0` 残留。
- **cis_secedit_fix 返回码假成功**：旧契约不可读返回 0、DC/临时目录 MANUAL 返回 2、!need 时 manual_bad（AllowAdministratorLockout 未达标）仍返回 0，而调用方只认 `<0` 为 manual_left——无其他排队时整项假成功。改与 cis_fix_rows 一致：1=已排队、0=全达标且无 MANUAL 剩余、-1=有 MANUAL 剩余且未排队。排队+MANUAL 并存仍返回 1 并带 partial skip reason（主流程计 partial）。
- **Deny 行补 113/114 append**：CIS_RIGHT_ROWS 中 MS DenyNetwork 要求 Guests+114、MS DenyRemoteInteractive 要求 Guests+113，但 scan 只查 Guests 缺失（有 546 缺 113/114 时落 MANUAL）、fix 只在缺 546 时排队、追加脚本硬编码只追加 `*S-1-5-32-546`。新增 `deny_missing_sids()` 计算全部缺失 SID（SID 形与名字形持有者都认）；scan 缺任一必需 SID 即 FAIL 并点名缺失集；fix 任一缺失即排队；PS 追加脚本遍历 `$want[$n]` 逐个追加缺失 SID（不移除任何持有者）。顺带补 S-1-5-113/114 的 SID 注释名与名字→SID 归一（114 长名此前未映射）。

## 3. 同项去重

- **guest_admin RID 重复**：fix 中 501/500 各调两次 `win_rid_account`（else-if 重求值，两次 PowerShell 且判定与排队间有竞态窗）。改为每 RID 探一次存变量。
- **group fix SID 循环外**：`fix_win_group_membership` 在每组循环内重复采当前操作者 SID（最多 9 次 PowerShell），提到循环外采一次。
- **required_services 重复 qc/query**：scan 原跑 IS_ENABLED(qc)+IS_ACTIVE(query)+start_type(qc)+installed(query) 共 4 次，fix 同样重复。合并为 `win_a_svc_probe_of`：一次 qc（en/st）+ 一次 query（ac/installed），语义逐项保留（1060 缺失 en=1/ac=1、截断/其他失败 -1、st 0..3 en=0、st 4 en=1、STATE 4/1、pending -1、installed 以 query rc 为准）。

## 门禁

渲染占内存，未跑全量 make/selftest（CI 为重门禁）：变更 5 个生产 TU + 2 个自检 TU 逐个 `gcc -fsyntax-only -Wall -Wextra -Wpedantic -Werror` 全过；grep 回归（Relax=0 残留、Deny 546-only 判定、RID 调用数、cur_sid 采集点、epoch 调用点）全清；`git diff --check` 过。新增源码级回归断言：tests/selftest_win11_e.c（holder epoch）、tests/selftest_fix20261213t.c（Deny/secedit rc/Relax/epoch/svc probe）。

残余：CI 全量（linux/windows selftest）与真机（Server Deny 113/114 追加、Relax=1、提交后复扫）待验。
