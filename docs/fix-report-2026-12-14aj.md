# deep32 修复报告（2026-12-14）

背景：deep31 Mint 21 真机自动 85/100，手动补 5 项后
100/100、27/27、0 罚分。双全新审查 A（防锁死误判根因）+
B（updates/collector/Win11 就绪）。铁律不变：fix 绝不
重启/关机/切显示管理器；scenario 覆盖 baked、绝不并集；
grub/bootloader 只查不改；分层按配置修复。

## P0 防锁死误判（真机 5 项手动补的根因）

- 根因：`pam_lockout` fix 先行把 common-auth 重写为工具
  canonical faillock 布局（preauth / unix success=1 跳
  authfail / sufficient faillock authsucc / pam_deny /
  pam_permit），而可用管理员判定 `pam_static_denied()` 只认
  pam_unix/pam_permit sufficient 为成功终止行，把 authsucc
  后的 pam_deny 误判为全员可达拒绝。四位声明管理员与
  autologin 路径全部被判不可用，users 删基线外用户、
  admins 摘基线外管理员、root_lock、empty_password、
  pam nullok、nopasswd、desktop_autologin 连环跳过；
  重跑 fix 布局已落盘、永久卡死。dry-run 不落盘时全部
  放行，证明谓词被同轮先行写入毒化。
- 修复：`pam_static_denied` 改为 libpam 成功路径模拟——
  模块成功/失败/忽略三值（unix/permit/faillock
  preauth·authsucc·account/rootok/listfile/succeed_if
  含 ingroup/time/access/中性模块），required/requisite/
  sufficient/optional 与 bracket done/end/ok/bad/die/
  ignore/reset/跳行完整求值；跳过/终止之后的
  deny/listfile/succeed_if/time 不可达不否决；
  `success=ok` 不再当终止行（反向假阳性同修）；
  listfile 支持 item=group 与 onerr；sshd 专属拒绝不
  否决本地管理员；common-account 纳入清单。
- 回归：新增 `tests/selftest_fix20261214aj_a.c` 布局矩阵
  15 例（Mint 原始/canonical faillock/AK success=end/
  deny 在前/success=ok/跳行 listfile/终止后 listfile/
  listfile 真拒/succeed_if ingroup/succeed_if 真拒/
  sshd 专属/common-account 标准与裸 deny/required
  失败后 sufficient/default=bad）。

## updates 耗时

- 下载/安装分片：`full-upgrade --download-only` 独立
  预算（超时被杀只留 partial 缓存、重跑续下、零 dpkg
  风险）→ 本地安装步 1800s，不再单步超时杀在 dpkg
  配置中途。两步都走 apt 执行期守卫，DM/boot hold
  口径不变。默认不跳过 firmware 大包（跳过不省分、
  级联不可控）。
- 网络步加 Pipeline-Depth=5/Retries=3/http Timeout=30，
  不碰校验开关。

## collector / Win11 就绪

- manifest 核对提前到启动组装检查，三态分开文案
  （缺失明说不是让你输入哈希、补 manifest-mint.json
  或确认后输 fix-hash；不一致打印期望/实际 sha 前缀
  与 artifact 字段串台；不可解析不要手工改哈希）；
  组装清单补 manifest；确认屏/summary 写明状态。
- README+ps1 头部加 Win11 scenario 示例；基线 diff
  明示只核 authorized_users/admins/required_services/
  prohibited_items 四键；ps1 Capture 加 [x/总数]、
  累计用时与约 30s 心跳。
- CURRENT_STATUS 更新到 deep31 口径。

## 残余

- Mint 须真机复测验证 5 项自动执行（本轮只到回归
  矩阵）；Win11/Server 无可运行产物，ps1 未真机，
  明天 Win11 代 Server 只验诊断面；collector 预组
  文件夹与 collector 入仓未做。
