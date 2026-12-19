# Win11 真机 fix 未执行根因修复（2026-12-18bq）

## 现象
CI run #33 artifact exe 在 Win11（64/100）跑
`fix --experimental-windows-fix --exclude win_autologin,... > fix.txt 2>&1`
后分数仍 64。fix.txt 653 行只有初扫 + 可修复项清单（50 项），
无任何修复执行/汇总行，尾部停在 scenario 声明注意行。

## 根因
交互选号流程：stdin 是控制台（is_tty 真）进交互分支，但清单与
选号提示（ui_prompt_selection）都打 stdout，被重定向进 fix.txt，
用户在终端看不见清单也看不见提示，进程静默等输入/回车取消，
一项都没修。chowe 未被强制改密、自动登录未关（根本没执行）。
排除项仍出现在候选清单属显示口径，执行层 M1 门禁本会跳过。

## 修复（同类全扫）
- ui.c：ui_prompt_selection / ui_confirm 提示改走 stderr。
- main.c：stdout 非 TTY 时选号清单+scenario 声明改走 stderr。
- win_autologin：DefaultUserName 与 scenario operator_user 一致
  时豁免（scan 不判 FAIL、fix 不动），CP 自动登录是场景要求。
- win_account_password_state：operator 豁免密码超期强制改密与
  取消永不过期（scan INFO、fix 跳过），LimitBlankPasswordUse 照修。

## 门禁
- make gcc 全量构建 rc=0（-Wall -Wextra -Wpedantic）。
- win32-syntax-check 通过。
- 串行 selftest 与 CI windows job 待验（推送后 CI 出新 exe）。

## 真机重跑口径
新 exe 用 --yes 免交互：
fix --yes --experimental-windows-fix --config configs\cp-win11-baked.conf --scenario scenario.txt
operator 豁免已内置，无需 --exclude。user_rights 的 wyatt/darius
摘权仍 MANUAL（revoke+destructive 双门），不在本轮自动面。
