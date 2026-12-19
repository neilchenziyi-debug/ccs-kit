# CI run #35 余 3 红修复（2026-12-18bt）

run #35（head f50f013 = cb138c4 内容）windows/windows-sanitizers/macos
已绿，余 linux/sanitizers/artifact 三红。三处真因互不相同，均非
windows 路径，未动 windows 代码。

## 1) linux selftest FAIL 1：test_faillock_tally:346

`ccs_usable_admin_path(NULL,0)==0` 期望 0 实得 1。夹具全在 vroot 内
（passwd/group/shadow/sudoers/common-auth/tally 均 vwfile），无宿主
管理员泄漏面：sanitizers 与 artifact（两遍 selftest）同断言均 PASS，
linux 独红属时序抖动。定位：`faillock_locked`（src/vendor/linux/
checks.c）新鲜判定 `fresh = unlock==0 || (age>=0 && age<unlock)`，
tally mtime 在未来（runner 时钟回拨/文件系统时间戳超前）时 age<0
判未锁——防锁死守卫 fail-open，高估可用管理员，产品 bug 而非测试
问题。修：`fresh = unlock==0 || age<unlock`，未来 mtime 按仍在
unlock 窗口内处理（fail-closed；代价至多保守跳过修复，不锁死）。
同类全扫 st_mtime 年龄判定：checks_m2 ClamAV 签名 age<0 已钳 0、
bsd stale 未来 mtime 判不陈旧、checks_mint now<mtime 返回 0，
均无 fail-open 面，不动。回归：test_faillock_tally 加未来 mtime
（set_mtime_age -3600）仍判锁定断言。

## 2) sanitizers CLI 冒烟 2 FAIL：--opt=value / 子目录显式 profile rc=3

日志无 ASan/UBSan 报错原文——不是 sanitizer 问题。真因：runner 非
root 读不了 /etc/shadow，root_lock 报 WARN「无法读取 /etc/shadow」，
scan 退出码口径（main.c cmd_scan）WARN/MANUAL→3；cli-smoke 期望
写死 Linux rc=0（本地 root 读 shadow 且 root 已锁定 PASS→0，故
本地恒过）。本地 nobody 复现：sev=WARN、rc=3 与 CI 一致。
修 tests/cli-smoke.sh：root_lock 两用例不断言写死 rc，改断言 JSON
含 root_lock 条目且 rc 与 sev 映射一致（FAIL→2、WARN/MANUAL→3、
其余→0；无 python3 时退回 rc∈{0,2,3}+条目 grep）。--opt=value
解析失败 rc=2 但 stdout 无 JSON，仍被条目断言抓住，不掩盖；
Windows 合成 FAIL→2、root 未锁定 FAIL→2、已锁定 PASS→0 全覆盖，
平台特判 ROOT_LOCK_RC 删除。同类：ci.yml sanitizers scan 端到端步
只接受 rc 0/2，WARN-only 宿主会 rc=3 误红，改接受 0/2/3。

## 3) artifact manifest 校验 FileNotFound

manifest['artifact']='ccs-audit-cp-debian.com' 是裸文件名，产物在
dist/ 下，校验步 open(art) 按仓库根找恒 FileNotFound。口径定为
manifest 只记 basename、校验步拼 dist/ 前缀（与 attestation
subject-path 的 dist/... 一致），加 basename 守卫防 manifest 写成
路径形态时越界读。另核实 cp-artifact-server 的 manifest 是独立
dist/manifest-server2022.json（Makefile CP_MANIFEST_SERVER），
不覆盖 dist/manifest.json（日志 artifact=ccs-audit-cp-server2022.com
是 server manifest 内容）；旧校验只验 debian 一份，server 产物
哈希/字段从未被 CI 验、attestation 也不含 server 产物——同类全扫
一并补：校验步循环两份 manifest，attestation subject-path 加
dist/ccs-audit-cp-server2022.com 与 dist/manifest-server2022.json。

## 门禁

- 干净树（git archive HEAD + 本轮 4 文件）CI CFLAGS -Werror 构建 rc=0。
- cli-smoke：root 48 ok rc=0；nobody（非 root、shadow 不可读）
  48 ok rc=0，两 root_lock 用例 rc=3 通过。
- selftest（干净树 root）：rc=0，FAIL 0，SKIP 60，SKIP-GROUP 0 组；
  test_faillock_tally 5 断言全 PASS（含未来 mtime 回归）。
- ASan/UBSan 构建 rc=0；cli-smoke root/nobody 均 48 ok rc=0，
  nobody 两 root_lock 用例 rc=3 通过，无 sanitizer 报错。
- manifest 校验片段本地假 dist 双 manifest 实跑 rc=0。
- CI 新 run 结果见 CURRENT_STATUS 本轮条目（推送后回填）。

## run #37（8316329）与 APE 未 baked 同类

推送后 run #37：macos/windows/windows-sanitizers/sanitizers 绿
（sanitizers 冒烟修复 CI 实证），linux 原生 selftest FAIL 0 +
cli-smoke 两 root_lock 用例 rc=3 ok（faillock/冒烟修复 CI 实证），
但 APE selftest 步新红 10 FAIL——此前 linux 在原生 selftest 步
先死、APE 步从未跑到，属被遮蔽的既有红：test_p1_2_cwd_template /
test_p1_1_cwd_message_no_env_pointer / test_b5_cwd_threshold /
test_b5_show_config_threshold 断言只分 native/baked 两形态，
APE 未 baked（make cosmo 无 /zip）被误当 native。产品口径
profile.c 对 APE 直接移除 CWD 回退（模板只能来自 /zip/env/显式
config），恶意 CWD 整目录忽略：自动选择 (none)、显式 zz-evil
找不到、不 fail-closed——比 native 非 root 回落 generic 更严，
不是产品 bug。三测试文件补 APE 未 baked 分支按此断言
（trust/env/b5），native 与 -D__COSMOPOLITAN__ 语法检查均过；
APE 实跑待下一 run。

artifact job 双 manifest 校验 CI 实证通过，attestation 步新红：
`Failed to persist attestation: Resource not accessible by
integration`——job permissions 缺 attestations: write（只有
contents: read + id-token: write），补齐。run #37 终局：
macos/windows/windows-sanitizers/sanitizers 绿，linux（APE
10 FAIL）/artifact（attestation 权限）红，均已修待下一 run。

run #38（8590b09 = 33d1a7b）：六 job 全绿——linux（含 APE
selftest）、sanitizers、artifact（含双 manifest 校验与
attestation）、windows、windows-sanitizers、macos 均 success。
