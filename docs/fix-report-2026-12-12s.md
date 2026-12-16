# ccs-kit v3 deep15 修复报告（2026-12-12）

审查报告 P0×6、P1×16、P2×12 全部处理：能安全自动修的补 fix（幂等、备份硬门、防误伤、防锁死），Server 无真机下不确定伤 AD/DC 的降级 audit-only 并在 CIS 对照表标注理由与恢复前置；手动项（授权用户/关键服务/取证）走 scenario+人工，不硬编码。

## P0
- Server 域面保守降级：域策略/特权组/域用户确认门出厂全关、fix 恒 audit-only；windows-server 不再启用工作站 win_cis_baseline/win_audit_policy/user_rights（79→76 项）；通用 Windows 密码/锁定在 DC/Server 画像下守卫 MANUAL，危险服务 Server 画像 audit-only。
- 可用管理员不变量 fail-closed 重写：shadow/passwd/group 不可读判无路径；候选须口令可用、lastchg≠0、未 expire/inactive 锁死、shell 可登录、未被 access.conf deny、sudoers 实际授权；autologin 只认显示管理器启用时的生效配置。
- 批量最终状态模拟：admins 摘组、uid0 删除、users 删除、空口令锁定（两处+pam_unix）整批模拟，unsafe 整批跳过。
- 分动作门：[core] destructive 为总闸，否则须类确认（confirm_<cls>_fix / cp_<cls> EV）；旧 cp_destructive/cp_backdoor 只覆盖 persistence/quarantine。cp-debian/cp-mint 逐类 EV 显式声明。

## P1
- 注册表键/类型修正（ScRemoveOption Winlogon REG_SZ、Kerberos/LDAP/WinRM 路径、EnableCertPaddingCheck REG_SZ、MinEncryptionLevel 不降级）；同键重复行合并。
- 备份硬门：注册表 export（唯一目录、失败/缺失/空/非 .reg 头 throw、缺失键 marker）、auditpol backup（唯一名、校验非空）；auditpol 读不到不盲写。
- LDAP 拆分门控/非门控、枚举值域校验、DC 身份未知 WARN；特权组/域用户收集失败 WARN 不假 PASS。
- 防火墙保出站：Server/通用 Windows 逐 profile 只启用+入站 Block；UFW 出站/转发仅显式配置才写。
- 用户权利包含语义、动态持有者、secedit 缺失行 WARN、内置组名归一 SID。
- 画像矛盾拒绝：cp-server2022 在 Client、build 不符、Mint/Debian 互串拒绝；跨 OS 显式画像警告；环境变量绕过醒目横幅。LMDE 以 os-release ID=linuxmint 为单一 oracle 归 Mint。
- 密码老化：不重置 last-change（不取消强制改密），仅 reset_last_change 明确同意才重置；超龄收紧 max 跳过 MANUAL；min 只收紧不放宽。
- pwquality.conf.d drop-in 按名序覆盖；faillock 只重置已证明操作用户（带自定义 dir、required 步），even_deny_root 仅排除 root 后仍有可用管理员才自动加。
- chmod 只清过宽位（cur & max）全扫：cis_file_access、cron、ssh host key、sudoers.d、permissions。
- services_deny：apache2/vsftpd 移出通用 Debian 固定清单，改 cp-debian EV deny_services_extra；服务别名归一（ftp/apache/dns/dhcp 等）；purge 依赖模拟（连带 required/关键包跳过 purge）；未安装不 mask。关键服务保护保留：Debian Postfix/GDM/Chromium、Mint Apache/LightDM/Chromium、Server AD/DC，绝不删 SYSVOL/NETLOGON。
- auditd 只补缺失/不合规不降级、严格数值、阈值关系、独立 drop-in 保留本地规则、augenrules required；规则文件改名 50-ccs-audit.rules。
- 遍历截断/深度/权限跳过 WARN 不 PASS；SUID 范围扩到 home/opt/srv/usr/lib/var 等；epoch 缓存键含代际，dpkg 多架构归一与查询失败标记。
- FreeBSD：PAM 全文件枚举、syslog 标志 token 判定、sockstat IPv4+IPv6、fstab 重复挂载点与选项 token、sudoers.d 同扫。

## P2
- 计数属实：Server 启用 76 项注释同步；CIS 对照表五表头部计数按表内状态列复核一致。
- 审计三表去重：win_server_audit_advanced 只管 PS 转录，子类别唯一面 win_server_cis_audit_full（Sensitive Privilege Use 成功 only）。
- SYSVOL 只读完整性：共享 ACL + Policies 结构核查，异常 MANUAL，绝不自动改 ACL。
- mount_options 重复 fstab WARN/MANUAL、当前挂载面核对、明示重挂/重启生效。
- CIS 对照表五态语义（自动修/条件自动修/audit-only/MANUAL/不适用）写入五表头部；Mint 表 dirs_sticky 改实际 id world_writable_dirs_sticky；Server/Win11 表标注 deep15 降级与恢复前置。

## 回归
新增 tests/selftest_fix20261212s.c（53 个 CHECK：分动作门、管理员不变量、Server source-lock、chmod 交集、pwquality drop-in、mount 重复、auditd 不降级、服务别名、CIS 文档、BSD），并更新既有断言（Server 启用集、services_deny EV 化、密码老化新语义、audit 规则改名、baked 同步）。

## 残余
- Server/Windows 无真机验证（本地 MinGW 路线关闭）：域面 audit-only 恢复前置为真机验证可用域管理员不变量；注册表/auditpol/secedit 语义为代码级实现，待 CI windows job 与真机验收。
- 本地化 auditpol 子类别名无稳定标识，未找到时 WARN 不猜。
- DNS/DHCP scavenging/授权、禁止软件 per-user/AppX 等保持 MANUAL（误删/误伤风险），对照表已标注。

## 外部审查逐条回应（docs/external-review-2026-12-12.md）
- P0-1 Windows 无产物：记录，manifest/README/CURRENT_STATUS 标注 posix-only/not-windows-runnable，路线归用户。
- P0-2 0 FAIL 不可复现：承认环境相关；CURRENT_STATUS 明示；hermetic 修复（fake-root 下宿主身份不参与画像矛盾判定）消除 cp-mint 级联失败类；aarch64 本机无法复现，残余标注。
- P1-1 strstr UB：4 处全扫改 null-safe，-Werror 单文件验证通过。
- P1-2 hermetic：同上；root-only 断言既有 SKIP 口径保留，ci-status 环境要求节已记录。
- P1-3 高风险信号：cp-mint 簇定性为宿主耦合（已修）；userdel/unattended/users/sshd/root-keys 本机 x86_64 全绿无法复现，定性为环境耦合待 aarch64 复核，不认领已验收。
- P1-4 生产含 selftest：新增 make production（ccs-audit-prod，无 tests、selftest 返回 2），已构建+smoke；默认 artifact 仍含 selftest（门禁依赖），切换打包归主协调员。
- P1-5 哈希覆盖：manifest 新增 full_build_input_sha256（src/configs/tests/tools/.github/Makefile/Containerfile）。
- P1-6 cosmocc 自测哈希：无联网新 toolchain，残余如实标注于 CURRENT_STATUS/VERSION。
- P1-7 CI 口径：ci-status 追加 2026-12-12 同步节（已跑过未跑通）。
- P2：rm_rf 深度上限 64；scan JSON schema 文档 docs/scan-json-schema.md；docs/CURRENT_STATUS.md 权威页；path_components 竞态残余记录（dirfd 化未做，风险低）。
- 附带：cli-smoke 空 NDJSON 时间预算 0.001 在 sanitizer 下超时误报，改 5s（生产超时语义不变）。
