# deep13 真机覆盖修复报告（2026-12-12q）

真机基线：Debian 47/100（11/26），Mint 61/100（15/27），均 0 罚分。对照 AK 逐项补覆盖。

## Debian 缺 15 项（53 分）处置
- 删 athorne/pbaelish、jlannister 去 sudo、bselmy→queensguard：新增 `--scenario <file>`（只允许 [scenario] 段），scenario 声明与 expected_* 并集口径；可信声明即意图，不再被 destructive=false 钉死；防锁死（操作用户不在清单拒批、管理员全不存在拒摘、本人永不动）；无声明不盲删，scan WARN+模板 TIP。
- rbaratheon 弱密码：weak_password_users 逐人 MANUAL 清单，fix 不自动写口令。
- nullok：cp 画像先 usermod -L 锁空密码账户再剥 pam.d+pam-configs 的 nullok，同 txn 回滚；FIX_ORDER 依赖序修正。
- UFW/自动更新/更新：已装包跳过装包排队（失败回滚根因）、UFW 先放行关键端口再 enable、20auto-upgrades 写入、软件源修复排到 updates 之前、apt 长预算（update 900s/install·purge 1800s/full-upgrade 3600s，旧 60s 上限中途杀）。
- MP3/aisleriot/wireshark：cp EV 门（cp_purge）绕 destructive 钉值，media quarantine cp 可达，required 软件/服务豁免防误删 Chromium。
- netcat 后门：persistence_cron cp-core 档、cron 行物理删除、nc.traditional 隔离、pkill。

## Mint 缺 12 项处置
jonas/wells/marketing 同 A 片 scenario 路径；vsftpd 更新（Mint 源补齐）、OGG/pyrdp/doona/xprobe（cp_purge，wireshark 豁免保持）、zod 后门（标记表补检+cron 删行+/usr/share/zod 隔离）、FTP 匿名（vsftpd.conf 去重重写保证末行生效，不停 vsftpd、不删 /srv/ftp）、nullok 同 C 片；EV 口径补 remember=5/max_days=90/ASLR=2。

## 中午手动清单（工具不自动）
1. 对照 ReadMe 写 scenario 文件（authorized_users/admins/required_group_members/weak_password_users），fix 带 --scenario。
2. 弱密码用户 sudo passwd 改强口令（≥12），改完移除声明。
3. 取证题先答；关键服务勿停；CCS Client 勿停；autologin 密码勿改；时区勿改。
4. RISK_HIGH 项 TTY 逐项确认或 --yes。

## 门禁
gcc 0 警告；全量 selftest 0 FAIL（12657 PASS 行，SKIP 13）；win32 桩头 131/131（非 MinGW/真机）；新增回归断言 A78+B80+C51。
残余：真机未复测（scenario 全流程、nullok 锁后 scorer 认否、quarantine 副本全盘搜命中风险、full-upgrade 超时）；Windows 二进制待 CI 推送；Server 2022 无产物、路线待用户决定。
