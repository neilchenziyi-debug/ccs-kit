# deep51 修复报告（2026-12-16bc）

基线 bfc02f4（deep50）。双全新审查：A（P0×1、P1×8、P2×7）、B（P1×8、P2×9），共 33 项，全部处置（无误报裁定；有意偏差单列于末）。新增回归组 bc（tests/selftest_fix20261216bc_a.c，含合法配对放行与 collector redact_copy 执行型回归）。collector 版本 deep51-2026-12-16，collector/ 三文件与外部副本逐字节同步，ps1 保留 BOM。门禁数字见 docs/CURRENT_STATUS.md deep51 节（包大小/条目/哈希只在交付汇报，不入树内报告）。

## A 类
- A-P0-1 UsoClient：RestartDevice/ShutdownDevice 直连 argv 与 shell/PS 载荷全拦（.exe/大小写变体同判），StartScan/StartInteractiveScan 放行。
- A-P1-1 DM/会话/服务管理器载体：dm-tool switch-to-greeter/switch-to-user/lock、gdmflexiserver、killall5、fuser -k、reset session/tscon/shadow 会话重定向拦；rc-service/sv/initctl/rcctl/svcadm/launchctl 对 DM/danger/critical 的变更动词拦、required 仅破坏动词（stop/disable/mask/kill/down 等）拦、普通 restart 放行。dm-tool list-seats、loginctl list-sessions、无 -k 的 fuser、裸 reset、quser/qwinsta 放行。shadow 仅数字会话号形态拦，/etc/group 的 shadow: 行是数据不误伤。
- A-P1-2 mask 链接与路径形态 unit：dm_bare_name 对带 unit/包后缀的路径按 basename 判定（suite 形态 gdm3/bookworm 保持首段判定，./gdm3_*.deb 仍拦）；ln /dev/null mask 仅允许 systemd system/user 目录且目标非 DM/danger/required/critical/auth（ctrl-alt-del 与 telnet mask 为生产例外）；systemctl enable/link/stop/mask/start 路径形态 DM/danger 拦；mv 到 .disabled 仅同级改名且源非 auth/DM/required/cron/sudoers/sshd/DM 配置。
- A-P1-3/B-P1-4 声明 admin/operator 防锁死：保护集=声明 admins ∪ operator_user（不含 root，passwd -l root 保持放行）。保护集 usermod -L/nologin/false shell/-e 过期/-p!、passwd -l/-e、chage -E 过期/-d 0/-I 0、usermod -G 替换摘组、gpasswd -d/deluser 摘 sudo 全拦；弱口令/未声明清理锁定形态保持生产放行。
- A-P1-4 bootloader：grubby/extlinux/syslinux/lilo/elilo/bootsect/bootrec/flash-kernel 变更与裸形态拦，kernel-install add 拦、inspect/list 放行；mokutil 变更选项拦、--sb-state 放行；sbctl sign 等拦、status 放行。grubby --default-kernel、grub-probe /、os-prober、bootctl status/list、bcdedit /enum、reagentc /info 放行。
- A-P1-5 网络/fs/sysrq：iptables/ip6tables/ebtables/arptables -F/-X/-Z/-D 与 INPUT ACCEPT 策略弱化拦（-L/-S/append 放行）；nft flush 与 delete table/chain/ruleset 拦（list/add/delete rule 放行）；ip link set down、addr/route/rule flush/del、ifdown、nmcli down/off/delete、mount remount,ro、umount 系统挂载点、swapoff、显示驱动 modprobe -r/rmmod、sysctl kernel.sysrq= 拦，查询与 modprobe 加载放行。
- A-P1-6/B-P2-1 脱敏名表（sh/ps1 同表）：core 补 hash；段尾 session/cookie/jwt/pw/sig/bearer/refresh/psk/ticket/salt/auth/pin/otp/mfa/totp；粘连复合 authkey/masterkey/encryptionkey/pincode/authcode/sessioncookie/sessionid/privatekey/apikey/accesstoken/refreshtoken/bearertoken。scenario 键（operator_user/authorized_users/admins/required_*/prohibited_*/weak_password_users）入排除表不误脱；keyboard/monkey/sessionName/MinimumPasswordAge/Thumbprint/密码策略行保持。
- A-P1-7 脱敏形态：Slack/Discord webhook 末段脱敏（普通 https 保留）；JSON 转义引号值完整脱敏；YAML block scalar 尾随注释形态入表。
- A-P1-8 包 ACL：ps1 在 bundle 目录内建 ACL 收紧的 staging 目录压缩、目标为 reparse point 先删、ACL 失败删 zip 并抛错不交付宽 ACL 包；sh partial/final tar 用 umask 077 且 tmp chmod 600 后再 mv。
- A-P2-1 cp 读源：cp 只判目标，sshd_config/passwd/shadow/grub.cfg 备份读源放行，写高风险/块设备目标拦。
- A-P2-2 安全形态：efibootmgr 裸/-v 查询放行、变更选项拦；grub-mkpasswd-pbkdf2 放行；shutdown --help/--version 与 /a、/? 放行（-h 是 hibernate 仍拦）；Restart-Computer/Stop-Computer -WhatIf 直连与载荷均放行。
- A-P2-3 ps1 混放扫描：深度 3、跳 reparse point、扫描错误计入 ManifestErrorCount 并记 COLLECT-ERROR、未知文件名截断前 20 并明示总数。
- A-P2-4 ps1 reparse：scenario/ReadMe 副本、manifest 候选、artifact 哈希前查 ReparsePoint，命中跳过并记错。
- A-P2-5 ps1 临时/env：secedit/GPO/gpresult 临时文件改放 ACL 收紧的报告目录，清理同时扫报告目录与旧 TEMP 孤儿，打包前再清理；SystemRoot/ProgramData/PUBLIC/APPDATA/主机名改注册表/Environment 派生，env COMPUTERNAME 不符在 summary 明示。
- A-P2-6 chmod 模式下限：passwd/group 须保留 0444 读位，shadow/gshadow/sudoers/sshd_config 须 owner 读，authorized_keys 须 owner rw；备份文件 passwd-/shadow- 可 0600 不误伤。
- A-P2-7 BitLocker/功能：Suspend-BitLocker 拦；Enable-WindowsOptionalFeature/Install/Add-WindowsFeature 与 dism enable-feature/add-package/add-capability 须带 NoRestart 字面（-NoRestart、/norestart、-Restart:$false、-Restart false 均认，载荷分词形态 -Restart: false 同认）；危险功能（TelnetClient 等）带 NoRestart 仍拦。

## B 类
- B-P1-1 数字 GID/长选项缩写/特权组：组位置未知数字 GID fail-closed，65534 放行，已知特权 GID 仅声明 admin 可入；长选项无歧义前缀按全名判定（--gro/--pass/--ui/--unl/--exp 等，歧义 fail-closed）；特权组补 libvirt/lpadmin/staff（中央门），scan 强力组补 libvirt/lpadmin。groupadd -g 仅声明组且 GID≥1000，groupmod 改 required 组 GID 与 groupdel required 组拦。
- B-P1-2 文件例外双条件：ln/mv/cp/install 例外须源与目标双条件（apache conf-enabled 须源含 conf-available/ 且目标非 auth，任意 /tmp 源拦）；-t/--target-directory 分离/粘连/簇尾/= 形态统一解析有效目标；install -m 与 chmod 符号模式判 setuid/setgid/world-write/auth 组写/shadow 其他访问，chmod a+w/+w/=s 拦，600/640 shadow、644 passwd、go-rwx、1777 /tmp 放行。
- B-P1-3 apt/dpkg/破坏面/python-pip：apt/apt-get/aptitude 拦 -c/--config-file、--allow-unauthenticated/--allow-insecure/--allow-downgrades/--force-yes、非白名单 -o（生产白名单=DPkg::Lock::Timeout、APT::Update::Error-Mode=any、Acquire pipeline/retry/timeout、Dpkg::Options::=--force-confdef/conold）、本地 .deb 操作数、purge/remove 受保护包（sudo/systemd/dbus/dpkg/apt/libc6/coreutils/util-linux/login/passwd/openssh-server/udev/init/systemd-sysv/base-files/bash/dash/e2fsprogs；telnet 等 deny 包 purge 放行）；dpkg 拦 --force*/--install/--remove/--purge/--unpack/--configure/--triggers-only 与 -i/-r/-P/-u 首字母形态（--verify/-S/-l/audit 查询放行）；python/python3/py -m pip/pip3/ensurepip 拦（-m http.server 放行）。rm 拦 auth/cron/sudoers/块设备、系统根与递归直子、/* 与 *（/tmp 递归放行）；块设备目标对 dd/tee/cp/mv/ln/install/truncate/shred/touch/unlink/rm/rsync 全拦。
- B-P1-5 chpasswd stdin：authorized_users/admins/operator_user 可信来源声明构成基线（baked/profile 值不构成基线、不阻断生产 generate-unique 弱口令重置）；root 行与空密码行一律拦；声明/weak/force 用户行放行，未声明拦；生产 generate-unique 显式重置模式下 known/空密码用户不须在 scenario 声明内（操作者显式选择，root/空密码行仍拦）；newusers UID0 仍拦。
- B-P1-6 masked-runtime 收敛：共用 ccs_queue_svc_ensure_enabled——en=3/4/未知排 unmask+unmask --runtime，en≠1 或 now 排 enable [--now]，static en=2 不假称收敛。接 apt-daily timers、安全工具、fail2ban、v2 enable（auditd/cron/rsyslog/chrony/timesyncd/aidecheck.timer/apparmor）。
- B-P1-7 collector 空格载体（sh/ps1 同表+residual）：echo/printf 管道 passwd --stdin/chpasswd、sshpass/docker login/mysql 族空格 -p、openssl passwd 位置参数、mkpasswd 带值选项、useradd/usermod/adduser -p/--password、chpasswd <<<、echo user:value 重定向。
- B-P1-8 fallback 混放扫描：第二 scenario 目录扫描仅顶层文件，期望成员豁免，整个 home 不再当组装目录；真组装目录首扫仍含子目录。
- B-P2-1 hash/ansible-vault：hash: 脱敏不再整份丢弃；ansible-vault 选项感知解析（--name/--vault-id/--vault-password-file/--encrypt-vault-id/--stdin-name 的 = 与分离值、--show-input）。
- B-P2-2 防火墙实际端口：配置端口 1–65535 校验；PostgreSQL 枚举 /etc/postgresql/<版本>/main/postgresql.conf；squid http_port 带地址形态、OpenVPN port 尾注释、MySQL/MariaDB 段感知（[client] port 不入表）解析修正；ss 解析全部进程出现（socket 激活 systemd 在前仍命中别名）；allow_ports 不再抑制未知 required 的 MANUAL 明示（旧 bb 测试期望同步更新）。
- B-P2-3 en=5 残余：ClamAV keepalive、required socket-only、Mint Apache 防火墙豁免均认 enabled-runtime。
- B-P2-4 回滚 runtime 层：V_SVC prev 捕获 is-enabled unitfile 态（0–5），回滚先持久逆操作再 runtime 复断言（prev=5 复 enable --runtime、prev=4 复 mask --runtime），复断言失败计 unreversed。
- B-P2-5 release.sh：CP_MANIFEST/CP_ARTIFACT 环境变量生效（命令行覆盖、空值 fail-closed），默认 artifact 为 dist/ccs-audit-cp-debian.com 不再快照全部 dist/*.com，manifest 与 artifact 分别验更新/存在。
- B-P2-6 Makefile stamp：显式规则对象同依赖 .ccs-cflags，stamp 含 LDFLAGS 且用 $(file) 写避免 shell 引号破裂；CFLAGS/LDFLAGS 变更全量重编。
- B-P2-7 显式空零基线：users 显式空时 required_group_members-only 用户 WARN 豁免、UID 1–999 可登录系统用户 FAIL、普通零基线 FAIL 且 fix 不批量删；group 双键显式空零基线 PASS；collector 显式空 authorized/admins/required_group_members/required_groups 豁免且成对门按 key-present 判、summary 明示零基线语义，required_services 空仍拒绝。
- B-P2-8 数值/TMOUT：parse_long_strict 查 ERANGE 溢出；TMOUT 引号值 '900'/"900" 认、未引号 900#x 不当注释严格失败、900 # comment 为 900。
- B-P2-9 Apache httpd/prohibited：scan/fix/防火墙统一豁免谓词——prohibited apache2 且 required 既无 apache2 也无 httpd 才豁免。

## 旧测试语义更新
- Install-WindowsFeature DNS / dism /Enable-Feature 无 NoRestart 现拦截（A-P2-7），带 NoRestart/-Restart:$false 放行。
- apt-get install -c 现拦截（-c 为 config-file 注入，B-P1-3）。
- 未知 required 服务在 allow_ports 已声明时仍 MANUAL（B-P2-2）。
- collector 版本锁 deep50→deep51（bc/bb 保留 absent 锁）。

## 有意偏差/口径说明
- update-initramfs -u / dracut -f 放行：可能是生产模块黑名单形态；kernel-install add（写 ESP 条目）拦。grub/bootloader 只查不改口径不变。
- staff 组中央门特权（可写 /usr/local）但不入 scan 强力组表，避免存量系统误报；libvirt/lpadmin 两处同入。
- chpasswd stdin 在完全无可信声明时仍放行（root/空密码行除外）：无基线无法证明越界，且不阻断生产弱口令流程。
- 脱敏对个别选项名过度脱敏（如 passwd --stdin 的选项词）可接受：值必脱敏，合法行配对保持。

## 残余/未验证
- Windows/Server 结论为静态分析：无可运行 Windows 产物（cp-win11/cp-server2022 .com 为 POSIX-only APE），Server 无真机；ps1 未在 Windows 真机运行，结论来自源码与 sh 同表执行回归。
- systemd runtime en=4/5 与回滚 runtime 复断言基于源码状态机，未真机实测；systemctl 路径形态 unit 的真机接受度未验（门判定不依赖）。
- Mint/Debian 修复后未真机复测；ps1 deep42 收集 zip 未回传，回传后按 deep51 脱敏表复扫。
- 铁律保持：fix 不重启/关机/切显示管理器；scenario 覆盖 baked 不并集、显式空不回落；grub/bootloader 只查不改；分层按配置、画像不串台。
