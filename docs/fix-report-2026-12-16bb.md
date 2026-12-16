# deep50 修复报告（2026-12-16bb）

基线 4d13e21（deep49）。双全新审查：A（P0×0、P1×4、P2×5）、B（P0×1、P1×7、P2×7），共 24 项，全部处置（无误报裁定；有意偏差单列于末）。新增回归组 bb（tests/selftest_fix20261216bb_a.c）。collector 版本 deep50-2026-12-16，collector/ 三文件与外部副本逐字节同步，ps1 保留 BOM。门禁数字见 docs/CURRENT_STATUS.md deep50 节（包大小/条目/哈希只在交付汇报，不入树内报告）。

## B-P0-1 collector 脱敏崩溃
sh sqlplus/rman 两条 re.sub 替换串引用不存在的组导致脱敏函数必崩，改为引用实际捕获组，保留 @ 后缀；ps1 同表 $3 瑕疵一并修。bb 组含执行型回归：抽取 redact_copy 真跑混合样本，断言 rc=0、假值全脱敏、@ 保留、合法行（密码策略行、哈希行、无口令 URL）原样保留。手工真跑同口径复核通过。

## A 类（检查面）
- A-P1-1 Windows 账户基线 union：scenario 任一可信声明时 expected_* 不生效；保护集=authorized∪admins 裸名（限定名保护裸名但不入创建集），创建集独立；scan/fix 账户与 admins 四站点同口径；无 scenario 时保留 expected_* 优先与 EV 回落；双显式空返回空表零基线。
- A-P1-2/3 runtime 态：unitfile 新增状态 5=enabled-runtime/linked-runtime（masked-runtime=4、transient 保持 0）；services_deny 对 4/5 判坏并明示，fix 排 stop+disable+disable --runtime+mask / unmask --runtime 收敛持久态；required 非 socket 模型补 ENABLE（含 en=5 仅 runtime 判 FAIL 非持久）；strict 枚举补 enabled-runtime 并去重；DM validate/need 同口径。ssh/cups 已知 socket 模型不变。
- A-P1-4/A-P2-2 防火墙与监听别名：共用服务-进程别名表（named/bind9、mysqld/mysql、postgres/postgresql、dhcpd、slapd、snmpd、redis、samba、rpcbind、exim、openvpn、rsync、chronyd、memcached、proftpd、xrdp 等）；关键端口补配置实际端口（nginx listen、mysql/mariadb、postgresql、squid、redis、openvpn）与 ss 实测按别名匹配 required；表外 required 且 allow_ports 为空时 scan MANUAL 明示填法、fix 给 skip reason 不阻断 UFW；listening_ports 同表，可疑优先明示，fix 给 MANUAL 理由。cupsd 未声明仍 WARN（既有口径，不入 deny 进程表）。
- A-P2-1 显式空零基线：authorized/admins 显式空 scan 零基线判定、fix MANUAL 不批量删/摘；authorized 空+admins 非空 WARN 明示；scenario_baseline 显式空计已声明 PASS；group_members 双键显式空 PASS。删除/摘组安全门未放松；相关旧测试按新口径更新（真正未声明与显式空分开）。
- A-P2-3 Windows required_services：未安装 FAIL+MANUAL（sc query 探活）、Disabled FAIL、Manual WARN、Automatic+running PASS、Boot/System WARN、StartType 未知 WARN 不假报 Automatic；fix 未安装/未知给 skip reason。
- A-P2-4 EV 与 required 联动：apache/mta 硬化门=EV 或 required 声明，scan/fix 同口径，prohibited 让位保留；cp 未 required 时降 MANUAL 明示。sshd scope 保留 WARN 为有意范围（见末）。
- A-P2-5 数值严格解析：MaxAuthTries scan/fix 共用严格解析与范围判定，非法/0/负 scan FAIL 明示；同类 pwquality、INACTIVE、TMOUT 一并改严格。

## B 类（中央门与 collector）
- B-P1-1 Linux/BSD 账户中央门：useradd/adduser/usermod/userdel/deluser/passwd/chpasswd/chage/gpasswd/groupadd/groupmod/groupdel/newusers/pw/vipw/vigr/chsh/chfn 白名单判定——UID 指定、-o、非声明特权组、明文 -p、passwd -d/-u/--stdin、改可登录 shell、删除声明名、chage 永不过期等 fail-closed；生产形态放行（声明名创建、未声明名删除、锁定、nologin+锁密、声明 admin 入 sudo、声明组、passwd -l root、chage 正常值、pw 声明形态）。stdin chpasswd/newusers 逐行门：有声明时用户名须在 weak/authorized/admins 内，newusers UID0 一律拦。无 scenario 时 linux/bsd expected_* 配置作回落声明。
- B-P1-2 New-LocalUser/New-ADUser：-NoPassword 全拦、-Password 空拦、首个位置参数按 Name 判、无 Name fail-closed。
- B-P1-3 高风险文件写：tee/cp/mv/install/dd/sed -i/ln/truncate/shred/touch/rm/unlink/chmod/chown/chgrp/setfacl/chattr/rsync 高风险目标门（auth/shadow/sudoers/ssh/cron/systemd 等），合法例外放行（mask 链接、apache conf-enabled、install -d 非 auth、mv 到 .disabled、chmod 收紧、chown root/shadow）；chmod 拦 setuid/setgid/world-write/auth 组写/shadow 其他读/符号 +w。payload 重定向高风险目标同判；PS Set/Add-Content/Out-File/Tee-Object/New/Copy/Move-Item 同门。
- B-P1-4 远程载体：ssh/slogin/telnet/ftp/tftp 一律拦（含直连 host 执行，旧测试期望同步更新），scp/sftp 远程目标拦，taskkill /s、reg 远程机、qwinsta /server、mstsc、setx /M 拦；CIM 远程参数与 New-CimSession 拦。
- B-P1-5 安装载体：pip/npm/yarn/pnpm/gem/cargo/conda/mamba/brew/port/vcpkg/conan/nuget/flatpak/snap 非查询动词拦，docker/podman 非查询拦，git 非只读子命令拦（config 带参拦），go install/get/run、dotnet install、aria2c/axel 拦；查询形态放行。
- B-P1-6 脱敏漏网（sh/ps1 同表）：core 键名补 pepper/csrf/xsrf/nonce/code_verifier/saml/kerberos/wpa_psk 等；空用户名 userinfo；ansible-vault encrypt_string 位置值、htpasswd 批量形态、echo/printf 管道 passwd --stdin/chpasswd；ConvertTo-SecureString 前移于通用 -Password；residual 作用域全局标志修正、URL 守卫防误报整文件丢弃、parity 分支补齐（auth/pin/otp/mfa/totp/hash/seed/mnemonic/laps/community、net use/schtasks/gpresult/curl 凭据参数、shadow 哈希、新载体）。
- B-P1-7/B-P2-3 防火墙规则：outbound Allow 且 remote Any 且无 Program/RemotePort 窄化拦；Set/New 跟踪 group/program/remoteport，en_false+group 选择器拦；Disable/Remove 的 -DisplayGroup/-Group 宽选择器拦，-Name 定向放行。
- B-P2-1 持久化残余：ScheduledJob 家族、Enable/Start-ScheduledTask、New/Set-LocalGroup/ADGroup、Unlock-ADAccount、Start-Process、Invoke-Item、EnvironmentVariable Machine/User 写拦；Get-*/Disable/Stop-ScheduledTask 放行；start/cmd 仅 echo/ver/exit 放行且载荷递归，forfiles 仅 echo/ver/cmd 载荷放行，rundll32 仅 shellexec/javascript/fileprotocolhandler 拦，explorer/control/netplwiz 拦。
- B-P2-2 未知载体：脚本扩展名一律拦；路径形态 argv0 非系统目录拦，系统目录+已知 base 放行（/usr/sbin/sshd、visudo 等）；裸名带点未知拦（invoke-rc.d 等已知表补齐）；旧 dry-run 测试中未知 exe 路径期望同步改为拦截。
- B-P2-4 混放扫描 parity：sh/ps1 同表（新扩展名与裸名 .git-credentials/secrets/api_token/scenario/readme），剥 ADS/尾随点空格、转小写，深度三层，期望成员豁免仅顶层，期望表补 win11/server2022 manifest。
- B-P2-5 载体表 parity：pack/manifest/collector/ignore 同补 .msix/.appx/.appxbundle/.nupkg/.whl/.msu/.msp/.jse/.vbe/.scf/.url/.msc/.mof/.sct/.crx/.xpi/.vsix/.mobileconfig/.plist；超长名判 suspicious；基名恰 .pem/.key 判；ignore 补大小写变体与 .ccs-cflags/.ccs-build-id。
- B-P2-6 release.sh：先解析 CP_ARTIFACT/CP_MANIFEST 再快照对应文件（mtime 纳秒+size+inode+sha），manifest 与 artifact 分别要求更新，缺失仍失败。
- B-P2-7 构建新鲜度：build-input-hash source/full 顶层 symlink 目录 fail-closed，docstring 明示 source 范围有意窄，排除补 .ccs-cflags；Makefile production/cosmo-prod 入 .PHONY，新增 .ccs-cflags stamp 使 CFLAGS 变更全量重编。
- A 未定级：FIX_ORDER 比较加 ID tie-breaker，排序确定。

## 有意偏差/口径说明
- sshd scope 保留 WARN 口径（A-P2-4 关联面）：不升 FAIL，避免未声明场景误伤；scan 明示。
- build-input-hash source 范围有意窄（不含 collector/tests/tools/根文件），full 含；已在 docstring 明示。
- cupsd 未声明监听 WARN（不入 deny 进程表），required 声明时按别名保护；services_deny 仍按画像判。
- chpasswd stdin 门在完全无声明时放行（弱口令流程必有声明；无声明时无法证明越界，且不阻断既有只读/干跑形态），有声明时严格联动。

## 残余/未验证
- Windows/Server 结论为静态分析：无可运行 Windows 产物（cp-win11/cp-server2022 .com 为 POSIX-only APE），Server 无真机；A-P1-1/A-P2-3 须 Win11 真机或 ps1 收集 zip 回传后复核。
- runtime 态在真机 systemd 的 is-enabled 返回与 disable --runtime 收敛效果未实测。
- Mint/Debian 修复后未真机复测；ps1 deep42 收集 zip 未回传，回传后按 deep50 脱敏表复扫。
- 铁律保持：fix 不重启/关机/切显示管理器；scenario 覆盖 baked 不并集、显式空不回落；grub/bootloader 只查不改；画像不串台。
