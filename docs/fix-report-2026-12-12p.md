# deep12 修复报告（2026-12-12p）

对象：deep12 审查（docs/review-v3-deep12-2026-12-12.md，963227e）P0×2、P1×31、P2×46、建议×13。
分工：A pam 语义簇（7f3143d，236 断言）、B Windows（8684ed8，108）、C Linux 判分/CLI/BSD（d46b967，114）、D forensics/guesser/ops（da89326，78）；新增回归断言合计 536。
合并修正：enforcing=0 token 在 minlen 整文件重写时一并剥离（A/C 交互）；guesser 排除优先只在同一时间信号内成立（mtime 埋点峰不被 ctime 安装排除窗否决，D-P2-3 交互）；旧断言按新口径更新（apt 无引号值解析、缺安全源 fix 补官方行、ghost 成员、零动作复扫文案）。合并后旧组 FAIL 11 → 0（其中 cluster/guesser 2+2 为 Makefile 无头文件依赖致旧 .o ABI 不一致，干净重建后消失）。

## P0
- C-P0-1 pam 续行：统一拼逻辑行再解析/重写，孤儿续段与未知 type 伪行 FAIL 且 fix 删除，libpam 整栈拒绝锁死消除。
- B-P0-1 win_shares：SYSVOL/NETLOGON/print$/IPC$/ADMIN$/盘符共享受保护永不删，required/allowed_shares 豁免，fix 加 destructive 门。

## 各片要点
（见分片提交说明；pam 簇：bracket 返回码表、include 展开、sufficient 绕过、su_wheel 参数求值、pwhistory 强制性、faillock 生效参数 conf+行内、pam-auth-update profile 同步、account 段判定、模块表动态化；Windows：声明消费 scan/fix 对称、EV 七槽消费、IFEO/WMI 豁免验身份、RDP 双键+角色保护、角色映射补全、PS pipe 转义；Linux：enforcing=0、软件源资格、permissions 组属主/软链、adm 非管理员、vsftpd 匿名面、UFW 默认策略、sysctl 落盘序、CLI only∩skip、BSD Match all、zip 别名归一；forensics：链接不跟随泄漏、未来戳降权、ISO8601 日志、ctime 峰、截断明示、注入消毒。）

## 门禁（串行，umask 022）
- gcc 0 警告；全量自检 FAIL 0 / SKIP 13 / PASS 行 12452（实测反馈并入后）
- ASan rc0、ASan 泄漏开 rc0 FAIL 0 SKIP 14（最终树）；UBSan/fuzz 2000/win32 门禁/ci-list/cli-smoke rc0（实测反馈并入前树，最终树复跑交付后补）
- cp-artifact（cp-debian）/cp-artifact-win/cp-artifact-mint rc0，三 manifest source_commit 与 HEAD 一致 clean
- 容器无 systemd debian:12：root PASS 行 12390 FAIL 0 SKIP 37；uid501 PASS 行 12385 FAIL 0 SKIP 37
- 解压副本验证：打包后执行（见交付回报）

## 未修残余
- pam-auth-update 只同步 profile 内容，未真实执行 --enable/再生验证；preauth 与 pam_unix 间 include 不透明残余；未知 sufficient 替代认证接受。
- Windows 全静态+fixture 未真机（MinGW 走 CI）；AD LDS 实例名服务无法静态映射；HKCU 面仍运行账户。
- BSD 无真机（Match all/pkg audit/cron 假根验证）；zipos 别名归一未实证 fail-closed；permissions gid 解析不到不报、ACL 只 WARN。
- diff-scan 未知键保留前向兼容；search 非 ASCII 折叠限 Latin/希腊/西里尔；cluster 小样本整批拷贝仍可能成峰。
- Mint/Debian 真机、macOS、M7 未验证；Server 2022 无可运行产物、Windows 路线待用户决定。

## 真机实测反馈并入（deep11 包 b542121，Debian 12 + Mint 21 镜像）
Debian scan 抓对：cp-debian 自动识别、ssh/chromium 必需 PASS、nc cron 1337、aisleriot/netcat/wireshark、PermitRootLogin=yes、UFW 未启用、缺 updates/security 源、pam nullok、自动登录。Mint scan 抓对：root 空密码、nc/python 1337、nginx/squid/dovecot、doona/transmission/xprobe/pyrdp、媒体、orphan /home/liv、jonas 未授权、wells 在 sudo。
代码修复（本轮并入）：
1. listening：服务名↔进程名别名（ssh↔sshd、cups↔cupsd、avahi），必需 ssh 的 22 判 PASS；危险服务进程（apache2/vsftpd/nginx/squid/dovecot/telnetd 等）在监听且未声明必需判 FAIL（Mint vsftpd 已声明必需先行 PASS）；cups/avahi 未声明仍 WARN（AK 未要求停用，不擅自判 FAIL，残余）。
2. apt rogue：local/now 量级 >50 判「判定不可靠」（lists 过期/缺源），不再逐项假 WARN；小量级真 rogue 照常。
3. suspicious_files：排除工具自身目录（ccs-kit 路径组件/自身 exe 目录），不再报 tool/*.sh、tests/m7/*.sh。
4. user_apps：默认程序差异聚合为一条 WARN（计数+前 8 用户），消除 33 条洪水。
5. scenario_baseline：未声明 authorized_users 的 TIP 附当前普通用户清单，操作员对照 ReadMe 快速注入 [scenario] authorized_users/admins 后复扫（athorne/pbaelish 类未授权用户须声明后才能判定，baked 无场景输入是配置问题非代码缺陷）。
6. duplicate_ids：queensguard 与另一组共 GID 999 为镜像真实状态，工具只报告不自动修（D 类）；ReadMe 要求 bselmy 入 queensguard，手动 usermod -aG 按组名操作不受 GID 重复影响，但勿按 GID 批量改属主。残余：不自动处置。
7. desktop_autologin：AK 未确认自动登录本身判分；fix 关自动登录只改 DM 配置不改密码，不锁死账户（下次登录走正常密码提示）；ReadMe「勿改自动登录用户密码」与本项不冲突。残余：判分与否待 AK 核对，fix 前建议确认该用户密码已知。
Mint 交付形态（紧急）：新增 cp-mint baked artifact（configs/cp-mint-baked.conf + make cp-artifact-mint → dist/ccs-audit-cp-mint.com + manifest-mint.json），allowed_profiles=cp-mint mint21 debian12 general-linux generic，Mint 上自动识别 cp-mint（V1 detect：linuxmint/info + debian_version 存在，bookworm/sid 不挡）。cp-mint 口径校正：required_services 只 vsftpd（Mint 无 sshd，去除 ssh 预声明，firewall 不再误放行 22）；prohibited_software EV allowed_packages=wireshark（ReadMe 授权，前缀豁免 wireshark-common 等，scan/fix 共用 prohib_collect）；default_browser EV=firefox；minlen=10、su_wheel disabled、vsftpd 匿名面、/srv/ftp 保留（既有）。general-linux 有害口径（minlen 14/su_wheel/usb_storage/wireshark 禁/firewall 22）随 cp-mint 选中消除；adm 组 WARN 已由 C 片 A-P1-7 修复（adm 非管理员）；hidden_users 系统账户刷屏为 general-linux 启用集问题，cp-mint 链下待真机复测确认（残余）。
