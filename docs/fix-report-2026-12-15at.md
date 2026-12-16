# deep42 修复报告（2026-12-15）

基线 03dbb5c（deep41）。双审查 A（ps1）P1×2+P2×7、
B（Linux/collector/打包）P1×5+P2×12 全部处置，同类
全扫，新增回归组 at
（tests/selftest_fix20261215at_a.c）。
铁律不变：fix 绝不重启/关机、绝不切换 display manager；
scenario 声明覆盖 baked/profile 预声明、不取并集，空声明
不回落 baked；grub/bootloader 只查不改；分层、按配置
修复；打包排除锚定（保留 ccs-kit/tools）。

## A P1

1. XML 注释脱敏 fail-open：Redact-SensitiveXmlText 注释
   命中置 Found，GPO/gpresult 两调用方无条件写回脱敏
   文本（注释-only 凭据不再原文入包）；XML 残留校验
   补裸敏感名赋值形态。
2. 裸敏感名赋值：key/session/jwt/cookie/authorization/
   pw/sig/signature/bearer/refresh 统一 alternation
   （BareSensitiveAlt）进 SensitiveNamePat，
   Test-SensitiveName（整名/分隔段/camel 尾，sessionname/
   keyboard/monkey 不误伤）、Redact（赋值/--/-/斜杠/
   JSON 双单引号/XML 元素与属性/URL query）、residual、
   secedit RHS、长行触发同表；authorization/cookie
   赋值整行尾脱敏（Bearer 尾不残留）；通用赋值值止于
   &（query 尾参数保留、残留 query 加标记守卫）；
   裸空格形态诊断词排除表扩 value/path/valid 等。
   sh collector 脱敏同表同步。

## A P2

41a DHCPv6/failover/保留复用 22 项工作组守卫（工作组
且无 DHCPServer 服务跳过，RSAT 在场不触发查询）。
DomainRole 为 null 走 Unknown（Domain-State 与
Domain-Role 两处），不再强转 0 误判独立工作站。
基线 diff 双向：声明管理员不在 Administrators 组、
声明本地/域账户已禁用、必需服务未运行与启动类型
Disabled 明示行。zip/报告目录 ACL 跨肩提权：额外
授权同会话 explorer.exe 操作员 SID 读取，summary
明示授权面。Capture 回落 catch 收窄：job 已启动后
异常停 job 计 COLLECT-ERROR，绝不回落直跑并发重复
执行。超时孤儿未脱敏临时文件：summary 生成前与打包
前两次按 run-id 复扫、重试删除、残留 summary 点名
计错。Win11 一页纸同步 deep42 口径（数值以最终包
为准）。

## B P1

1. collector manifest TOCTOU：manifest ok 时保存期望
   sha256，dry-run 前与确认后强制比对，核对后换产物
   拒绝 fix。
2. partial/正式打包前删未脱敏临时文件（.ccs-out-tmp/
   .timed-pgid-*/.redact-tmp），递归脱敏子目录
   （ccs-audit-out）*.txt/*.log/*.inf/*.xml。
3. 离线装包 dpkg 中断：与在线共用 eng_dpkg_interrupted
   判定，合并批或逐包任一中断即停逐包重试、计
   partial、明示先 dpkg --configure -a。
4. apt lists host 边界匹配（文件名首或 _ 前、_ 或尾
   后），evil-deb.debian.org / deb.debian.org.evil
   假新鲜不成立。
5. 中央 critical unit 名单：systemd-logind/logind、
   dbus、getty@/serial-getty@、user@、session-、
   systemd-udevd/udevd、systemd-journald/journald、
   accounts-daemon、polkit；SVC STOP/DISABLE/MASK/
   KILL/RELOAD 拒、START/ENABLE/UNMASK 保活放行；
   payload systemctl/service/invoke-rc.d、变量承载
   （破坏动词+critical token 顺序无关）、直接 argv、
   kill/pkill 关键进程表全扫同口径。

## B P2

保活回调 MANUAL（danger unit/未安装）改 return -1
计 partial，不再 return 0 假收敛（reqsvc/svc_keepalive/
updates keepalive 全扫）。updates 保活 enable --now
统一 180s 长预算。eng_apt_update_once 按 apt 配置
内容指纹失效（源修复后重试、配置变更后重跑、lists
外部刷新清失败记账）。dpkg 中断判定合并扫描 stdout
与 stderr。collector 混放进确认门：他平台 .com/
manifest/未知条目确认词加 -mixed 并红字警告。
collector 单项超时杀整个进程组并查残留。确认屏
scenario_baseline/show-config 警告/forensics 行经
sanitize_term（全扫）。防锁死：home_usable 查有效
rwx mode；rootpw 路径查 sudo PAM auth/account 栈
对 root 本人的 listfile/access 拒绝。打包排除补
密钥类（*.key/*.pem/id_rsa*/id_ed25519*/*.bundle/
credentials*，全层级锚定 pattern）；build-input-hash
补 .md/.json/.csv/.txt 与 probe/ 树、mode 位扩
0o7777；manifest zip 条目只允许普通文件/目录
（symlink/fifo/设备拒，mode=0 APE symtab 放行）；
Makefile manifest 临时文件 mktemp+rename、拒符号
链接 manifest、.selftest-final.log 符号链接先删。

## 门禁

（数字见交付汇报与 CURRENT_STATUS；包数值不进本报告。）

## 残余

Mint/Debian 修复后未真机复测；Win11/Server/ps1 未
真机验证，Windows .com 不是可运行 Windows 产物；
ps1 操作员 SID 授权为静态实现待真机确认；home mode
有效 rwx 口径对只读 home 的合法账户会保守计不可用
（防锁死优先，MANUAL 核对）。不承诺真机满分。
