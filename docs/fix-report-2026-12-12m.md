# fix-report-2026-12-12m — 用户第三份审查（V1–V5）修复报告

对象：6da2312。审查原文归档于 `docs/review-v3-user3-2026-12-11.md`
（chroot 假 Debian 12 / Mint 根跑真实二进制）。本轮按长期授权
“发现什么都直接修不要问我”执行，全部按“修整个同类”扫。
分工：分片 A（V1 画像检测，克隆 commit bea642c）、分片 B
（V2–V5 软件源解析，克隆 commit 5d870e7），合并入主树
56534e7（A）、99eed7d（B），冲突仅 Makefile/selftest.c 新组接线，
机械并集。新增回归断言 218（A 组 42 + B 组 176）。

## V1（中高）Mint 21 自动识别不到 cp-mint — 已修

复现：chroot 假根（debian_version=bookworm/sid +
/etc/linuxmint/info 存在）跑真实二进制，修前
`selected_profile: general-linux`，cp-mint 因继承 debian12 的
`^12\.` 正则 miss；修后同一假根且删掉 uname 二进制，
`selected_profile: cp-mint`，三条 cond 全 hit。

修法：mint21.conf 新增同目标 detect 谓词
`/etc/debian_version exists=true`，按 profile.c 谓词合并语义
（同 (kind,target) 子覆写父）覆写继承的版本正则——只查存在性，
内容不参与 Mint 判定，/etc/linuxmint/info 仍为必要条件；
继承链/链长不变（cp-mint 4 胜 cp-debian 3）。

同类全扫：全部 10 画像检测链逐条对照真实发行版事实审计
（表见分片 A SUMMARY），未发现其他 AND 永不成立陷阱。附带修：
general-linux 的 detect 由外部命令 `uname -s` 改为
`fact os.name=Linux`（eng_probe 走 uname(2) 系统调用，
windows-server 已用同键），靶机 uname 缺失/被替换不再全落
generic；win11 的 `cmd /c ver` 依赖评估后保留（cmd.exe 在
Windows 恒存在），列残余。

回归（fix20261212m_a，42 断言，测自动选择本身）：Mint21 形
→cp-mint、Debian12 形→cp-debian 不误选、bookworm/sid 无 info
→general-linux、边界 12.x+info（LMDE 形）→cp-mint（info 强
信号+链长裁决）、Mint22 形→cp-mint（版本无关，identity 检查
WARN）、info 有而 debian_version 缺失→general-linux（锁定）。

## V2（中）Enabled 取值不全 + parse_bool_val 两份拷贝 — 已修

复现：新回归组在原版跑，Enabled off/disable/without 安全源
false PASS 等共 60 FAIL（其余组 0 FAIL）。

修法：新增 util 共享 `ccs_parse_bool`（apt 全集
true/yes/on/1/with/enable 与 false/no/off/0/without/disable，
大小写不敏感），删除 checks_debian.c/checks_mint.c 两份拷贝。
无法识别值 fail-closed：Enabled 按停用+WARN、Trusted/apt.conf
危险开关按危险判。

同类全扫统一到同一实现：通用 apt_sources 的 Enabled/Trusted、
legacy `[trusted=...]`、apt.conf 危险开关（新发现同族
AllowDowngradeToInsecureRepositories 一并纳入）、cfg_get_bool、
profile/schema 严格布尔、m2/v2s/checks.c/mint 期望值、
FreeBSD sysrc/OpenBSD rcctl/BSD rc.conf、Windows EV 布尔。
有意不改：vsftpd YES/NO 精确目标、UFW IPV6=yes、JSON 字面量、
PowerShell True/False、sshd 枚举值（理由见分片 B SUMMARY）。
附带修：legacy trusted/cdrom/deb-src 改行范围 fix（静态 ERE
穷举不了 on/大小写，且与 FS_COMMENT 同文件互相覆盖，实测
撞出后修复并加回归）。

## V3（低-中）CRLF .sources 误判 — 已修

Linux/BSD 全部 7 份 split_lines 剥行尾 \r、4 份 skip_sp 视
\r 为空白；config/profile/custom/facts 本就 trim 安全。
CRLF fix 写回归一 LF，undo 快照逐字节还原已回归验证。
回归：CRLF 三仓、CRLF legacy、混合行尾、Mint CRLF、
CRLF fix+undo 字节一致。

## V4（低）deb822 字段名大小写敏感 — 已修

三处 deb822 解析器字段名、legacy trusted 选项键、apt.conf 键
大小写不敏感。有意不改：INI/systemd/shell 键与自有配置键
（大小写敏感语义，理由见分片 B SUMMARY）。回归：全小写/
全大写/混合字段名三仓判定正确。

## V5（建议）后缀仿冒域名 WARN — 已修

新增 `ccs_host_lookalike_domain`：官方域名作为完整标签序列
出现在非后缀位置才命中（security.debian.org.evil.example），
debian-mirror.example.com、mydebian.org.evil.example 等不误伤。
Debian/Mint 两侧官方域名表全覆盖；scan WARN、不自动修改、
不改变 fix 行为（dry fix 0 动作回归锁定）。既有 shardc 断言
旧口径 PASS 更新为 WARN。

## Windows MinGW 编译错误（CI run #1 日志定位，本轮并入）

CI windows job 真实 MinGW 构建死在 txn.o：txn.c 三个 static
函数（ccs_sha256_fd_hex、Windows 版 open_path_nofollow /
open_parent_dir_nofollow）defined but not used，
-Werror=unused-function 升级为 error。本机用桩头 -c 真编译
（-fsyntax-only 不报 unused）精确复现三条，并同类全扫 SRC
45 文件：另发现 forensics.c procs_listeners/procs_read_file、
tests/selftest.c 22 个 test_* 在 Windows 下未用（调用点在非
Windows 自检主体），均为后续 CI 停点，一并修：sha256_fd_hex
加 #ifndef _WIN32 守卫（调用方均 POSIX），其余加
__attribute__((unused)) 并注明。扫后 SRC 全集 _WIN32 桩头
真编译 unused 类零警告（带/不带 CCS_SELFTEST_BUILD 两口径）。
win32-syntax-check.sh 新增第二遍：SRC 集 -c -O2 -Werror
真编译（44/44 PASS，INFO 文件除外），防此类再漏。仍非
MinGW/真机验证，CI 迭代将逐个暴露后续问题。

## CI 脚本可执行位与 macos 标签（本轮附带）

GitHub snapshot 推送不保留 +x，ci.yml 直接执行
tests/cli-smoke.sh、tests/ci-list-checks.sh、
tool/bootstrap-cosmocc.sh 会 exit 126（CI run #1 artifact job
已实测）。ci.yml 11 处脚本调用改 `bash <script>`；macos job
runs-on 由 macos-14 改 macos-latest（run #1 报
'macos-14-arm64-us-default' is not supported 被 cancelled）。
注意：App 无 workflows 权限，ci.yml 改动须用户在网页端手动
同步，完整新版文件在 ~/workspace/ci.yml（另存 v3-fix-m/ci.yml.fixed-for-user.yml）。另修 selftest 步 rc 捕获：bash -e 下非零直接终止吞日志（linux FAIL 明细不可见），改 rc=0; ... || rc=$?; cat; exit $rc，sanitizers 步同理。
不用 Makefile chmod 绕开的原因：macos/artifact 两 job 的
bootstrap 在任何 make 之前跑，绕不开，且构建改源码权限是
副作用。CI run #1 其余失败（windows MinGW 编译 exit 2、linux
selftest FAIL、sanitizers exit 1）待日志包到手后下一轮优先修，
本轮未动。

## 门禁数字（合并树，串行，umask 022）

- gcc 0 警告；全量自检 PASS 行 10789 / FAIL 0 / SKIP 12 /
  SKIP-GROUP 0（新组 a 42/0、b 176/0）
- ASan 泄漏检测开 rc0、PASS 行 10796、FAIL 0、0 泄漏
  （-O1 forensics.c 3 处既有 format-truncation，-O2 零警告）
- UBSan rc0、PASS 行 10695、FAIL 0、0 runtime error
- fuzz 4 入口×500=2000 轮 0 新崩溃，result PASS
- win32-syntax-check gated 114/114 + SRC 真编译遍 44/44
  （桩头，只编不链，不代表 MinGW/真机）
- ci-list-checks PASS（Linux 120/Windows 62/BSD 10）、
  cli-smoke 全 ok
- 容器（gcc:12-bookworm 无 systemd，--network=none，
  Docker 本轮两次恢复后实测）：root PASS 行 10573 / FAIL 0 /
  SKIP 36；uid501 PASS 行 10544 / FAIL 0 / SKIP 36
  （注：首跑误设 HOME=/tmp 使沙箱落用户可控命名空间，root
  18 条符号链接跟随断言 FAIL；改回 HOME=/root 后 0 FAIL，
  属测试配方问题非回归）
- cp-artifact / cp-artifact-win：最终提交后跑，结果见回报

## 残余（诚实清单）

- 最大残余不变：真实 MinGW 编译与 Windows 真机未验证
  （CI run #1 windows job 首次真实 MinGW 构建 exit 2，
  错误行待日志；本轮未碰 MinGW 红线）。Server 2022 无可
  运行产物，Windows 路线待用户决定。
- Mint/Debian 真机未验证：V1 按 bookworm/sid 事实修，覆写
  方案对 debian_version 具体内容不敏感、只要求文件存在；
  仍建议真机确认。无 cp-mint baked artifact（范围决策，
  未擅自新增）；Mint 22 自动选 cp-mint（identity WARN）。
- apt 布尔取值集按审查口径，未查 apt 源码核实；Enabled
  无法识别按停用为 fail-closed 推断口径。
- CRLF fix 后行尾归一 LF（undo 字节还原已验）；
  forensics/guesser 证据文本未做 CRLF 统一；通用 Linux
  （非 Debian/Mint）无仿冒域名 WARN。
- win11 detect 仍依赖 cmd /c ver 与 10.0.2 子串
  （build ≥30000 未来 Windows 会漏检）。
- macOS 真机、M7 真机镜像未验证；CI 首跑 6 job 全未通过，
  日志待用户下载后下一轮修 windows 编译与 linux selftest。
