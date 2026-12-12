# deep10 修复报告（2026-12-12n）

对象：deep10 全新上下文审查（`docs/review-v3-deep10-2026-12-12.md`，提交 ad8ef8b）：
P0×1、P1×35、P2×54、建议×3。五片并行修复（worktree 隔离）后合并，
合并后旧组 20 FAIL 逐条判定、门禁暴露问题一并修复。

## 五片结果（新增回归断言合计 439）

- **A（7199dbe，85 断言）**：B-P0-1 pam_lockout 修（EV 路径不 bump
  success、scan 做布局语义校验、success=2 损坏布局修回 1、自检期望改
  success=1 并加 libpam 语义求值器断言）；A-P1-1 faillock 语义判定认
  AK 形态不双写；A-P1-2/3 minlen 口径（Mint EV=10、PAM token 优先、
  token 化解析）；A-P1-7 sshd cp scope（Debian 只判 PermitRootLogin、
  Mint warn-only、fix 不写禁密码、不注释他人参数、Match-aware）；
  B-P1-1 firewall 启用前放行 sshd 实际端口 + vsftpd 21/被动段 +
  required 映射；B-P1-9 su_wheel cp 禁用 + 布局判定；A-P2-6/9、B-P2-5/6。
- **B（ca8441c，66 断言）**：A-P1-4 updates rc/kept-back/lists 判定；
  A-P1-5 required 预声明（Mint vsftpd,ssh / Debian ssh+chromium）；
  A-P1-6 media cp 只判音视频、排除 /srv 与 Desktop、链接按名计；
  B-P1-3 setuid 基线补全 + destructive 门；B-P1-4 persistence_systemd
  降级门控；B-P1-6 不 unhold；B-P1-7 cp-core 重型栈降 cp-aggressive；
  B-P1-8 kernel cp 不 rmmod usb/squashfs/udf；
  A-P2-1/2/3/4/5/7/8/10、B-P2-1/2/7/8/9/10。
- **C（d2ff369，69 断言）**：C-P1-1 路径规范化 + realpath 重跑
  denylist；C-P1-2 L 条目 dest 进判定 + dry-run 打印；C-P1-3 eng_read
  O_NONBLOCK + 常规文件校验、startup 预算上限；C-P2-1~6（NUL 截断、
  哈希去重、预算、mtime/xattr 还原、NaN、sqlite URI 编码）；
  B-P2-3/4；建议 1/2/3。
- **D（8010318，94 断言）**：D-01 密码复杂度 secedit、D-02 Credential
  Validation、D-03 EnumerateAdministrators、D-04 RDP
  fDenyTSConnections、D-05 simptcp、D-08 NetBT 全称、D-09 auditpol
  精确行、D-12 sc.exe 禁驱动服务、D-13 runkeys 三档 + destructive 门、
  D-14 Manual 语义、D-16 RID500 护栏、D-19/20/21/22/35/36/38/40/46。
- **E（3097419，125 断言）**：D-06 SmartScreen policy 键、D-07
  (Default) 解析、D-10 never_expires、D-11 Tamper 值域、D-15 feature
  状态、D-17 IFEO 锚定 + WOW64、D-18 PathName 解析、D-23~34、D-37、
  D-39、D-41~45。

合并冲突处理：Makefile/selftest.c 注册处保留双方；cp-mint.conf 取 A 片
AK 收窄表（minlen=10、sshd warn-only）+ B 片 required_services 预声明；
cp-debian 两份保留 A scope 键 + B tier 覆盖。

## 合并后修复（门禁暴露）

- 旧组 20 FAIL（fe00c6d）：1 处真 bug——B-P1-4 把 content_suspicious
  改成 systemd Exec-only 分级，cron 共用后非 nc 后门 cron 静默漏报；
  拆出 suspicious_marker_hit 供 cron 用，旧期望原样恢复。其余为
  P0 旧期望（success=2→1）、required 预声明、permissions 新口径夹具
  补全、ufw 桩升级等期望/夹具过期。
- ASan 泄漏（fc2d5d4、6f63f2e）：txn_undo_target_needs_yes exact 命中
  早退漏 free（13 处分配）；n_b 自检 putenv 串未释放（61B）。
- win32 桩头补 FILE_ATTRIBUTE_DEVICE（C 片 eng_read 使用）。
- mkfifo cosmo 构建（bda9b6c）：n_c 自检 FIFO 段加 __COSMOPOLITAN__
  守卫（APE 下 4 条 SKIP），同 high1/minor12 口径。
- 非 root permissions 收敛（bda9b6c）：scan 属主口径不降级；fix 非
  root 时跳过必失败的 chown 并逐文件明示，chmod 照常收敛（新增
  txn_is_dry_run，dry-run 预览仍排 chown）；测试侧 euid 条件断言；
  子进程 scan 输出目录隔离（root 属主 ccs-audit-out 挡非 root 复跑）。

## 门禁（合并树，串行，umask 022）

- gcc 0 警告；全量自检 PASS 行 11203 / FAIL 0 / SKIP 12（fc2d5d4）；
  bda9b6c 复跑 11144 PASS / 0 FAIL / SKIP 12。
- ASan 泄漏开 rc0、0 泄漏、PASS 行 11222、FAIL 0、SKIP 13；
  UBSan rc0、FAIL 0、SKIP 12、0 runtime error。
- fuzz 2000 轮（4×500）0 新崩溃、timeouts 0、result PASS。
- win32-syntax-check OK（桩头，只验语法/编译，非 MinGW/真机验证）。
- ci-list-checks PASS；cli-smoke 全 ok。
- 非 root 全量（su nobody）：11054 PASS / 0 FAIL / SKIP 52。
- 容器无 systemd（debian:12，--network=none，全树 + python3.11/make
  deb 注入）：root PASS 11087 / FAIL 0 / SKIP 37；uid501 PASS 11082 /
  FAIL 0 / SKIP 37。
- cp-artifact [1/5]–[5/5]、cp-artifact-win [1/4]–[4/4] 均 rc0；
  两 manifest source_commit 与最终提交一致、clean。

## 环境事件

2026-12-11 约 23:00–23:58 EST exec 写操作全部 Operation not permitted
（VM 替换/沙箱策略），五片合并推迟至写权限恢复后完成；Docker 随 VM
替换丢失，按 AGENTS.md 流程恢复（data-root 改 /tmp/docker-data tmpfs，
workspace 路径 chown 被沙箱拒绝）。

## 未修残余（明列）

- Windows 全部静态 + fixture，未真机；MinGW 编译验证走 GitHub CI
  （本轮未获取/运行 MinGW 工具链）；Server 2022 无可运行产物、
  Windows 路线待用户决定（未擅自排除）。
- Mint/Debian 真机未验证（判分口径按 Answer Key 与 bookworm/sid
  事实修）。
- B 片：services_strict 未查 socket 伴随；fix 假成功未全仓清零；
  重型栈 scan FAIL 噪声仍在；kept-back 依赖 apt 英文输出。
- A 片：cp-mint 通用基线仍可能产非 AK FAIL；vsftpd 被动段默认放行
  40000:50000 为取舍。
- 疑似项（DisableCAD、SCRNSAVE、LSA policy、secedit 编码等）需
  Windows 真机确认。
- CI linux 非 root 真机未跑（本地 nobody 全量 0 FAIL 为据）；
  ci.yml 新版待用户网页端手动同步后 CI 才生效。
