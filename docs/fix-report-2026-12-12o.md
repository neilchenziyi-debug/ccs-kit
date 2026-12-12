# deep11 修复报告（2026-12-12o）

对象：deep11 全新上下文审查（`docs/review-v3-deep11-2026-12-12.md`，提交
3f96fed）：P0×1、P1×36、P2×57、建议×17。五片并行修复（worktree 隔离）
后合并，合并后旧组 FAIL 逐条判定、门禁暴露问题一并修复。

## 五片结果（新增回归断言合计 619，另 m6_bake 净 +3）

- **A（7601b87，63 断言）** config/schema/profile/pack 信任边界：
  A-P1-1..4、A-P2-1..10、建议 1–3 全修。schema 与消费键对账、pack/
  runtime 层序、CWD 模板与默认表注入、manifest/zip 重复与内嵌条目
  完整性、解析复杂度、重复键、detect 语义、占位符、bundle/migrate
  加固。
- **B（96c004f，76 断言）** CLI 语义与输出契约：B-P1-1..6、
  B-P2-1..14、建议 4–6 全修。空 `--only` 不再变全作用域、跳过的
  FAIL 使 fix/auto 返回 2、report 同路径与写失败、guesser JSON 纯度、
  重复选项并集与警告、dry-run 副作用、退出码契约、终端消毒、
  `--opt=value`、`--`、数值范围、quiet 语义；cli-smoke 扩至 47 项。
  取舍：exe 旁 `configs/profiles` 只对显式 `--profile` 加入、不参与
  自动选择；消毒剥 ZWNJ/ZWJ；退出码变化已写 help/README。
- **C（5ae85dc，131 断言；红测 45 PASS/86 FAIL → 131/0）** BSD：
  C-P1-1..10、C-P2-1..9 全修，建议 7–9 落地。C-P2-10 部分完成：
  pf 状态、securelevel 警告、pkg update 警告已加；setuid/监听端口/
  freebsd-update 检查未加（残余，见下）。
- **D（9858bd9，76 断言）** forensics/guesser：D11-P1-1..7、
  D11-P2-1..20、建议 10–14 全修。子进程超时与预算强制、换行注入、
  隐藏目录洪泛、search 覆盖、WAL 恢复、启动持久化位置、丢弃条目
  记账、sanitize/decode/guesser 证据处理。
- **E（db4f00a，273 断言；红测 167 PASS/106 FAIL）** pam/firewall/
  sshd/required/Windows 守卫：**E-P0-1 已修**——pam_lockout 跳行计数
  只数 auth 模块行，不再把注释/空行/account/session 行算进去；
  布局语义求值覆盖正确密码、错误密码、锁定账户三情形，损坏的
  `success=2` 布局扫描 FAIL 且 fix 可修回。libpam 实证
  （`dlopen("libpam.so.0")` + `pam_start_confdir`）：unix 与 authfail
  之间有注释的正确布局认证成功，`success=1` 改 `success=2` 则认证
  失败。E-P1-1..9、E-P2-1..7、建议 15–17 全修或保守处理。

## 合并与门禁暴露修复

- 五片合并（E 3280469、A b381ae1、B db7f288、C 387395a、D 238d6a5）；
  Makefile/selftest 注册保留五组；main.c 终端安全打印与 pack 画像
  路径语义合并；util.c 取 B 的 UTF-8 消毒；guesser JSON 合并 D 的
  dropped/truncated 与 B 的预算处理；forensics 解析器取 B 强解析 +
  D 的 1ms 最小预算；同路径判定取 B 的规范路径+硬链接检查。
- 合并后旧组 14 FAIL（b119a8e）：默认表 exe 旁出厂回落（不回落
  CWD）、显式 CWD 画像名感知查找、ufw `/etc/default/ufw` 存在才写
  IPV6、预算到期判定改查时钟、schema/profile 错误输出终端消毒；
  旧断言按新语义更新（重复钉值键加载层拒绝、expect_exit 0..255、
  diff msg 明细计差异、含 ESC 画像名拒绝、budget 测试铺文件越过
  1ms deadline）。
- win32 门禁（6bf16c2）：forensics fcntl/O_NOFOLLOW 守卫、proc 监听
  辅助函数 Linux 守卫、format-truncation 缓冲。
- **pack keep 数组少分配一格堆溢出**（8a5f279）：conf+chain+
  fallback+defaults+marker 共 n_chain+4 项只分配 n_chain+3，
  cp-artifact-win pack segfault、容器 ape_pack 大面积 FAIL 的根因；
  已修。cp-artifact smoke 图案随新输出格式更新（candidate 行尾
  matched=、fix_tier 来源标注、bake_marker 路径标注、[core] 钉值
  计数限 core 段）。
- 容器适配（a9ddbc5、f2cb53e、d994c5b）：o_a 树路径取 exe 目录、
  artifact 探针 cp 不保留属主（userns）；容器注入 python3/zip/
  unzip/zipinfo 后 root/uid501 均 0 FAIL。

## 门禁（合并树，串行，umask 022）

- gcc 0 警告；全量自检 PASS 行 11802 / FAIL 0 / SKIP 13。
- ASan 泄漏开 rc0、0 泄漏、PASS 行 11836、FAIL 0、SKIP 14；
  UBSan rc0、PASS 行 12015、FAIL 0、SKIP 13、0 runtime error。
- fuzz 2000 轮 0 新崩溃、timeouts 0、result PASS。
- win32-syntax-check OK（gated 124/124，桩头只验语法，非 MinGW/
  真机验证）；ci-list-checks PASS；cli-smoke 全 ok。
- 容器无 systemd（debian:12，--network=none，python3/make/zip 工具
  注入）：root PASS 11710 / FAIL 0 / SKIP 36；uid501 PASS 11691 /
  FAIL 0 / SKIP 36。
- cp-artifact [1/5]–[5/5]、cp-artifact-win [1/4]–[4/4] 均 rc0；
  两 manifest source_commit 与最终提交一致、clean。

## 未修残余（明列）

- C-P2-10 部分：BSD setuid/监听端口/freebsd-update 检查未加；
  BSD 无真机验证，疑似项已 fail-closed/audit-only 并写入
  `docs/bsd.md`。
- D 残余：procs 监听关联与 Windows 引擎超时仅代码级；ISO magic
  未实现；归档内容只列 zip 中央目录，7z/rar/tar 不展开；部分启动
  位置与 timeline 上限仍在；gzip 日志读取依赖 gzip CLI。
- A 残余：APE pack/rebake、zipos 重复条目运行时选择、stale-marker
  动态行为未动态验证。
- 真实 MinGW/Windows 真机未验证（win32 门禁只验语法；GitHub CI
  windows job 是预定验证路径，待推送与 ci.yml 同步）；Server 2022
  仍无可运行产物，Windows 路线待用户决定，未擅自排除。
- Mint/Debian 真机、macOS、M7 真镜像验收未验证；ufw IPv6、
  secedit/feature 等 Windows 面仅代码级。
