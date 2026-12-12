# deep9 修复报告（2026-12-11l）

对象：deep9 审查（`docs/review-v3-deep9-2026-12-10.md`，基线 79307e4）
P0×2 / P1×18 / P2×47 / 疑似 10，及用户两份审查
（`docs/review-v3-deep9-user-2026-12-10.md`、
`docs/review-v3-deep9-user2-2026-12-11.md` 的 U1–U7）。
目标平台：Windows Server 2022、Linux Mint 21、Debian 12。

六个分片在各自克隆内修复并提交，集成协调员逐片合并入主树
（一片一提交）、跑全部门禁、打包并从解压副本重建验证。
用户授权：“以后你发现什么都直接修不要问我”——合并与门禁中新
发现的问题均直接修复并记录在 §4。红线遵守：未获取 MinGW、未跑
真实 MinGW 编译、未把 Windows 排除出交付范围（P0-1 路线仍待
用户决定，见 §6）。

## 1. 分片与提交

| 片 | 范围 | 克隆 commit | 合并后 commit | 新回归组断言 |
|---|---|---|---|---|
| A | CLI/核心语义 P1-1,2；P2-1,2,3,4,5,7,32,39,47；疑似4；U3,U5 | a77a56e | 93a3a2a | fix20261211l_a 96 |
| B | txn/取证 P1-4,17；P2-6,8,9,10,21,22,34,36,37；疑似2,3 | 6aed29a | 14097cb | fix20261211l_b 116 |
| C | Linux 平台/源/服务 P0-2；P1-5,6,7,8,11,15,16；P2-11,12,16,19,20,27,28,29,38；疑似5,9,10；U1,U2 | 728a9a5 | 0cdfe98 | fix20261211l_shardc 145 |
| D | Linux 其他检查/decode P1-9,10,12,13,14；P2-13,14,15,17,18,23,24,25,26；疑似6,7；U4 | d7fbbe5 | a68eb5e | fix20261211l_shardd 71 |
| E | Windows/覆盖/文档 P0-1；P1-3；P2-40,41,44,45；疑似1 | f46301d | b947bf8 | fix20261211l_sharde 65 |
| F | 夹具/容器/打包 P1-18；P2-30,31,33,35,42,43,46；疑似8；U6 | 384a0b2 | 1e3d10b | fix20261211l_fixture 43 |
| 集成 | 跨片冲突解决 + 门禁新发现修复（§3、§4） | — | 3323f94 起 | gate 脚本 +4 断言 |

新增断言合计 536 条（96+116+145+71+65+43），另 cp-manifest
门禁脚本新增 4 条 win 标注断言，既有组内改写/新增断言未计入。
各片逐项红/绿复现、改动文件与残余见各分片 SUMMARY（集成工作
目录留存）；本报告 §2 只汇总结论口径。

## 2. 逐项结果

### P0

- **P0-1 Windows 无可用产物**：未“修复”为可运行产物，如实
  收口。fail-closed 行为确认无回归（POSIX APE 在 Windows 宿主
  明确拒绝）；根目录 README 首节、release-checklist RB-2、
  win manifest 三字段（`windows_runnable_on_windows: false`、
  `windows_artifact_status`、`windows_verification`，构建时
  grep 强制校验）无歧义写明 Server 2022 目前没有可运行产物。
  原生构建与真机验证均未做，路线（做原生构建 / 排除 Windows）
  待用户决定——这是本轮最大残余（§6）。
- **P0-2 Mint deny 清单含 vsftpd（-5 分）**：已修。共享默认
  清单拆分平台附加（Debian apache2+vsftpd；Mint
  nginx+squid+dovecot），Mint 上 vsftpd 代码级永远豁免，
  required_services/business_allowlist 均豁免。

### P1（18 项全修）

- P1-1 fix/auto 跨平台 --only 静默空跑 → 逐条报告不适用 id，
  全不适用退出 2，混合 scope 整轮退出 2（A）。
- P1-2 --platform 静默忽略 → 选项处置表校验，给错子命令
  退出 2（A，含 P2-1/P2-2 全量 sweep）。
- P1-3 Windows 裸命令名 CWD 劫持 → 白名单 fail-closed、
  winget 可信绝对路径、.cmd 经系统 cmd.exe 包装（E，代码级）。
- P1-4 取证 walk 完整性计数共用化（B）。
- P1-5 Ubuntu 误判 Debian（C）；P1-6/7/8 deb822 .sources
  整段精确注释 + Enabled:no 处理（C）。
- P1-9 forensics decode（reverse + 评分重写，CP19 答案可解，D）。
- P1-10 Mint Q22/Q23 覆盖（pyrdp/doona/xprobe，D）。
- P1-11 服务禁用零覆盖 → 平台 deny 清单（C，见 P0-2）。
- P1-12 user_password_age 只判 max、删强制改密路径（D）。
- P1-13 防火墙要求 UFW 本身（cp 模板 require_ufw，D）。
- P1-14 persistence_shell stock 误报（词边界，D）。
- P1-15 sysctl tcp_rfc1337（Mint，C）；P1-16 Mint vsftpd
  配置新检查 mint_vsftpd_anon（注册表 Linux 119→120，C）。
- P1-17 隔离区还原 manifest Q 登记校验，未登记默认拒绝（B）。
- P1-18 自检依赖宿主 systemd → svc 注入点，容器无 systemd
  root 自检修前 34 FAIL → 修后 0 FAIL（F，合并树复跑见 §5）。

### P2（47 项全修）

A：P2-1 show-config、P2-2 解析不用 sweep、P2-3 diff
sev/重复键/[]、P2-4 selftest 不适用返回 2、P2-5 registry
动态扩容、P2-7 ops 不存在目录报错、P2-32 TMPDIR=/tmp
警告、P2-39 孤立代理拒绝、P2-47 dry-run 计划归属标题
（动作级去重未做，见 §6）。
B：P2-6 forensics 配置 fail-closed、P2-8 txn Windows
重解析点（代码级）、P2-9 硬链接 O_TRUNC、P2-10 lchown+
dest 规范化、P2-21 search UTF-16、P2-22 guesser 词元/
截断明示、P2-34 删静态 shell 入队接口、P2-36 undo
--dry-run 真预览、P2-37 返回 3/4 故障注入。
C：P2-11 deb-src 存在性、P2-12 host 域名边界（同 U2）、
P2-16 -updates 必需、P2-19/疑似10 配置合并收集、
P2-20/疑似9 代号事实优先、P2-27 AppArmor 分母、
P2-28 Debian 生命周期表、P2-29/疑似5 PAM 落点、
P2-38 未归类第三方源 WARN。
D：P2-13 kernel_modules 文案、P2-14 mask_secrets APT::、
P2-15 home nobody 误报、P2-17 dry-run 跳过清单、
P2-18 shadow 0640、P2-23 Cinnamon dconf 覆盖 WARN、
P2-24 config 回滚+pack 返回值、P2-25 cfg_get_bool 告警、
P2-26 media 截断明示。
E：P2-40 B2 六覆盖缺口（GAP 清零）、P2-41
win_required_software 精确匹配、P2-44 win32 门禁扩全量
文件、P2-45 D5/W8 降 PARTIAL。
F：P2-30 A4 非 root 断言、P2-31 pack_parent_0770 私有组
分叉、P2-33 pack_mkdtemp+清理、P2-35 自检沙箱残留、
P2-42 chown-nobody/APE SKIP 诚实标注、P2-43 manifest
树内门禁脚本、P2-46 deep8 报告勘误 §16。

### 疑似 10 项

全部查清为真问题并已修：1 winget/winrm 参数注入（E）、
2 自检 PATH 过滤（B）、3 search TOCTOU（B）、4 diff sev
大小写敏感契约（A）、5 PAM 落点（C）、6 unattended_
upgrades 多余要求降 WARN（D）、7 防火墙 fallback（D）、
8 pack 合并校验忽略 cfg_load（F，D 的 P2-24 同修）、
9 代号来源（C）、10 配置替换式收集（C）。

### 用户审查 U1–U7

- U1（高）不可信 suite 当 ERE → 源修复按行/段 FS_WRITE
  精确注释；FS_COMMENT 全部调用方审计（配置字面量逐项
  ERE 转义，操作者配置即 ERE 者按设计注明）（C）。
- U2（高）子串 host 判定 → URI 解析 + 域名边界匹配，
  全树子串 host 判定审计清零（C）。
- U3 hosts 整行豁免 → 按主机名分类/改写（A）。
- U4 required_software 存在性 → dpkg/可执行体/目录三分
  证据 + 全树存在性判定分类审计（引擎新谓词
  regular/executable/directory/lexists）（D；集成审计补
  一处同类，见 §4）。
- U5 diff 非法 UTF-8/\u0000 → 严格校验拒绝（A）。
- U6 manifest printf 未转义 → Python json 生成器
  tools/cp-manifest-json.py，特殊字符往返门禁（F）。
- U7 Windows 交付阻塞 → 同 P0-1，fail-closed 与文档/
  manifest 表述确认无回归，继续阻断“作为 Windows 产品
  交付”（E + 集成复核）。

用户第一份审查的低项亦覆盖：A4 断言（P2-30）、0770
私有组（P2-31）、TMPDIR 警告（P2-32）、自检残留
（P2-35）、pack 清理（P2-33）、静态 shell 接口
（P2-34）；sanitizer 下 forensics.c 3 处
-Wformat-truncation 仍在（-O1 构建，默认 -O2 零警告，
见 §5/§6）。

## 3. 合并冲突解决记录

逐片 cherry-pick（A→F），每片后 gcc 构建 0 警告。冲突与
解决（保全每片意图）：

1. Makefile/tests/selftest.c 新组接线（A/B/C/D/E/F 六片）：
   增行并集，六组全部登记（声明/分桶/ST_RUN/源列表）。
2. src/main.c：B 帮助文案（undo 预览/隔离物）+ A 的
   --all-safe fix/auto 口径；D 跳过清单声明 + A 的 dry-run
   计划标题（弃 D 的短标题）；D/F 重复修 pack cfg_load
   （P2-24/疑似8）保留 D 的短路版。
3. configs（cp-debian/cp-mint/baked）：C 的平台注释/
   tcp_rfc1337 与 D 的 require_ufw 并集；baked 与
   cp-debian 尾部一致性保持。
4. src/vendor/linux/checks.c：C 的 PAM 落点逻辑 + D 的
   eng_is_regular_file 谓词。
5. Makefile cp-manifest：取 F 的 Python 生成版（删
   CP_EXTRA_JSON，不恢复 printf 拼接，U6）；E 的三个 win
   字段迁入 tools/cp-manifest-json.py，cp-manifest-gate.sh
   同步新增 4 条断言（win 有标注、Debian 无标注）。
6. 注册表计数：C 新增 mint_vsftpd_anon 后实测
   Linux 120 / Windows 62 / BSD 10，ci-list-checks
   （动态阈值）PASS，各计数断言已由 C/E 同步。
7. engine 层 D 新谓词 + F svc 注入、windows checks.c
   E 白名单 + A hosts 重写、config.c C 模板 + D 回滚、
   B txn.c + D lexists：自动合并，门禁复核无回归。

## 4. 集成中新发现并已修复

1. **Makefile A 组规则丢 recipe**：A/F 并集时公共 recipe
   行归了 fixture 目标，A 组对象未带 CCS_SELFTEST_BUILD，
   P2-4 的 5 条断言变 1 SKIP（首跑 SKIP 13）。补 recipe
   后 A 组 96/0/0、总 SKIP 12。
2. **distro_kind 存在性判定**（U4 同类）：/etc/linuxmint/
   info 用 eng_exists，目录可冒充 Mint 身份；改
   eng_is_regular_file。全树 eng_exists 残留复核：其余为
   D 已注明理由的配置候选//zip 路径。
3. **fix_home_directory_perms 泄漏**：ASan 泄漏检测开
   首跑 LSan 报 226B/7 alloc（排队后未释放调用方 argv
   副本，txn 深拷贝）；三处补 free 后复跑 0 泄漏。
4. **win32 门禁 107/112**：F 的 selftest.h 沙箱 helper
   被 _WIN32 守卫而调用方（selftest.c/parse/ape/fixture）
   未守卫，E 扩围门禁抓到隐式声明；补 _WIN32 保守实现。
   A 组变量名 linux 撞宿主 gcc 预定义宏，改名。修后
   gated 112/112（SRC 45 + M1_TEST_SRC 68，唯一 113，
   INFO 1 为 linux/checks.c 桩头缺口）。
5. **B 组 lchown 断言容器前提**：userns 下 65534 未映射，
   容器 root 4 FAIL；按 F 的 P2-42 探针模式等量 SKIP，
   其余断言照常，宿主 root 全量 PASS。
6. **cp-artifact cosmo 构建**：fixture 缺
   GetProgramExecutableName extern 声明（补齐，与既有组
   同口径）；shardd 组 __linux__ 守卫使整组在 APE 内
   SKIP + 9 个 unused 警告，改 APE 同跑（fake-root，
   与 shardc 同口径）。
7. **B 组 P2-6 APE 前提**：baked artifact 按设计不加载
   ambient 配置，“exe 旁坏配置”前提不存在，APE 内
   8 条等量 SKIP，原生全量覆盖（cp-artifact [4/5] 实证
   5 FAIL 后修复）。

另：容器首跑 9 FAIL 系集成副本误带 ccs-audit-out
（a+rwX 后输出目录信任检查拒绝 scan 子进程），非代码
问题；清副本后复跑全绿（§5）。

## 5. 验证数字（合并树，串行自检 flock，umask 022）

| 门禁 | 结果 |
|---|---|
| make clean && make gcc | rc 0，0 警告 |
| make selftest（宿主 root） | rc 0；PASS 行 10450、FAIL 0、SKIP 12、SKIP-GROUP 0（PASS 行含竞态用例迭代浮动；总计口径主 FAIL 0 + 扩围 FAIL 0） |
| 六新组 | A 96 / B 116 / C 145 / D 71 / E 65 / F 43，均 FAIL 0 SKIP 0 |
| ASan（配方 detect_leaks=0） | rc 0，PASS 行 10489，FAIL 0，SKIP 13（多 n5 注入 SKIP） |
| ASan 泄漏检测开（detect_leaks=1） | rc 0，PASS 行 10494，FAIL 0，0 泄漏 |
| UBSan（halt_on_error=1） | rc 0，PASS 行 10464，FAIL 0，SKIP 12，0 runtime error |
| sanitizer 构建警告 | -O1 下 forensics.c 3 处既有 -Wformat-truncation（UBSan 日志另 3 处系统头 null format 派生行）；默认 -O2 构建 0 警告 |
| make fuzz-run | 4 入口 × 500 轮 = 2000，new crashes 0，timeouts 0 |
| make win32-syntax-check | gated 112/112 PASS，INFO 1；**只验桩头语法，不代表 MinGW 编译或 Windows 真机通过** |
| ci-list-checks / cli-smoke | PASS（Linux 120/Windows 62/BSD 10）/ 10 项全 ok |
| cp-manifest-gate.sh | PASS 14 FAIL 0（含特殊字符路径、win 标注） |
| b2-check-coverage | rc 0，GAP 0（mint21 COVERED=22/FORENSICS=3/PARTIAL=2/PROCEDURE=1；win11 COVERED=27/FORENSICS=3/PARTIAL=5） |
| 容器 root（gcc:12-bookworm，无 systemd） | 构建 0 警告；PASS 行 10336，FAIL 0，SKIP 36 |
| 容器 uid 501（umask 022） | 构建 0 警告；PASS 行 10348，FAIL 0，SKIP 61 |
| make cp-artifact | rc 0，[1/5]–[5/5] 全过（含 APE selftest-runtime 树内/树外 0 FAIL）；manifest 自检总计 FAIL 0 SKIP 8 |
| make cp-artifact-win | rc 0，[1/4]–[4/4] 全过，横幅 P0-1 警告，manifest 三字段 grep 门禁过 |
| 打包/解压验证 | 最终提交后重跑两 artifact（manifest source_commit=HEAD、clean）再打包，解压副本 manifest/哈希核对 + 重建自检，结果见交付记录 |

容器前提：Docker 26.1.4 userns-remap（subuid 1000:64536，
65534 不在映射内，chown/lchown-to-nobody 类断言等量
SKIP）、--network=none、/proc 为宿主的、无 cgroup 限制；
gcc:12-bookworm（Debian 12、gcc 12.5.0）无 systemd/
lsb_release/zip。无网络不能真 docker build，Containerfile
RUN 步骤以 bind 挂载源码等价复现。

## 6. 诚实残余

- **最大残余：真实 MinGW 编译与 Windows 真机验证均未做**
  （红线内未获取工具链）；Windows Server 2022 无可运行
  产物，路线待用户决定（P0-1/U7）。win32-syntax-check
  只验语法。Windows 侧代码（裸命令白名单、hosts 改写、
  txn 重解析、引擎新谓词/注入点、pack_mkdtemp Windows
  分支）均为代码级 + 纯函数断言 + 桩头门禁。
- macOS 真机、GitHub Actions、M7 真机镜像验收未验证；
  Mint/Debian 真机未验（fake-root 夹具 + 容器等价路径）。
- P2-47 动作级去重未做（重复幂等动作以 [id] 归属 +
  首行注明呈现，真去重需 txn 层动作等价判定）。
- Cinnamon 用户 dconf 只判覆盖存在+锁状态，不解码 GVDB
  值（P2-23 WARN 口径）；doona/xprobe 包级检出无沙箱
  动态验证；cfg_get_bool 告警文本无 stderr 捕获断言。
- APE 探针组在无 baked .com 的容器内 SKIP（未覆盖，
  靠宿主 cp-artifact 门禁）；chown/lchown-to-nobody
  在本机 userns 下不可覆盖，相关 SKIP 维持（真 root/
  宽 subuid 环境自动真实执行）。
- Containerfile 未真 docker build（无网络 apt）；
  A2/A3 红基线缺 2 条断言未解（P2-46 勘误已标）；
  34 条 MinGW 错误逐条清单无存档（docs/win32-b1-34-
  errors.md 如实注明）。
- 故障注入环境变量（P2-37）在生产二进制中（操作者
  自设才生效，方向保守）；Q 登记上限 10000 节点/深度
  32，超限 fail-closed；旧备份隔离物须
  --undo-allow-unregistered。
- forensics.c 3 处 -Wformat-truncation（sanitizer -O1
  构建既有，默认构建零警告）未修。
- Debian 支持表 trixie LTS 日期为预计值；vsftpd 缺
  conf 判 FAIL 为取舍（不凭空创建配置）。
