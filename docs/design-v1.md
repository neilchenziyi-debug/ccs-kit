> 用户设计文档 v1 原文，2026-11-15（随包归档，除本行外内容未改）

# ccs-audit：mint-audit 的 C 跨平台重写设计

日期：2026-11-15
状态：设计定稿（经外部 AI 三轮 + 双 subagent 三轮审查循环收敛；待用户终审）

## 1. 背景与目标

mint-audit.sh（7740 行 bash，61 个检查项，126 selftest）是单平台（Linux Mint/Debian）审计加固工具。
重写的**首要动机是跨平台能力**：CyberPatriot 竞赛与运维场景需要 Windows、BSD 上的同类审计加固。

- 目标平台：Linux（既有能力迁移）、Windows、BSD（FreeBSD 为主，OpenBSD 兼顾）；**macOS 不做**
- 分发形态：cosmocc 编译产出 APE fat binary（x86_64 + aarch64 × Linux/Windows/BSD），单文件
- 策略：**框架优先，检查项分批迁移**；bash 版冻结服务现有靶场，C 版逐批对齐，最终替代

## 2. 总体架构

三层结构（用户构想的工程化落地）：main（管理与入口）→ engine（平台执行底座）→ vendor（各平台检查项）。
事务引擎下沉到平台无关的 core 层，全平台共享一份实现。

```
ccs-kit/src/
├── main.c        子命令路由：scan/fix/auto/list-checks/init-config/selftest/undo/pack
├── ui.c          交互：展示、选号确认、高危二次确认、dry-run 动作清单、颜色
├── config.c      新配置系统（INI 风格，见 §7；语义继承旧 conf，语法重写）
├── report.c      文本报告 / --json（stdout 纯净单文档）/ diff-scan
├── core/
│   ├── registry.c   检查项注册表：vendor 表拼接、--only/--skip/disabled_checks 过滤、
│   │                修复依赖序排序（以 bash 版 _auto_fix_order 的 order 列表为准照搬：
│   │                持久化守护→环境→账户→服务→网络→安全→桌面→文件）
│   └── txn.c        事务引擎（平台无关，动词集 1:1 迁移自 bash 版）
├── engine/
│   ├── engine.h     平台接口（见 §5）
│   ├── posix.c      Linux(bash，缺失回退 sh) / BSD(sh)
│   └── windows.c    PowerShell(-NoProfile) + UTF-8 编码处理
└── vendor/
    ├── linux/checks.c    首版 16 项
    ├── windows/checks.c  首版 13 项
    └── bsd/checks.c      首版 6 项
tests/                    selftest 源码（编译进二进制，selftest 子命令运行）
Makefile                  cosmocc 主构建 + bsd-native/原生 fallback 目标
```

工具更名 **ccs-audit**（跨平台后 "mint" 名不副实，与 ccs-kit 对齐）。

### 检查项注册表（表驱动）

```c
struct check_item {
    const char *id;       /* 脚本内部分辨用，如 "passwd_policy" */
    const char *name;     /* 给人看的名称，如 "密码策略" */
    const char *group;    /* 分组：accounts/ssh/persistence/... */
    int  risk;           /* 三档 low/med/high：高危二次确认只看 high；--all-safe 只认 low；
                            med 不进两者（黄色展示）。与 bash 版三档语义一致 */
    int  (*scan)(struct findings *out);  /* 只读探测，产出 findings{状态,详情} */
    int  (*fix)(struct txn *t);          /* 只向事务引擎排队动作，不执行。
                                            返回 0=已排队 / 1=失败 / 2=跳过。
                                            注意：destructive/quarantine 等开关 gate 是
                                            fix 内部动作级的（gate 被拒→该动作不排队，
                                            其余动作照排，项整体返回 0——bash 版 fix_nopasswd_sudo
                                            即此模式）；返回 2 仅用于项级前置不适用
                                            （如 services_strict 白名单模式未开）。
                                            高危二次确认由 main/ui 层在提交前执行，不在 fix 内 */
};
```

vendor 提供各平台数组（如 `struct check_item linux_checks[]`），registry 按当前平台拼接。

### scan --fix 数据流

```
main 解析参数+配置 → registry 按平台选表
  → 逐项 scan（只读，engine 原语探测）→ ui 展示全部发现
  → 用户选号（确认前零修改）
  → 每个选中项：fix 排队 → txn 提交（逐动作 备份→执行→验证）→ 复扫 → 下一项
  → report 输出
```

（与 §3 "一批 = 一个检查项" 显式对齐：**逐项提交**，不存在"所有选中项排完队统一提交"的合并批次。）

## 3. core/txn.c —— 事务引擎

> 注（2026-12-06d）：本节“事务”仅指**文件级快照 + 部分服务逆向恢复**，不承诺全量回滚；递归删除、账户、包管理、防火墙、挂载等变更不在快照覆盖内，见 docs/verb-semantics.md。

动词集 1:1 迁移自 bash 版（语义全部继承，均真机实锤打磨）：

`FS_SET / FS_APPEND / FS_WRITE / FS_COMMENT / FS_INSERT_BEFORE / FS_INSERT_AFTER / FS_BUMP_SUCCESS / FS_STRIP_TOKEN / FS_TOKEN_APPEND / RUN / RUN_REQ / VALIDATE / QUARANTINE / PKG_INSTALL / SVC / FW`

（文件类动词与 bash 版一一对应；QUARANTINE/PKG_INSTALL 从 vendor 辅助函数提升为动词；
SVC/FW 为 C 版新增**语义动词**（见下），fix 阶段的服务/防火墙动作经它们排队而非拼平台命令。）

- **QUARANTINE**（从 q_quarantine 提升）：隔离文件保留路径结构；还原语义继承 bash 版——
  隔离不因后续动作失败而自动恢复（隔离物在 undo 目录，走 undo 还原）
- **PKG_INSTALL**（从 q_apt_install 提升）：失败语义**等同 RUN_REQ**（中止本项+还原，装包失败
  绝不继续后续动作）；`local_deb_dir` 离线模式在动词执行时展开为子动作序列
  （FS_WRITE 本地 sources.list + RUN_REQ 定向 update + RUN_REQ install），
  cp 靶场零网络装包能力保持，且全程在 txn 体系内

### 执行类动词的载荷两形态（注入防护的完整闭环）

RUN / RUN_REQ / VALIDATE 的载荷支持两种形态，**动态值不得进入 shell 命令串**：

1. **静态命令串**：仅限全静态载荷（不含任何运行时拼接值），经平台 shell 执行。
   "全静态"不靠自觉：入队函数命名 `txn_queue_run_static()`，selftest 构建下拒绝含
   `$(` 或 `;` 的串（生产构建输出警告），CI 静态检查 vendor/ 下对该函数的调用清单
2. **argv 步骤序列**（含动态值/复合命令时必须使用）：

```c
enum { ONFAIL_ABORT, ONFAIL_CONTINUE, ONFAIL_TRY_NEXT };
struct txn_step { const char **argv; const char *stdin_data;
                  unsigned char onfail;   /* 失败策略,覆盖 bash 版容错链的主流形态 */
                  unsigned sensitive:1; }; /* 含凭据→dry-run/日志强制脱敏 */
/* 步骤顺序执行;onfail: ABORT=任一步非零整条失败(&&链语义) /
   CONTINUE=吞错继续且不计失败(`|| true`/`;`语义——服务 reload 失败可容忍类动作的主流) /
   TRY_NEXT=本步失败改走下一步(`A || B` 回退链语义)。
   stdin_data 喂本步骤进程的 stdin(步骤间无管道衔接)。
   bash 版的 if 条件与命令替换($())一律在 fix 排队期求值展开,不进步骤序列 */
```

   步骤序列整体是一条动作——bash 版"chpasswd 失败绝不落凭据"的 && 链原子性
   （P1-2 事故资产）由全 ABORT 序列保持：拆成独立动作会让 /etc/shadow 修改脱离文件还原范围。
   **凭据经 stdin_data 喂 chpasswd，不进 argv/命令行（ps 不可见，凭据全程不落盘——
   比 bash 版临时文件中转更强）**；sensitive 载荷在 dry-run 动作清单与日志输出中脱敏
   （mask_secrets 语义继承）

### 语义动词 SVC / FW（fix 阶段服务与防火墙动作的排队路径）

```c
/* SVC 载荷 {EngSvcOp op, const char *unit}; FW 载荷 {EngFwOp op, const char *rule}
   执行体调 eng_service/eng_fw_rule(§5),平台分派留在 engine;
   dry-run 输出语义化描述("禁用服务 X"),不暴露平台命令 */
```

归口原则由此闭环：vendor 的 fix 不拼 `systemctl/ufw` 平台命令（§5）、也不在 fix 里直接调
eng_service（违反"只排队"，dry-run 会漏动作）——一律经 SVC/FW 动词排队。

### RUN+文本工具类动作的改写规则

bash 版部分文件修改走 `RUN + awk/sed`（临时文件中转重定向）。C 版**禁止迁命令形态**：
一律改写为 FS_* 动词（整文件重写=FS_WRITE，自带备份/还原）或 fix 内 C 文本变换后 FS_WRITE。
列入迁移映射文档核对项。

### RUN_REQ / VALIDATE 失败语义（逐字对齐 bash 版，写死为注释+selftest）

以 bash 版 `apply_actions`/`_apply_one`（mint-audit.sh:2485 起）源码为准：

1. **一批 = 一个检查项的动作队列**。TOUCHED/CREATED 登记与本项文件级快照（TXN_DIR）均按批隔离
2. RUN_REQ 执行失败（或 VALIDATE 校验失败）时：
   - 立即停止消费**本项**动作队列的剩余动作
   - 还原本项已完成的全部文件修改（本项 TXN 快照优先，回退到整轮 undo 快照；新建文件删除）
   - 本项计失败
3. 上层（apply_selected 语义）**继续执行下一个选中项**；任一项失败整体退出码非零
4. **前序项已成功的修改永不被后项失败撤销**（bash 版 P2-8 修复方向，C 版必须保持）。
   例外必须消除：bash 版 TXN 快照目录创建失败时静默降级到整轮快照（后项失败会误撤前项），
   C 版改为 **fail-hard**：快照目录创建失败 → 本项直接计失败放弃执行，不降级

### 正则方言规定（动词参数的技术前提）

bash 版动词参数是 grep -E 方言正则（含 `\b` 等 GNU 扩展，源码有 9 处、其中 2 处是动词参数），
FS_STRIP_TOKEN / FS_TOKEN_APPEND 的**词参数是 shell glob 而非正则**（如 `minlen=[0-9]*`）。C 版规定：

- 动词正则以 **POSIX ERE（regcomp）** 为准；迁移时逐条改写 `\b` 为字符类边界形态
  （`(^|[^[:alnum:]_])词` … `词([^[:alnum:]_]|$)`；**不用 `[[:<:]]`——那是 BSD 扩展，
  glibc regcomp 返回 REG_ECTYPE**），改写清单进映射文档，selftest 写死用例守护；
  cosmopolitan libc 的 regex 实现是 TRE（自称 POSIX 兼容但有方言差异），在验证项 1 顺带验证。
  **locale 锁定**：字符类展开受 locale 影响（C locale=ASCII，UTF-8 locale=宽字符）——
  C 程序不调用 setlocale 即恒为 C locale（环境变量不生效，与 bash 不同），
  全程序**禁止调用 setlocale**，selftest 加 locale 环境切换用例守护该前提
- 词匹配参数用 **fnmatch** 语义实现，与 bash glob 逐字对齐；注意 FS_TOKEN_APPEND 的幂等判据
  与 STRIP_TOKEN 不同机制——**同键前缀判重**（`minlen=` 前缀已存在则不追加），非整词 glob 匹配

### bash 事故资产的结构性继承

backup_file 符号链接双快照（链接元数据+真实目标内容）、跨批文件级快照、
mktemp/IO 失败绝不静默截断、复扫失败不算成功、undo、dry-run 只列动作不改系统——全部在 C 引擎实现一次。
bash 版的引号折叠/IFS 拆分/$var( 语法炸/数组 eval 判重等**事故类别在 C 中结构性消失**（动作队列为 struct 数组）。

## 4. vendor —— 各平台检查项

### Linux 首版 16 项（选取标准：覆盖全部修复动词 + 全部交互模式）

| id | 代表能力 |
|---|---|
| passwd_policy | FS_SET/TOKEN_APPEND + chpasswd RUN_REQ 链 + 凭据落盘 |
| users | 账户基线 + RUN_REQ && 链 |
| pam_lockout | PAM 行编辑全家桶（INSERT_BEFORE/STRIP_TOKEN/BUMP_SUCCESS） |
| nopasswd_sudo | sudoers drop-in 写入 |
| persistence_systemd | persistence 取证 + destructive 开关 + systemctl kill |
| persistence_cron | persistence 取证 + 锚定 pkill + QUARANTINE |
| authorized_keys | SSH 后门密钥 + 白名单豁免 |
| services_deny | 服务禁用 + mask + 业务白名单 |
| services_strict | 服务白名单严格模式（service_allowlist_mode） |
| firewall_rules | ufw 规则增删同格式 |
| svc_config | 多服务配置加固（sshd/apache 复杂代表） |
| permissions | 权限基线 + 批量 chmod（注入场景代表） |
| setuid | SUID 基线 + 反向护栏 |
| sysctl | 内核参数批改 |
| unattended_upgrades | PKG_INSTALL 动词代表 |
| accounts_hygiene | 复杂项代表（NIS/GID0/凭据权限） |

### Windows 首版 13 项

密码/锁定策略（net accounts/secedit）、来宾与管理员账户、危险服务禁用（RemoteRegistry 等）、
防火墙三 profile（netsh advfirewall）、审核策略（auditpol）、UAC、SMBv1/LanMan、RDP 强制 NLA、
自动更新、计划任务持久化、Run 键持久化、共享资源、Defender 状态。

后续批次候选（M5 选型，避免届时重新调研）：LLMNR/NetBIOS 投毒防护、Defender **排除项**
（排除目录/进程是常见后门，仅查状态不够）、hosts 劫持、事件日志清空取证、
Windows 自动登录（对应 desktop_autologin_users）、账户基线比对（expected_users 等价语义）。

### BSD 首版 6 项（FreeBSD 为主）

login.conf 账户策略、sshd 基线、rc.conf 服务（sysrc）、sysctl、pkg audit、核心文件权限。

注：①首版仅覆盖加固面，**账户基线（expected_users/wheel/UID0）与持久化（authorized_keys/
cron/rc.local）在 M5 补齐**——BSD 侧没有 bash 版兜底，这两块是审计工具的招牌能力；
②`pkg audit` 依赖联网漏洞库，离线环境走 FAIL-with-reason 兜底；
③OpenBSD 服务管理是 `rcctl`（sysrc 为 FreeBSD 专属），vendor 经 eng_service 语义函数分派（见 §5）。

### Linux 侧既有能力归属

- `custom_checks_file`（运行时自定义检查，`id|类型|参数|修复动作` 行格式）→ **M4** 以独立数据文件
  实现（不混入 INI 主配置），运行时注册进 registry 的 custom 分组
- `ROOT_PREFIX` 离线镜像审计 → 开放问题（§11），M1 验收范围不含该模式

### 检查项内容参考来源

- CIS Benchmark（各平台，沿用 pypdf 提取对照法）
- 各平台官方文档（Windows 以 Microsoft Learn 为主，FreeBSD Handbook）
- 既有 61 项 bash 检查的语义（Linux 侧）
- 同类安全工具对照补全覆盖面；CyberPatriot 竞赛考点

## 5. engine —— 平台执行底座

```c
typedef struct { int rc; char *out; char *err; } EngResult;
/* rc 是审计信号而非诊断信息（systemctl is-active 非零=未运行），
   scan 判定必须消费 rc；out/err 分离捕获，不做 2>&1 合并。
   out/err 所有权：caller owns，用完必须调 eng_result_free */

void eng_result_free(EngResult *r);            /* 释放 out/err */
EngResult eng_shell(const char *cmd);          /* 平台默认 shell 执行命令串 */
EngResult eng_shell_argv(const char *argv[]);  /* 参数数组直传（execve），杜绝 shell 注入。
                                                  Windows 实现负责 POSIX 风格 argv 到
                                                  CreateProcess lpCommandLine 的 quoting/
                                                  escaping（元素内空格引号反斜杠无需调用方
                                                  转义，责任收归 engine） */
int  eng_read(const char *path, char **buf, size_t *len);
int  eng_write(const char *path, const char *buf, size_t len);
int  eng_realpath(const char *p, char *out, size_t n);  /* 符号链接快照用 */
int  eng_exists(const char *path);
int  eng_listdir(const char *path, char ***names, size_t *n);  /* 目录枚举，不解析 find 文本输出 */
int  eng_self_dir(char *out, size_t n);        /* exe 自身所在目录：/proc/self/exe(Linux)、
                                                  sysctl KERN_PROC_PATHNAME(FreeBSD/NetBSD)、
                                                  GetModuleFileName(Windows)各自实现;
                                                  OpenBSD 无该 sysctl,走 argv[0]+PATH 回退;
                                                  argv[0] 不可靠;§7 配置查找第 3 级依赖本函数 */

typedef enum { PKG_NONE, PKG_APT, PKG_DNF, PKG_PACMAN, PKG_ZYPPER, PKG_APK,
               PKG_PKG, PKG_PKG_ADD, PKG_PKGSRC } PkgMgr;
/* PKG_PKG=FreeBSD pkg；PKG_PKG_ADD=OpenBSD 现行命令（FreeBSD ≤9 遗留同名）；
   PKG_PKGSRC=NetBSD pkgsrc（pkgin）。枚举全预留，探测不到返回 PKG_NONE */

/* —— 平台能力探测：启动时一次探测并缓存，vendor 检查项据此选实现路径 —— */
typedef enum { OS_LINUX, OS_WINDOWS, OS_FREEBSD, OS_OPENBSD, OS_NETBSD, OS_OTHER } OsKind;
typedef enum { FW_NONE, FW_UFW, FW_FIREWALLD, FW_NFT, FW_PF } FirewallKind;
typedef enum { SVC_NONE, SVC_SYSTEMD, SVC_OPENRC, SVC_RCD } ServiceMgrKind;

struct eng_platform {
    OsKind       os;
    char         distro[32];   /* Linux: /etc/os-release 的 ID（debian/ubuntu/fedora/arch/...）*/
    char         version[32];  /* 发行版版本 */
    PkgMgr       pkg;
    FirewallKind fw;
    ServiceMgrKind svc;
    char         shell[256];   /* 探测到的执行 shell 实路径 */
};
const struct eng_platform *eng_probe(void);
/* 依据 uname + /etc/os-release(Linux) + 工具存在性探测。
   规则：探测不到的工具字段为 *_NONE，消费该能力的检查项据此输出
   "该平台/发行版暂不支持此项"（FAIL-with-reason），绝不盲目执行 */
```

平台实现：

- **posix.c**：Linux 用 bash（缺失回退 sh），BSD 用 /bin/sh；**双 pipe 同时捕获 out/err 时必须
  poll/select 轮询两个 fd（子进程写满未读管道缓冲区会死锁），这是 posix.c 最易写错的一段**；
  bash→sh 回退时命令串兼容性列为验证项（dash 无 bashism 才可回退，否则 fail-hard）
- **windows.c**：`powershell.exe -NoProfile -Command`；统一 `[Console]::OutputEncoding` 为 UTF-8；
  路径与平台差异全部封装在本文件内。**eng 层不暴露 PID、不做进程跟踪**（Windows CreateProcess
  的 PID 语义差异封死在 windows.c 内部）。**Windows 侧注入防护不自动成立**（无 execve，
  -Command 是字符串入口）：Windows 检查项优先以 argv 直传原生 exe（net.exe / auditpol.exe /
  netsh.exe / sc.exe 均可脱离 PowerShell），PowerShell 仅用于确实需要脚本语义的场景，
  动态值经 -EncodedCommand 或逐参数引号转义，规则在 M2 前定死并配 selftest
- **注入防护**：文件名等动态值一律以 argv 形态传入（eng_shell_argv 直传 / txn 的 argv 步骤
  序列载荷，见 §3），不进 shell 字符串拼接（bash 版 P1-1 分号注入类别结构性消失）

### 平台语义操作函数（平台分叉命令的归口）

**原则：有平台分叉的系统动词 → engine 封装成语义函数，vendor 只调语义函数、不拼平台命令**；
平台无关的探测与文本处理 → vendor 直接做（eng_read + C 解析 / 固定命令串 eng_shell）。
语义函数内部按 eng_probe 结果分派，并以 argv 数组直传底层工具（与注入防护同一机制）。
首版只封装 16 项实际用到的，不预铺 API：

```c
typedef enum { ENGSVC_DISABLE, ENGSVC_MASK, ENGSVC_STOP, ENGSVC_KILL,
               ENGSVC_IS_ACTIVE, ENGSVC_IS_ENABLED } EngSvcOp;
/* 返回协议:变更类 op 0=成功/负值=错误;查询类 op 0=active(enabled)/1=inactive(disabled)/
  负值=错误——"假"与"错"必须可区分(与 EngResult.rc 是审计信号同一原则)。
  错误详情经可选出参:diag 非空且失败时填充(stderr 等诊断),成功置空,caller 用
  eng_result_free 释放——否则负值时诊断信息无处安放 */
int eng_service(EngSvcOp op, const char *unit, EngResult *diag);
/* systemd（Linux）/ sc.exe+Set-Service（Windows）/ rcctl（OpenBSD）/ service+rc.conf
   （FreeBSD）分派；systemctl kill 的 cgroup 范围语义（不 pkill 全机）继承 bash 版 P1-5 */

typedef enum { ENGFW_ADD, ENGFW_DEL, ENGFW_ENABLE, ENGFW_STATUS } EngFwOp;
int eng_fw_rule(EngFwOp op, const char *rule);  /* ufw / firewalld / nft / pf 分派。
   M1 仅 ufw 透传实现；规则载荷抽象（统一格式 vs 平台原生串）是 M3（pf）前置设计决定。
   Windows 防火墙（netsh advfirewall，M2）不进本函数——无平台分叉，
   vendor 直调 eng_shell_argv（本函数按 eng_probe 分派，Windows 下恒失败无意义） */
/* PKG_INSTALL 动词执行体调 eng_pkg_install（按 §3 语义），不在此重复 */
```

## 6. main 层

- 子命令：M1 交付 scan/fix/list-checks/init-config/selftest/undo（undo 属 txn 体系顺手交付）；
  **auto/pack/diff-scan 后置 M4**（auto 的初扫-终扫对比依赖 diff-scan，三者同期）；
  运维小工具（ff/recent/listen/who/user/pkgs）后置 M4
- **auto 语义照搬 bash 版**：开关提升发生在配置加载之后（P2-9 时序），修复按 registry 依赖序
  执行（持久化守护最先，否则每 N 秒复写成果全白修）
- 扫描前 Tips / 修复前 gate 提示两层引擎照搬
- `--json` stdout 纯净单文档（P2-11 纪律继承）
- 杂项选项对齐：--quiet/--no-color/--version；非 TTY 且无 --yes 时拒绝进入修复；
  选项全集以 bash 版 usage() 为准（个别 bash 版尾部提示文案已陈旧失真，不照搬）
- 权限自检（非 root/管理员时给出明确指引）；备份目录 chmod 700（含 shadow 等敏感副本）
- **输出与备份路径规范**（M1 开写前定死，验收含报告文件名对齐）：报告
  `./ccs-audit-out/report-<时间戳>.txt`、修复日志 `./ccs-audit-out/fix-<时间戳>.log`；
  备份 `/var/backups/ccs-audit/<时间戳>/`（非 root 时回退到输出目录）；运行结束打印日志与
  备份路径。undo 用法照搬 bash 协议：`undo <备份目录> [绝对路径...]`，
  支持 `/quarantine/...` 前缀还原、排除 `.txn-*` 目录。
  **undo 一致性声明**：按请求路径还原到该备份目录快照状态，**不保证跨项修改的全局一致性**
  （同一文件被多项修改时按路径 undo 结果取决于快照时点）；需完全回退时按时间戳逆序整目录 undo

## 7. 配置系统（新设计：语义继承，语法重写）

**不兼容 mint-audit.conf 键值语法**，重新设计：

- INI 风格分段：`[core]`（全局开关）/ `[linux.accounts]` / `[windows.services]` / `[bsd.*]` 按平台分组
- 类型明确：bool / int / string / list（空格或逗号分隔）
- 报错带行号与原因；`init-config` 生成全注释默认配置
- **语义全部继承自旧 conf**（std_sys_users、desktop_autologin_users、业务白名单、
  known_passwords 等键的含义与默认行为不变）；旧→新键映射表在实施计划阶段产出
- 查找顺序：--config 显式指定 → /zip/ 内嵌（pack 产物）→ **exe 所在目录**下的 ccs-audit.conf
  → /etc/ccs-audit.conf（Windows 等价路径如 %PROGRAMDATA%\ccs-audit\，M2 前定死）
  （显式指定压倒一切；pack 产物零参数时用内嵌配置。
  不用 cwd：避免在不可信目录 `sudo ./ccs-audit` 时被该目录植入配置）
- **M1 范围收敛**：config.c 只实现新 INI 语法 + Linux 16 项实际消费的键子集；
  旧→新映射**文档** M1 产出，**迁移工具推迟到 M5（可选）**——bash 版用户按映射文档手工改配置，
  M1 验收不含迁移工具

## 8. 构建与分发

- **主构建**：cosmocc → APE fat binary，实际产物矩阵（cosmopolitan aarch64 后端不覆盖 Windows/NetBSD，
  OpenBSD 支持有版本窗口，BSD 现行版本能否加载 APE 见验证项 4）：

  | 平台 | x86_64 | aarch64 |
  |---|---|---|
  | Linux | ✅ | ✅ |
  | Windows | ✅（**仅 AMD64，ARM64 不承诺**） | ❌（spec 标 non-native，无原生后端） |
  | FreeBSD | ✅（≥13，视验证项 4） | ✅（视验证项 4） |
  | OpenBSD | ✅（**官方支持窗口约 7.0-7.4，随 cosmocc 版本漂移**，现行版几乎必走 bsd-native） | ❌ |

- **BSD fallback**：`make bsd-native`（clang 静态编译）产出原生包。对 **OpenBSD 是主路径而非
  应急**（官方支持上界 7.3，现行稳定版已远超）；FreeBSD 视验证项 4 结果决定 APE 还是原生
- **Windows ARM64**：APE 产物只承诺 AMD64 Windows（cosmopolitan aarch64 后端不覆盖 Windows），
  Makefile 与 README 明确声明；ARM64 Windows 需原生构建路线
- **pack（单文件+配置内嵌+零参数，语义不变，实现更换）**：
  cosmocc 产物**本身已是合法 zip**（构建时织入 zip 中央目录，`unzip -vl` 可验证；redbean/
  llamafile 官方生态均以此内嵌资源）。`ccs-audit pack my.conf` 用标准 zip 工具以
  **固定内部名 `ccs-audit.conf`** 追加条目（拷贝改名后打包，不得让 zip 内路径跟随输入文件名；
  EOCD/中央目录由 zip 工具自动更新），运行时从 `/zip/ccs-audit.conf` 读取。
  zip 读取按文件尾 central directory 定位，故追加后仍是可执行文件（ELF/PE 加载器忽略 header
  之外的尾部 overlay，SFX 半世纪传统）；macOS 有 code signing 校验故不可用（首版无 macOS，无碍）
  - 条件编译隔离 zipos 依赖（`#ifdef __COSMOPOLITAN__`），原生构建路线 pack 降级为生成自解压安装脚本
  - **pack 必须是构建流水线最后一步**（strip/objcopy/assimilate 会重写文件丢掉尾部 zip）
- **分发**：`curl -Lo ccs-audit <url> && chmod +x ccs-audit && sudo ./ccs-audit auto`。
  APE 头部是 shell 多面体魔数（`MZqFpD='`，cosmocc 默认、含 Windows 目标时唯一可选；
  `jartsr='` 为规避部分 AV 的非 Windows 目标备选），**不是 `#!` shebang**；自举逻辑需读取
  自身文件，故 `curl url | sh` 管道执行结构性不可行，验证项 2 以确认不可行为预期结论

构建期验证项清单（M1 期间实测确认）：

1. APE 在 Debian 12（竞赛靶场基准）直接执行（含 cosmopolitan libc 的 regcomp 方言验证）
2. `curl | sh` 管道执行实测确认不可行并记录（预期不可行：自举需读取自身文件，见上文分发段）
3. assimilate 转原生格式后尾部 zip 是否保留（bsd-native 路线 pack 依赖此结论）；
   **重复 pack 幂等**：对同一产物连续 pack 三次，每次 `unzip -vl` 校验 ccs-audit.conf
   内容唯一且仍可执行——pack 剥离旧 overlay 的截断/EOCD 重写算法（参考实现伪代码写在
   pack 子命令实现注释里）在此用例上验证
4. APE 在 FreeBSD 当前稳定版/OpenBSD 当前稳定版的加载情况
5. Windows 上 cosmocc 二进制调 powershell.exe 子进程的行为与编码

## 9. 测试策略

- **selftest 内置**于二进制（selftest 子命令，无需外部测试框架）
- 迁移范围：仅 txn 引擎相关 ~40 项（动作语义/还原/快照/RUN_REQ 等）；
  bash 语言特性回归测试（awk \b 方言、bash 整数比较等）**明确不迁**——对应 bug 类别在 C 中不存在
- 实施计划第一步含"**从 _apply_one 提取动词语义表**"（每个 FS 动词的幂等判据/参数位/
  边缘行为——如 FS_BUMP_SUCCESS 前视吞行回写），作为 txn.c 实现规格，减少实现期反复考古
- **engine 原语边界 selftest**（新写，非迁移；成本低直接守护 C 实现健壮性）：
  eng_read 不存在文件/读目录的失败语义、eng_write 只读目标、eng_listdir 空目录/
  文件名含空格与换行、eng_realpath 循环链接失败语义
- vendor 每项检查配三段用例：构造靶状态 → scan 断言 → fix → 复扫断言
- CI：GitHub Actions 跑 cosmocc 构建 + selftest（Linux 容器）；
  **M2 起 Windows selftest 进 CI**（windows-latest runner，至少 txn 引擎 + Windows 项 scan 断言，
  fix 部分手动；runner 上 Defender 可能隔离 APE 形态二进制——MZqFpD 魔数有 AV 误报先例，
  预案为 runner 配 Defender 排除路径或以 assimilate 后原生 PE 跑 CI。
  注意 assimilate 后是原生 PE 不再跨平台——CI 用它只验证 txn+Windows scan 逻辑，
  **APE 形态在 Windows 的实际加载与 Defender 行为留给 M2 VM 验收**，CI 不覆盖）；
  BSD 无现成 runner，保持手工 VM
- 真机验证：Linux 非 systemd 项走 Docker arm64 debian 容器；**systemd 项走特权 systemd 容器
  或 QEMU debian**（与 §10 M1 环境分类一致）；Windows/BSD 走 VM

### 验收标准（两层）

| 层 | 达标 | 内容 |
|---|---|---|
| 语义一致 | M1 退出条件 | **已迁移 16 项**逐项 PASS/FAIL/WARN 判定一致，findings 的 id 与 severity 一致，detail 信息量等价（措辞不卡） |
| 逐字一致 | M4（vendor 全迁完） | detail 行格式/排序/空行与 bash 版 diff 对齐（本质是输出格式化问题） |

## 10. 开发批次（原"分期"）

**定位：M1-M5 是内部开发顺序与环境验证检查点，不是对外发布节点**——对外只交付完成品
（用户中途无法使用半成品，bash 版持续服务靶场直到 C 版完成）。保留批次的意义：
事务引擎/语义对齐问题在 16 项上抓到比在 61 项上抓到便宜约 4 倍；每批次完成定义=
对应环境测试通过（Docker/QEMU/Windows VM/FreeBSD VM），而非对外可用。

| 批次 | 内容 | 验证 |
|---|---|---|
| M1 | main+config+registry+txn+engine/posix + Linux 16 项 + selftest 迁移 + 构建期验证项 1-3（scan/fix/list-checks/init-config/selftest/undo） | 靶场与 bash 版报告语义一致（已迁移 16 项）。环境分两类：非 systemd 项用 Docker debian；**systemd 项（persistence_systemd/services_deny/strict）须特权 systemd 容器或 QEMU debian**（普通容器无 PID1 systemd，scan 判定无法对齐） |
| M2 | engine/windows + Windows 13 项 + 验证项 5 + Windows CI | Windows VM 靶场闭环 |
| M3 | vendor/bsd 6 项 + bsd-native 构建 + 验证项 4（OpenBSD 以原生为主路径） | FreeBSD VM 跑通 |
| M4+ | 其余 45 项分批迁移、运维小工具、auto/pack/diff-scan、custom_checks | 每批与 bash 版 diff 对齐 |
| M5 | BSD 补账户基线+持久化 4-6 项；Windows 补 CIS 剩余项（§4 候选清单）；conf 迁移工具（可选） | 各平台清单评审 |

61 项中 Linux 首版迁移 16 项，其余 45 项按 M4 分批。

## 11. 风险与开放问题

- cosmocc 工具链实验性风险：代码写纯 C11 + POSIX API，不依赖 cosmopolitan 私有 API
  （唯一例外 zipos，已条件编译隔离），可随时切原生 gcc/clang/msvc
- Windows PowerShell 输出编码细节（代码页/UTF-16）需在 M2 实测打磨；
  每条命令 spawn 一个 PowerShell 的启动开销（13 项 × N 条命令可感知）是 M2 性能观察项，
  缓解手段：argv 直传原生 exe 优先、必要时 PS 单会话批处理
- C 版事务引擎的 dry-run/undo 与 bash 版行为差异需在语义一致验收中一并核对
- 旧 conf → 新 conf：映射文档 M1 产出（含 §3 正则 `\b` 改写清单）；迁移工具 M5（可选，用户可按文档手工改）
- **ROOT_PREFIX 离线镜像审计**是否继承、何时支持：bash 版支持挂载镜像审计（大部分检查作用于
  `$ROOT_PREFIX`，本机边界清单明确）。C 版首版未设计；M1 验收范围不含该模式，归属待定
