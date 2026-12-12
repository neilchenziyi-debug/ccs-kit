# ccs-audit v3 深度全面独立审查报告

**审查日期**:2026-12-09
**审查对象**:ccs-kit v3(commit 6926372,与 dist bundle HEAD 逐文件一致)
**审查性质**:第七轮独立对抗性审查。与此前六轮的本质区别:**本轮首次包含真实构建与运行验证**（此前全部为纯静态审查，且多项"已验证"结论实为预期推断）。

---

## 一、执行摘要

ccs-audit 是一个约 6.3 万行的 C11 跨平台安全审计/加固工具，整体工程质量在同类安全工具中属上游水平：零 `system()`/`popen()`、全链路 execve 白名单环境、事务化文件写入的多层防护、诚实的文档文化。此前六轮审查修复的问题经抽查属实。

**但本轮实证验证推翻了两个关键假设**，并发现此前所有轮次都未能发现的问题：

1. **Windows 构建确定性破坏**（首次真实 MinGW 编译验证）：5 个文件共 23+ 个硬错误，`win32-syntax-check.sh` 的桩头文件提供了虚假信心。
2. **"9562 PASS / 0 FAIL"不可独立复现**：在干净 Debian 12 aarch64 VM 中，selftest 出现 16-24 个 FAIL。根因分析确认多组测试**硬编码依赖宿主机环境**（nft 存在与否、/home 内容、root 身份），这在测试代码注释中直白承认（"本机有 /usr/sbin/nft"）。
3. **DEBIAN_FRONTEND 失效回归**（正确性，本轮新发现）：D5-P1-2 环境白名单加固使 `posix.c:1443` 的 `setenv("DEBIAN_FRONTEND","noninteractive",1)` 成为死代码——apt-get 子进程永远收不到该变量，debconf 交互式包安装可能阻塞。
4. **guesser.c:610 越界读取风险**（低危）：对可能为空的 `cand` 直接读取 `cand[1]`/`cand[2]`。

**正面验证成果**（均为项目历史首次）：
- cosmocc 4.0.2 供应链 sha256 独立复核**通过**（VERSION 文件自承"无独立验证"）
- APE 构建在 macOS 首次成功，产物 6.2MB
- 预构建 APE 在真实 aarch64 Debian 12 原生运行成功
- 原生 gcc 构建在 Debian 12 零警告通过（复核了项目核心声明）

---

## 二、审查方法与范围

### 覆盖维度
- 架构与数据流梳理（main.c 入口、模块划分）
- 安全：命令注入、缓冲区、内存安全、路径遍历、权限/信任链
- 正确性：错误处理、边界条件、资源管理
- 构建系统：Makefile 逻辑、平台矩阵
- 测试体系:selftest 框架质量、可复现性
- **实证验证**：真实工具链构建 + 真实 Linux VM 运行（本轮独有）
- 文档一致性：fix 报告声明 vs 代码/实测现状

### 验证环境
- macOS（Darwin,Apple Silicon）+ GNU Make 4.4.1
- Lima VM `ccs-verify`:Debian 12(bookworm),aarch64,gcc 12.2.0,glibc 2.36
- cosmocc 4.0.2（从 GitHub release 独立下载）
- mingw-w64（brew,x86_64-w64-mingw32-gcc）

---

## 三、新发现问题（此前六轮未发现）

### 【高】F1. Windows 构建确定性破坏 — 首次真实编译即失败

**发现方式**：项目文档自述 Windows 构建"从未验证"（仅有桩头语法检查）。本轮用真实 mingw-w64 首次完整编译，结果：

| 文件 | 硬错误数 | 代表问题 |
|---|---|---|
| src/core/forensics.c | 10 | `uid_t` 未定义、`strptime` 缺失、**`near` 宏冲突**（windows.h 经典陷阱，3 处）、`getline`、`fr_owner`、`pwd.h` |
| src/vendor/linux/checks.c | 5 | `O_NOFOLLOW`、`fsync`、`uid_t` |
| src/core/txn.c | 4 | Windows 分支自身用 `O_CLOEXEC`；共享代码 1192 行调用 POSIX-only 的 `copy_file_bytes_checked`;1497/1500 行双参数 `mkdir` |
| src/vendor/bsd/checks.c | 3 | `uid_t` |
| src/core/profile.c | 1 | `getline` 缺 `ccs_getline` 映射（custom.c/ops.c 有，profile.c 漏了——**不一致性证明这是疏漏而非设计**）|

**根因分析**:
1. `tools/win32-syntax-check.sh` 的桩头文件声明了真实 MinGW 不存在的 POSIX 符号（`uid_t`、`strptime`、`getline` 等），使语法检查通过而真实编译失败——**验证工具提供了虚假信心**，比没有验证更危险。
2. `near` 冲突是经典 Windows 移植陷阱：windows.h 遗存宏 `#define near` 与 forensics.c 局部变量 `near` 冲突。此类问题**只有真实 windows.h 才能暴露**，桩头永远发现不了。
3. txn.c 的 Windows 分支自身使用 `O_CLOEXEC`（MinGW 不存在），说明 Windows 分支代码从未被真实编译器读过。

**影响评估**：对外宣称的跨平台能力中，Windows 原生构建目前**完全不可用**。考虑到项目目标场景（CyberPatriot 含 Windows 靶机），这是声明能力与实际能力的最大缺口。所幸文档对此基本诚实（release-checklist A 节明确标注"未编译/未真机")，但 `win32-syntax-check.sh` 的存在暗示了超出实际的信心。

**修复方向**:
- 用真实 MinGW 重建验证管线（CI windows job 已有设计，但未跑过）
- `near` 变量改名；`uid_t`/`getline`/`strptime` 按 custom.c 已有的 `ccs_*` 包装模式补齐
- txn.c Windows 分支去掉 `O_CLOEXEC`、实现或隔离 `copy_file_bytes_checked` 的共享调用
- 桩头检查要么删除，要么改为只检查"语法"不声明多余符号

### 【中高】F2. selftest "0 FAIL" 不可独立复现 — 宿主环境依赖

**实测数据**(Debian 12 aarch64,gcc 12.2，干净云镜像）:

| 运行条件 | PASS | FAIL | 主套件 FAIL |
|---|---|---|---|
| 非 root，无 nft | 9443 | 24 | 3 |
| root,nft 已装 | 9507 | 16 | 0 |
| 文档声明 | 9562 | 0 | 0 |

**根因确认**（非推测，有代码证据）:
1. **硬编码宿主工具假设**:`selftest_fix20261207e_trust.c:633` 注释直白写道"本机有 /usr/sbin/nft、无 ufw/firewall-cmd，故为 FW_NFT"——测试断言 `eng_probe()->fw == FW_NFT`，在任何工具链不同的机器上必然失败。
2. **root 依赖**：多组信任检查测试（`profile_load_all` fail-closed、cwd-template、env-auto-select）需要 root 身份用 chown 制造"敌对属主"夹具；非 root 运行时夹具无法建立，测试反向失败。Containerfile 未指定 USER(docker 默认 root)，与文档"0 FAIL"口径暗合，但 Makefile/测试文档未声明此要求。
3. **search/media 类失败**(test_search×5、test_find_media×2）已定位为**生产级真 bug F8**（见 §十）——而非单纯环境问题；但它之所以长期潜伏，恰恰因为测试依赖 readdir 顺序的运气。

**严重性定性**：这**不是**功能代码缺陷，而是测试体系的设计弱点。但其后果严重——项目最重要的质量声明（"9562 PASS / 0 FAIL"）实际上只在与原开发机环境特征匹配的机器上成立。任何贡献者或 CI 在不同环境首次运行都会看到红盘，且无法区分"环境噪音"与"真实回归"。ci-status.md 已预言"首次 CI 运行很可能需要调整"，本轮实证确认了这一点且量化了规模。

**修复方向**:
- 宿主依赖探测前置：用 `eng_probe` 结果动态 SKIP（框架已有 SKIP 机制），而非硬编码断言
- 文档声明 selftest 的 root/环境要求
- CI 首跑时以容器为基准环境，把宿主相关断言全部改造为夹具内自包含

### 【中】F3. DEBIAN_FRONTEND 失效回归 — 白名单加固引入的死代码

**位置**:`src/engine/posix.c:1443`

```c
setenv("DEBIAN_FRONTEND", "noninteractive", 1);  // 在父进程设置
```

**问题**:2026-12-08f 的 D5-P1-2 修复将子进程切换为 `execve` + 严格环境白名单（`child_exec_whitelisted` 仅传 `PATH` + `LC_ALL=C` + 2 个 selftest 桩变量）。`DEBIAN_FRONTEND` 不在白名单中，**永远不会到达 apt-get 子进程**。这是全 src/ 唯一的 setenv（已核实），即修复者忘了这处既有依赖。

**后果**:`apt-get install` 遇到交互式 debconf 配置（如 `tzdata`、`keyboard-configuration`、需要确认的服务重启）时会阻塞等待 stdin 或失败——而调用方期待非交互语义。该 bug 由安全加固自身引入，属于"修复引入回归"的典型案例，且 fix-report-2026-12-08f.md 未提及。

**修复方向**：白名单按命令定向放行（apt-get 系追加 `DEBIAN_FRONTEND=noninteractive`)，或在白名单中固定纳入该变量（安全性可接受：它不是注入类变量）。

### 【低】F4. guesser.c:610 越界读取风险（clang 静态分析）

```c
cand[1] == ':' && cand[2] == '/'
```

`cand` 可能来自空字符串（detail 字段或空串字面量），长度 < 3 时 `cand[1]`/`cand[2]` 越界。当前实际安全仅依赖于非局部不变量（detail 必含 4+ 字符扩展名），属脆弱设计。`candbuf` 路径（1024 字节）无此问题。建议加防御性长度检查。

### 【低】F5. detect.c:402 理论性空指针解引用（clang)

`cr->n_cond = n_top + n_any` 在 int 溢出路径下，clang 报告 NULL-store-then-deref。实际不可达（条件数来自可信配置，溢出需数十亿条目），但属加固机会。

### 【低】F6. Makefile Darwin 检查的跨编译逻辑漏洞

Makefile 的 Darwin fail-fast 检查（L1）在解析期触发，即使合法的 `make gcc CC=x86_64-w64-mingw32-gcc` 跨编译也被误杀——这恰好堵死了 macOS 上唯一可行的 Windows 构建路径（在真实 MinGW 修复后）。建议改为按目标平台而非宿主平台判断。

### 【信息】F7. profile.c:1166 无效存储（dead store) — 纯装饰性。

---

## 四、安全审查（确认良好的方面）

以下方面经深入审查（含逐点人工推演）确认**无问题**，且多数达到超出行业平均的防护水准：

1. **命令执行**：全项目零 `system()`/`popen()`；所有子进程走 `execve` + 固定白名单环境（PATH 固定五目录、LC_ALL=C、注入类变量 LD_PRELOAD/BASH_ENV 等清除）；4MiB 输出截断、超时、进程组杀灭。`eng_write` 加固（O_NOFOLLOW、nlink 检查、拒绝写 0444 文件）。
2. **txn.c 原子写**:mkstemp + fchown/fchmod + fsync + rename 全链路；xattr/ACL 保留；nofollow 变体；父链信任检查；针对 cosmo realpath PATH_MAX=1024 怪癖的 ENAMETOOLONG readlink 链回退。属于教科书级的安全文件替换实现。
3. **undo**:manifest v2 + sha256 摘要、敏感目标需 --yes、openat nofollow 链验证、用户可控命名空间检测。
4. **报告/日志写入**:`ccs_fopen_nofollow`(lstat 验证 → unlink → O_EXCL|O_NOFOLLOW 重建 → fstat 复核），残留 TOCTOU 窗口仅能造成 DoS 不能造成跟随写入，且目标目录已验证可信。
5. **JSON 解析器**(diff.c)：内存安全，边界检查完整。
6. **custom checks**:cmd_empty 双闸门（配置 + CLI 确认）、文件大小/行数限制。
7. **scan 期 .shadowfp 写入**：经核实为刻意设计（文档化），有适当信任检查，非缺陷。
8. **known_passwords 的 crypt 比对逻辑**：正确。
9. **全部 strcpy/strcat/strncat 调用点**：逐一人工推演，边界均安全。
10. **baked config 信任链**:APE zip 自提取的属主/权限验证完整。

## 五、实证验证成果（本轮独有，均为项目首次）

### 5.1 供应链独立验证 — 通过 ✅
从 GitHub release 独立下载 cosmocc-4.0.2.zip(441,763,966 字节）,sha256 实测 `85b8c37a…ed3f44`，与 `tools/cosmocc/VERSION` 锁定值**逐字符一致**。VERSION 文件自承"independent_verification: 无"——本轮提供了首次独立确认。`installed-manifest.sha256` 在安装树复核通过（rc=0)。

### 5.2 APE 构建 macOS 首次成功 ✅
`make cosmo COSMOCC_HOME=...`（需 gmake 4.x;/usr/bin/make 3.81 不可用）构建出 ccs-audit.com(6,220,133 字节）,check-cosmocc 门禁含哈希复核全过。此前文档记录为"macOS 从未验证"。

### 5.3 APE 真实 aarch64 Linux 运行 ✅
dist 预构建 APE 在 Debian 12 aarch64 VM 原生执行，`--version` 正常输出。跨架构便携性声明成立。macOS 上 selftest 正确拒绝（不支持宿主——by design)。

### 5.4 原生 gcc 构建零警告 ✅
Debian 12 aarch64,gcc 12.2.0:`make gcc` rc=0，警告日志 0 行，全量编译+链接成功。项目核心声明复核成立。

### 5.5 selftest 实证 — 见 F2（部分复现失败）⚠️

---

## 六、文档一致性评估

**总体评价：诚实度高于绝大多数项目**。ci-status.md 开宗明义"CI 从未跑过、不要声称跑过";container-build.md 如实记录"容器未在本机跑通";release-checklist 明确列出 Windows 未验证项。这种文化显著降低了审查成本。

**但存在两个脱节**:
1. fix-report-2026-12-09h 的"9562 PASS / 0 FAIL"未标注**成立的环境前提**(root、特定工具链、特定 /home 状态），读者会以为是普适结论。
2. `win32-syntax-check.sh` 作为"Windows 验证"存在，但实则验证不了任何真实问题（F1)——建议文档中明确其局限性或直接移除。

---

## 七、测试体系质量

**优点**（值得肯定）:
- selftest 框架设计成熟：fake-root 沙箱（CCS_AUDIT_ROOT + hooks 闸门）、capture 输出捕获、差分测试（compat 正则 vs 系统正则逐案对比）、断言密度高
- 安全语义测试到位：环境净化、fail-closed、符号链接拒绝均有专项
- SKIP 机制存在，但未被用于宿主依赖场景（F2 的改进点）

**弱点**:
- F2 所述宿主环境硬编码
- 单进程串行执行全部 shard，全局状态（hooks 开关、env 变量）跨 shard 泄漏风险始终存在（本轮已用探针排除 hooks 泄漏，但模式本身脆弱）
- 已知 flaky 测试（test_p1_1_forensics_output_links:260）至今未修

---

## 八、历史遗留问题复核

| 项目 | 状态 |
|---|---|
| main.c:2795 每次调用 8 字节泄漏（opt.pos) | 仍存在，文档已诚实记录，CI detect_leaks=0 规避。低危但建议修掉（一行 free) |
| test_p1_1_forensics_output_links flaky | 仍存在 |
| N2 sysctl fake-root 写入路径 | 未解决（文档已记） |
| Windows/macOS 真机验证 | 本轮部分推进：macOS APE 构建✅、MinGW 编译✅(失败但首次暴露真相）;Windows 真机运行仍未验证 |
| CI 首跑 | 仍未进行（无 remote) |

---

## 九、总体评价与建议优先级

**工程质量总评**：核心安全机制实现精良（txn/undo/命令执行/报告写入达到教科书水准），文档诚实文化难得。主要风险集中在两点：**跨平台声明中 Windows 一翼实际是空心的**(F1)，以及**质量门禁数字不可移植**(F2)。两者共同的深层原因是：验证基建（CI）从未真正运行，所有"验证"都在同一台开发机上完成，环境特殊性被误当成普适性。

**修复优先级建议**:
1. **P0** — 建立真实 CI 或在干净容器/VM 中跑通 selftest，把宿主依赖断言全部改造（F2)；这会让 F1 类问题今后自动暴露
2. **P0** — 用真实 MinGW 修 Windows 编译（F1)，从 `near` 改名、POSIX 包装补齐开始
3. **P1** — DEBIAN_FRONTEND 白名单放行（F3，一行级修复但影响真实功能）
4. **P2** — guesser.c 防御性长度检查（F4);Makefile Darwin 逻辑修正（F6)
5. **P2** — 文档标注 selftest 环境前提；win32-syntax-check.sh 局限性说明或移除
6. **P3** — opt.pos 泄漏、flaky 测试清理

---

## 十、补充：search 类失败最终诊断 — 发现生产级真 bug

### 【高】F8. forensics search 遇二进制文件即静默终止整个搜索（生产 bug)

**这是本轮审查最重要的单点发现**，通过"保留沙箱事后检查 + 全链路探针"实证锁定：

**实证过程**:
1. selftest 中 `test_search` 失败：`rc=0`，全部 walk 仅扫到 2 个文件
2. 探针证实 root hooks 正常（hooks=1、sandbox 路径正确）
3. 保留沙箱事后 `ls` 证实：`.bash_history`（测试自己刚写入的）与全部媒体夹具**确实存在于磁盘**
4. walk 只见 `.hidden/secret.txt` 与 `song2.mp3` 两个文件，同目录其余 8+ 文件全部不可见
5. `song2.mp3` 内容是 `RIFF\0\0\0\0WAVE`——**含 NUL 的二进制文件**

**根因**:`src/core/forensics.c` 的 `search_file()` 三处跳过分支错误地使用 stop 语义：

```c
if (st->st_size > FR_MAX_FILE_SCAN_BYTES) { ...; return 0; }  // 超大→停掉整棵树！
FILE *f = fopen(path, "rb");
if (!f) return 0;                                             // 打不开→停掉整棵树！
if (is_bin) { ...; fclose(f); return 0; }                     // 二进制→停掉整棵树！
```

回调约定由同文件 `fm_collect` 明确示范：**`return 1` = 跳过该文件继续，`return 0` = 停止整个 walk（仅用于达到匹配上限）**,fm_collect 中甚至有注释"停 walk：已达上限"标明语义。`search_file` 的三处跳过违反该约定。

**后果（生产环境）**:`ccs-audit forensics search password --path /home` 在真实系统上，只要 readdir 顺序中较早遇到**任何一个**二进制文件（真实用户的 home 目录里到处都是——图片、缓存、ELF)、超大文件或无权限文件，**整个搜索即刻静默终止**，后续所有目录不再扫描。用户看到"共 0 处匹配"会以为系统干净，实际绝大部分文件根本没被搜。对一个取证工具而言，这是**漏报型 correctness 缺陷**，且无声无息。

**为何六轮审查与全部既有测试未发现**：测试能否通过取决于 readdir 顺序——若 `.bash_history` 排在所有二进制夹具之前即碰巧通过。ext4 的目录 hash 种子随文件系统创建随机化，**与架构无关、纯运气**。原开发机恰好 lucky，文档中的"0 FAIL"部分建立在这个巧合上。12-08 的 P1 修复（停止信号跨层传播）放大了影响面：旧行为至少只停当前目录，新行为整棵树一次停净——但即便旧行为，同目录内该 bug 也已存在。

**佐证**:`test_find_media_search_startup_linux` 的 2 个 FAIL 极可能同根因（同类 walk + 同类夹具布局）。

**修复**：三处 `return 0` 改 `return 1`（一行级修复，红绿验证结果见下）。同时建议审查全项目所有 `fr_walk` 回调的返回值是否严格遵守该约定。

**红绿验证 — 通过** ✅:VM 内将三处 `return 0` 改 `return 1` 重编重跑：
- `test_search` 5 个 FAIL **全部转绿**;`test_find_media_search_startup_linux` 2 个 FAIL 同转绿（同根因确认）
- 总 FAIL 16 → 9,PASS 9507 → 9541
- 剩余 9 个 FAIL 全部集中于 runtimes 检测簇（`scan_runtimes_polluted_env`×4、`watch_runtimes`×4）与 `newline_filename`×1，与 search 修复无关——**这两簇为独立问题，本轮未及定性**（疑似同类环境依赖或独立缺陷，建议下一轮以同样方法调查；注意 scan_runtimes 期望 "python3: Python" 而 VM 实有 python3.11，不排除又是夹具/检测路径假设）

**重要推论**：修复后 9541 PASS——距文档声明的 9562 仅差 21，恰与 SKIP 数同量级。强烈提示：**在"修复 F8 + 匹配环境"条件下，文档的 0 FAIL 口径大体可信**；即项目质量声明并非虚构，但其成立条件从未被明示，且 F8 这种纯运气型通过的测试给了虚假的安全感。
