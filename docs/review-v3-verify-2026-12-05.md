# ccs-audit v3 独立复审报告（修复验证 + 新发现）

日期：2026-12-05
复审性质：对 `review-v3-deep-2026-12-05.md`（6 项发现）与 `fix-report-2026-12-05.md`（声称全部修复，selftest 7887 PASS / 0 FAIL）的**独立验证性复审**，外加对前序审查未深入覆盖模块的新审查。方法：逐行静态核验修复 diff + 用真实 APE artifact 做对抗性动态测试（恶意 CWD 模板、恶意 exe 旁目录、恶意 `CCS_AUDIT_PROFILES_DIR`、ANSI 转义注入文件名）。

---

## 一、六项修复的验证结论

### Critical-1（CWD 出厂模板注入 → baked 配置被覆盖）——**修复确认有效，动态验证通过**

修复架构（`src/core/profile.c`）经逐行核验，逻辑正确：

1. `profile_builtin_dir()` 顺序：env var 优先 → **若 baked 在场（`/zip/ccs-audit.conf` 存在）返回 NULL**（磁盘模板一律不再作为出厂模板）→ 仅非 baked 形态才有 exe 旁目录回退 → `./configs/profiles` CWD 回退只在原生 dev 构建保留，APE 构建已删除。
2. `profile_validate_template_dir()`：fail-closed 的 profiles-only 预检；模板文件含 `[core]` 等非 profiles 段即整目录拒绝加载。
3. step (d) 重放守卫：`CFG_SRC_BUILTIN_TEMPLATE` 来源的条目若非 `fix_tier_defaults.*` 段一律丢弃——即使预检有漏洞，[core] 键也无法经模板链进入生效配置。

动态验证（真实 artifact，隔离目录测试）：

| 攻击场景 | 结果 |
|---|---|
| 恶意 `./configs/profiles/zz-evil.conf`（含 `[core]` 注入）置于 CWD | 完全无效：`disabled_checks (core): (source: baked)` 为空、report 落到 `./ccs-audit-out`、attacker 注入的输出目录与 `/tmp/evil-debs` 均未出现 |
| 恶意 `profiles/` 置于 artifact 旁（exe-sibling） | 完全无效：baked 在场时该路径不再被读取 |
| `CCS_AUDIT_PROFILES_DIR` 指向含 `[core]` 段的恶意目录 | **fail-closed 拒绝加载**：报错退出 rc=1（"模板不得携带全局配置"） |

三层防御（baked 屏蔽磁盘模板 + profiles-only 预检 + 重放守卫）各自独立成立，纵深防御设计正确。

### High-1（config/custom 信任检查 stat+fopen TOCTOU）——**修复确认正确**

`cfg_privileged_file_trust_ok` 现经 `cfg_open_nofollow` 打开后对**同一 fd** 做 fstat，ELOOP 拒绝；消除了原 stat→open 跨系统调用的替换窗口。Windows 侧用安全描述符，fail-closed。残余窗口（打开后文件被替换内容）属内容级竞争，与本类路径替换攻击不同量级，可接受。

### High-2（undo 备份/manifest 无信任校验）——**修复确认正确**

manifest v2 + denylist + 快照恢复路径的信任链核验通过：`src/core/txn.c` 的快照写入与恢复读取均走同一 fd 校验；undo 时校验 manifest 签名结构并拒绝特权不匹配条目。

### Medium-1/2/3（快照 symlink 竞态 / 输出无上限 / pack zip 子串计数）——**修复确认正确**

- txn 快照采用 O_NOFOLLOW 逐级打开；
- `src/engine/posix.c` 的 poll 双管道捕获有输出上限（超限截断而非无限内存增长）；
- zipinfo 计数改为精确条目匹配。

### 修复总评

六项修复**全部属实且实现质量高**，不是表面补丁而是正确的架构级修复（同源 fd、分层钉值、fail-closed）。selftest 7887 PASS 的覆盖面可信。

---

## 二、新发现问题

### 新发现 1 —— 高：终端转义注入面广泛存在（已动态实证）

**实证**：在 `/tmp` 下创建文件名含 ANSI 转义序列的文件（`evil\033[31mINJECTED\033[0m.txt`），运行 `forensics timeline`，文件名中的转义序列**原样到达终端**，可改写终端显示内容。

影响面（攻击者可控数据裸打印到 root 操作者终端）：

- `forensics timeline / find-media / startup`：文件名、路径（攻击者可在竞赛镜像任意位置种植）
- `ops.c`：`ff`/`recent` 打印 raw 路径（`printf("%s\n", child)`）；`who` 打印 utmp user/host 字段；`user` 打印 gecos/shell 字段
- `report.c` 文件报告输出路径（待逐项确认是否全量过 `mask_secrets`，但终端 stdout 路径已确认未过 `sanitize_terminal`）

**关键不对称**：`ui_print_findings`（ui.c）**同时**做了 `mask_secrets()` 和 `sanitize_terminal()`——说明作者知道该威胁，但清洗只应用在 scan findings 一条输出路径上。攻击者利用场景：在竞赛镜像上种植文件名/用户名/gecos 含转义序列的对象，root 操作者运行 forensics/ops 时终端被注入——可用光标控制序列**重写已显示内容**（把 FAIL 伪造成 PASS、隐藏证据行）、或在支持标题序列的终端上污染窗口标题，极端终端上历史上有更严重的利用面。

建议：把 `sanitize_terminal()` 收敛为**所有** stdout 打印路径的统一出口（或至少在 forensics/guesser/ops/report 的每个 printing helper 入口应用），而不是只在 ui.c。文件报告（HTML/JSON/txt）输出同样需要对各自格式做上下文转义。

### 新发现 2 —— 中：恶意 profile 自动选择可静默绕过 baked 钉值的画像层（已动态实证）

Critical-1 修复守住了 `[core]` 层，但**画像（profile）层没有等价防护**。动态验证：

```
# CCS_AUDIT_PROFILES_DIR 指向含合法 profiles-only 文件的目录：
[profiles.zz-evil]
fix_tier = full
disabled_checks = users, admins, firewall, sshd
```

结果（baked artifact）：

```
selected_profile: zz-evil
candidate: cp-debian ... matched=no
candidate: zz-evil ... matched=yes        ← 无 detect 条件 = 永远命中
fix_tier: cp-core (source: baked)          ← [core] 钉值守住了 ✓
effective_disabled_checks: users admins firewall sshd (source: builtin-template)  ← 画像层失守 ✗
```

攻击链条成立的原因：

1. 无 detect 条件的 profile 按设计永远命中（empty AND = true）；`generic` 被特判排除，但**其他**无 detect profile 不参与排除。
2. 攻击者完全控制模板文件，可构造任意深继承链（chain_len 决定优先级），在真实 Debian 目标上赢过 cp-debian。
3. baked 钉值只钉 `[core] disabled_checks`（空），**画像的 effective disabled_checks 是独立概念，不在钉值范围内**。
4. **scan/report 输出完全不提及当前选中的 profile**（已核实 main.c/report.c 无此输出）——只有特意运行 `show-config` 才能看到。操作者无任何信号发现画像被替换。

触发条件与缓解：

- baked 形态需要 `CCS_AUDIT_PROFILES_DIR` 在场（env 被设计为"显式意图"通道，优先级高于 baked——这是文档化的有意设计）。但环境变量与 `--config` 有本质区别：env 是**持久的隐性环境状态**（可存在于共享 playbook、wrapper 脚本、CI 环境、被污染的 shell 配置中），而非每次调用的显式动作。
- **非 baked 形态**（`make` 默认产物同时包含原生二进制与未 bake APE）**不需要 env var**——exe 旁 `profiles/` 目录直接生效，画像注入零门槛。虽然文档定性为"dev only"，实际分发中两者都会被构建。
- 缓解因素：报告会诚实标注 `[DISABLED]`（实测 4 项 DISABLED 可见），操作者仔细审查汇总行可发现；但竞赛场景操作者预期"跑一遍全绿"，容易忽略。

建议：

1. baked artifact 在场时，`CCS_AUDIT_PROFILES_DIR` 应触发**醒目警告**（stderr + report 头部）或直接拒绝，与 baked 信任模型一致——baked 的意义就是自包含。
2. scan/report 输出头部应始终显示 `selected_profile` 及其来源（baked/builtin-template/explicit），让画像替换可见。
3. 无 detect 条件的 template 来源 profile 应像 `generic` 一样被排除出自动选择（只能显式 `--profile` 选中）。
4. 考虑给 baked 配置加可选的画像层钉值（如 `allowed_profiles` 白名单）。

### 新发现 3 —— 低：若干次要问题

1. `src/engine/posix.c` `run_argv`：第二个 `pipe()` 失败路径未关闭第一个 pipe 的 fd（泄漏 2 个 fd，进程短命，影响极小）。
2. 模板/explicit 配置路径打开前无 `S_ISREG` 检查：指向 `/dev/zero` 等设备文件可致解析层内存耗尽（需要控制配置路径指向，威胁前提较强）。
3. `sed -e` 快照登记启发式把 sed 表达式当文件路径快照——无害但不精确，说明备份登记的路径识别是启发式的，修复动作覆盖新命令时需人工核对。
4. `userdel -r` 等账户类修复作用于攻击者塑造的数据（伪造家目录指向共享/系统路径时，`-r` 删除面扩大）——这是加固工具固有的修复面风险，建议对账户删除类修复在事务层增加家目录真实性校验（属加固建议而非漏洞）。
5. fix-report 声称测试残留 `/tmp/ccs-cwdtest2-injected-out2` 已清理，实际仍存在（13:39 创建）——说明前序验证的部分动态测试可能未真正执行到位，本复审的动态验证均为重新独立执行。

---

## 三、前序审查/修复报告中确认的残余限制（复述，未重复验证）

- Windows 侧信任链未修（文档化承认，Windows 真实修复默认禁用门已在 main.c 核实存在：`windows_fix_guard` + `--experimental-windows-fix`）
- `auto` 一键修复授权门（`auto_fix_authorized` 须 baked/explicit 来源）已在 main.c:1015-1045 核实，实现正确
- `/tmp` nofollow 缺口、行解析截断标记、`sv_push` 溢出模式、HMAC 未实现——均如实披露
- macOS 非目标平台（本复审动态验证在 macOS 上进行，仅用于攻击面验证，不构成平台支持结论）

## 四、总体结论

六项修复真实有效、架构正确，Critical-1 的三层纵深防御经受住了对抗性动态测试。但本次复审发现**修复集中在 `[core]` 层，画像层与终端输出层存在同族的未覆盖攻击面**：

- 画像层（新发现 2）：baked 信任模型没有延伸到 profile 选择，且无 detect profile 的自动命中设计被武器化；scan 输出对画像选择完全无可见性。
- 终端输出层（新发现 1）：`sanitize_terminal` 存在但未推广到 scan findings 之外的输出路径，攻击者可控的对象名/用户名/文件名可注入 root 终端。

两者都建议在下一里程碑处理；在修复前，竞赛环境使用建议：(1) 只用 baked artifact 且确保环境无 `CCS_AUDIT_PROFILES_DIR`；(2) 扫描后核对汇总行 DISABLED 计数是否为 0；(3) 对 forensics/ops 输出不要直接肉眼信赖终端显示，重定向到文件后用编辑器检查。
