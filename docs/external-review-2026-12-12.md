# 外部审查报告归档（2026-12-12）

来源：用户上传文件（实际 UTF-8 文本，未运行）；23919 B；sha256 9e23f5c49b837d1794e8491d6c1d93a6f988903f8b548af9dd728281d8849b93。以下为原文原样归档，逐条回应见 docs/fix-report-2026-12-12s.md 外部审查回应节。

我发现本机已有一台用于验证的 Lima VM（`ccs-verify`），但其 guest agent 已失效、SSH 无响应；我会先重启这台 VM，用它做 Linux 构建与自检验证，同时继续做静态审查。# ccs-kit v3 / ccs-audit 深度审查报告

审查对象：`/Users/qiao/Downloads/ccs-kit-v3 6/ccs-kit`  
审查方式：静态审查 + Debian 12 aarch64 Lima VM 中真实构建、运行与自检验证。  
注意：**我没有修改项目源码**。

## 一、总体结论

这是一个安全意识很强、工程文档异常丰富、修复历史非常完整的项目。代码中能看到大量针对真实事故教训做的防线：PAM 锁死防护、SYSVOL/NETLOGON 保护、命令注入隔离、配置信任分层、终端输出净化、symlink/hardlink 防护、 destructive/quarantine 门控、单实例锁、dry-run 语义、baked artifact 安全钉值等。

但当前状态仍**不适合作为正式比赛/生产交付版本**。核心原因不是单个代码缺陷，而是以下三点的组合：

1. **Windows 目标平台没有可运行产物**：现有 `cp-win11` / `cp-server2022` `.com` 明确不是 Windows 可执行修复工具。
2. **当前源码的构建与自检结果无法复现项目文档/manifest 中的“0 FAIL”结论**：我在 Debian 12 aarch64 VM 中实测普通用户 selftest 15 个 FAIL，root selftest 10 个 FAIL。
3. **发布链路与供应链证明仍不完整**：CI 从未真正跑通、产物内含测试代码与测试注入点、`source_tree_sha256` 没覆盖全部实际构建输入、cosmocc 哈希是“自测哈希”而非上游信任根。

因此我的结论是：

> Linux 侧已经有相当扎实的安全设计基础，但当前工程应标记为 **experimental / release candidate blocked**。  
> 在完成真实平台矩阵验证、修复 selftest 可复现性、拆分生产/测试构建、完成 Windows 原生构建前，不应把现有 artifact 当作可交付版本。

---

# 二、本次独立验证结果

## 2.1 验证环境

- 宿主机：macOS
- 验证机：Lima VM `ccs-verify`
- Guest：Debian 12 aarch64
- 编译器：GCC 12.0
- Make：GNU Make 4.3
- 项目被完整复制到 VM 内 `$HOME/ccs-review-current` 后验证，避免 macOS 挂载语义干扰。

这不是目标 CP 镜像的精确复刻，尤其架构是 aarch64 而不是常见 x86_64；因此我不能据此断言 x86_64 必然同样失败。但它足以证明：**当前测试结论具有明显环境耦合，项目文档中的“selftest 0 FAIL”不是无条件可复现属性。**

## 2.2 构建验证

执行：

```sh
make clean
make -j4 gcc
```

结果：

- 构建退出码：0
- 生产源码未出现致命编译错误
- 但测试文件出现 `-Wdangling-pointer` 警告

进一步用 CI 同款 `-Werror` 验证单个文件：

```sh
gcc ... -Werror -c tests/selftest_fix20261212p_a.c
```

结果失败：

```text
tests/selftest_fix20261212p_a.c:810:17:
error: dangling pointer to ‘c’ may be used
[-Werror=dangling-pointer=]
```

CI 明确要求“警告即失败”并使用 `-Werror`：[ci.yml:101-112](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/.github/workflows/ci.yml)

因此至少在该 Debian/GCC 环境下，**CI 的 Linux 构建不可通过**。是否与 GitHub Actions x86_64 Ubuntu 完全一致尚不能断言，但这已经说明“CI 可过”没有被独立证实。

## 2.3 静态分析验证

我对 `src/**/*.c` 全部执行了 GCC analyzer：

```sh
gcc -fanalyzer -fsyntax-only ...
```

结果：

- `src` 生产源码：0 个 analyzer warning/error

这是一个正面结果，但不代表没有逻辑漏洞；`-fanalyzer` 对跨模块状态机、平台语义和配置驱动行为覆盖有限。

## 2.4 selftest 实测

### 普通用户

```sh
./ccs-audit selftest
```

结果：

```text
rc=15
selftest 总计：主 FAIL 1 + 扩围/win/compat/M1/M2 FAIL 14 = 15
```

典型失败包括：

- `test_vendor_extended:1932`：`PKG_INSTALL` / `unattended-upgrades` 排队断言失败
- `test_profile_override_effective:773-775`：`cp-mint` profile 加载失败
- `test_fixtier_production:732-738`：`cp-mint` / fix tier 断言失败
- `test_sshd:379,382`：sshd `Match User` 相对位置与复扫断言失败
- `test_bsd_sshd_match_all:636-640`：BSD sshd fix 未收敛
- `test_root_keys_cron_perms:451,453`：root authorized_keys 测试 key 未移除

### root

```sh
sudo ./ccs-audit selftest
```

结果：

```text
rc=10
selftest 总计：主 FAIL 2 + 扩围/win/compat/M1/M2 FAIL 8 = 10
```

典型失败包括：

- `test_vendor_extended:1518`：预期 `userdel mallory` 排队但未出现
- `test_vendor_extended:1932`：`unattended-upgrades` 安装动作未按预期排队
- `test_cp19_q03_users:411`：精简到合法用户后 `users` 仍未 PASS
- `cp-mint` 相关 profile/fix_tier 失败仍出现

这些失败中有一部分可以解释为**有意的宿主平台防线**：VM 是 Debian，测试却显式加载 `cp-mint`，当前实现会拒绝跨平台画像。但不是所有失败都能用这个解释，尤其：

- `userdel mallory` 未排队
- `users` 合法夹具不 PASS
- `unattended-upgrades` 未排队
- BSD sshd / root keys 修复不收敛

这些应视为**高风险未分诊正确性信号**，不能直接当作环境噪声忽略。

## 2.5 CLI smoke 实测

在 Debian VM 中：

```sh
./ccs-audit list-checks --platform linux
```

输出约 122 个 Linux 检查项。

```sh
./ccs-audit scan --json --quiet
```

结果：

- 退出码 2：符合“存在 FAIL”语义
- stdout 是合法 JSON
- JSON 顶层 list 长度 273
- stderr 正常输出 selected profile 与报告路径

说明基本 CLI/JSON 通道可用；至少没有发现 scan JSON 直接损坏的问题。

## 2.6 dist artifact 校验

四个 manifest 中的 artifact sha256 均与本地文件实际 hash 匹配：

- `dist/ccs-audit-cp-debian.com`
- `dist/ccs-audit-cp-mint.com`
- `dist/ccs-audit-cp-server2022.com`
- `dist/ccs-audit-cp-win11.com`

我也按 Makefile 的算法重新计算了 `source_tree_sha256`，结果与 manifest 中记录一致：

```text
fde2cd7cd561388c8cb56684b4ba924a07a7958e36519064ca765c7cd8993089
```

这说明：

- 当前目录里的 artifact 与 manifest 没有明显被替换
- manifest 的 hash 计算过程至少自洽

但后文会说明：这不等于完整供应链证明。

---

# 三、正面发现

## 3.1 PAM 续行/孤儿行 P0 修复似乎已经进入当前源码

deep12 中的 `C-P0-1` 是极危险的 PAM 锁死问题。当前 `checks.c` 已明确把 PAM 物理行拼接为逻辑行，并说明注释行续行也按 libpam 语义处理：[checks.c:268-292](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/vendor/linux/checks.c)

同时文件中有多处“重写为逻辑行，不留孤儿行”的实现说明，并围绕 faillock 建立了布局解析、生效参数求值、account 段拦截与锁死路径保护：[checks.c:2537-2557](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/vendor/linux/checks.c)

`ccs_usable_admin_path()` 也已被多个高风险账户操作调用，用于避免把最后可用管理员路径锁死：[checks.c:1785-1866](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/vendor/linux/checks.c)

结论：**从静态实现看，原 P0 已被系统性处理**。但由于 selftest 当前环境不绿，我不会把它标记为“已完全验证”。

## 3.2 SYSVOL/NETLOGON 域控保护已进入当前源码

Windows Server 侧有明确的 `win_server_sysvol_guard` 检查，且 fix 恒返回 2，绝不自动删除或修改 ACL：

[checks_server.c:1918-1922](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/vendor/windows/checks_server.c)

普通 Windows share 检查也把 `SYSVOL`、`NETLOGON`、`print$`、`IPC$`、`ADMIN$` 纳入保护名单：[checks.c:2191-2203](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/vendor/windows/checks.c)

结论：deep12 的 `B-P0-1` 在当前源码层面有针对性防线。仍无法在 Windows 真机验证。

## 3.3 命令执行模型的注入面控制较好

生产 fix 动作已统一走 argv 形式的 txn steps，注释明确说明删除了静态 shell 命令入队接口，shell 元字符不会被 shell 解释：[txn.c:2720-2727](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/core/txn.c)

唯一保留的 shell 字符串执行路径是 custom `cmd_empty`，并且具有双重门控：

1. 配置 `[core] custom_allow_cmd_empty=true`
2. 本次运行显式 `--allow-cmd-empty-shell`

这是合理的 fail-closed 设计。

## 3.4 文件写入、输出目录与实例锁设计较成熟

项目中有多层防护：

- `ccs_fopen_nofollow()` 拒绝 symlink/hardlink/非常规文件
- 输出目录要求当前用户所有、非 symlink、非组/他人可写
- pack 输出父目录有信任校验
- 单实例锁在 POSIX 下使用 owner/mode/link count/flock 检查
- baked artifact 下 ambient 配置被抑制或显式标记来源

这些都属于真实生产工具应有的安全边界，说明作者不是只在做“功能正确”，而是在认真处理 root 工具最常见的本地提权/文件劫持风险。

## 3.5 UFW、sshd、Include/Match 等 deep12 问题有大量修复痕迹

当前代码已经能看到：

- UFW `Default:` 行按 incoming/outgoing/routed 分项解析
- sshd_config 支持 Include 展开
- Linux `svc_config` 中针对 Match 块有 insert-before 逻辑
- BSD sshd 也有 `Match all` 覆盖语义处理

尤其 Linux 侧对“键缺失时追加到文件尾会落入 Match 块”的问题有明确处理：[checks.c:5632-5667](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/vendor/linux/checks.c)

不过 BSD 相关 selftest 在 VM 中仍失败，见后文 P1。

---

# 四、P0 / release blocker

## P0-1：Windows Server 2022 / Win11 当前没有可交付的原生 Windows 工具

这是最大、最确定的问题，而且项目自己已经如实写入 manifest 生成逻辑：

[cp-manifest-json.py:160-177](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/tools/cp-manifest-json.py)

关键事实：

- `windows_runtime_engine = none`
- `windows_runnable_on_windows = false`
- 当前 `.com` 是 POSIX-only Cosmopolitan APE
- 在 Windows 宿主上会 fail-closed 拒绝执行 Windows 检查
- `win32-syntax-check` 不是 MinGW 构建验证，更不是 Windows 真机验证

影响：

- README 声明的目标平台包括 Windows Server 2022，但实际没有可运行修复工具。
- 如果按文件名把 `ccs-audit-cp-server2022.com` 发给用户，会产生极强误导。
- Windows 侧大量检查项、注册表/策略/防火墙 fix、Domain Controller guard 都没有真实端到端验证。

建议：

1. 发布页和 artifact 文件名必须明确标为 `posix-only` / `not-windows-runnable`。
2. 建立 MSYS2/MinGW 原生构建产物。
3. 至少在干净 Win11 与 Windows Server 2022 VM 中跑：
   - `--version`
   - `scan --json`
   - `list-checks`
   - `fix --dry-run`
   - 快照回滚后的真实 fix 验收
4. 在没有 Windows 真机验收前，不应把 Windows 目标计分能力写进交付承诺。

---

## P0-2：manifest/文档中的 “selftest 0 FAIL” 当前不可复现

四个 dist manifest 都记录：

```text
selftest 总计：主 FAIL 0 + 扩围/win/compat/M1/M2 FAIL 0 = 0
```

但我当前源码实测：

- 普通用户：15 FAIL
- root：10 FAIL

这不是说 manifest 一定造假；它可能是在另一个 x86_64 环境、另一个宿主发行版或另一组依赖下产生的。但问题在于：

> “0 FAIL”没有被描述为环境相关结果，却被写进 artifact manifest 作为发布证据。

更严重的是，manifest 自己也说明 selftest 摘要来自 native BIN，而不是 artifact 本体：[cp-manifest-json.py:191-197](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/tools/cp-manifest-json.py)

影响：

- artifact 的发布证明强度不足。
- 当前任何使用者都无法根据 manifest 判断 artifact 是否会在自己的目标平台上通过同等测试。
- 失败测试里包含账户删除、用户基线、sshd 修复、authorized_keys 清理等高风险安全功能信号，不能简单归为“测试环境噪声”。

建议：

1. 先固定权威验证矩阵：
   - Debian 12 x86_64
   - Mint 21 x86_64
   - Windows Server 2022
   - Win11 仅训练参考
2. 每个平台记录：
   - 架构
   - 内核/glibc
   - GCC 版本
   - 是否 root
   - 是否干净 VM
   - exact command 与日志 hash
3. selftest 必须做到宿主事实可注入/可隔离，不能依赖“当前机器恰好是什么发行版”。
4. manifest 应同时记录：
   - native selftest 结果
   - artifact runtime selftest 结果
   - 目标平台 smoke 结果
   - 测试环境指纹

---

# 五、P1 高优先级问题

## P1-1：测试代码存在指针关系比较 UB，并导致 `-Werror` 构建失败

典型代码：

[selftest_fix20261212p_a.c:803-812](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/tests/selftest_fix20261212p_a.c)

```c
CHECK(c && strstr(c, "pam_pwhistory.so") < strstr(c, "pam_unix.so"));
```

类似问题还存在于：

- [selftest_fix20261212r_a.c:189-198](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/tests/selftest_fix20261212r_a.c)
- [selftest_fix20261212o_c.c:373-383](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/tests/selftest_fix20261212o_c.c)

问题有两层：

1. `strstr()` 若未命中会返回 `NULL`；`NULL` 与对象指针做 `<` 关系比较不是合法的 C 语义。
2. 即使两个指针都非空，只要不能保证指向同一数组对象，关系比较也不是可移植的正确写法。

编译器在这里报的 `dangling-pointer` 可能有一定误报成分，但测试表达式本身确实不严谨。

建议改成：

```c
const char *a = strstr(c, "pam_pwhistory.so");
const char *b = strstr(c, "pam_unix.so");
CHECK(a != NULL);
CHECK(b != NULL);
CHECK(a && b && a < b);
```

并统一全库搜索类似模式：

```sh
rg 'strstr\([^;]+<.*strstr' tests src
```

---

## P1-2：selftest 不是 hermetic test，强依赖宿主发行版与运行身份

当前实现会拒绝显式 `cp-mint` profile 在 Debian 宿主加载：[profile.c:1617-1625](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/core/profile.c)

这个防线对生产 fix 是合理的，能防串台修复；但 selftest 没有隔离宿主事实，导致在 Debian 12 VM 上直接出现：

```text
profile: 显式画像 cp-mint 与宿主身份矛盾
(os_release.id=debian ...)，拒绝加载
```

然后一连串 profile/fix_tier 测试失败。

同时，root 与非 root 的 selftest 失败集不同：

- 普通用户：15 FAIL
- root：10 FAIL

这说明测试同时依赖：

- 宿主 distro
- 当前 euid
- 系统命令可用性
- 当前机器真实配置/事实探测

建议：

1. selftest 内显式注入 fake facts，而不是读取宿主 `os_release.id`。
2. 对确需测试 mismatch guard 的用例，单独命名并独立断言。
3. root-only 测试应明确分组，非 root 自动 skip，而不是混入同一总数。
4. CI 应分别运行：
   - non-root selftest
   - root selftest
   - fake-root matrix selftest

---

## P1-3：高风险修复路径存在未解释的 selftest 失败信号

以下失败需要逐条建立最小复现，不能直接定性为生产 bug，但也不应忽略：

1. `userdel mallory` 未按预期出现在 txn dry-run/捕获输出中。
2. `unattended-upgrades` 未按预期进入 `PKG_INSTALL`。
3. CP19 `users` 在合法 alice/bob 夹具下仍不 PASS。
4. BSD sshd Match 场景 fix 不收敛。
5. root authorized_keys 中的测试 key 未被移除。
6. Linux sshd `PermitRootLogin no` 与 `Match User` 的相对顺序断言失败。

这些都落在高风险域：

- 账户删除/保留
- 自动更新
- SSH 登录入口
- root SSH key 清理

建议按以下方式处理：

- 对每个失败添加最小输入、当前输出、期望输出。
- 用 `CCS_AUDIT_ROOT` fake root 完整复现，不依赖宿主机。
- 将“测试错误”与“生产逻辑错误”分开归类。
- 在修复前禁止再声明对应能力“已验收”。

---

## P1-4：生产二进制把大量 selftest 源码与测试注入点一起链接进去

Makefile 明确把大量 `tests/selftest*.c` 链入同一个 `ccs-audit`：[Makefile:217-247](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/Makefile)

并且核心对象也用 `CCS_SELFTEST_BUILD` 编译：[Makefile:297-324](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/Makefile)

这有几个后果：

1. 发布二进制体积膨胀。
2. `selftest` 命令在 production binary 中暴露。
3. 平台注入点、测试 hook、compat 差分测试代码进入交付面。
4. `source_tree_sha256` 即便覆盖 `src`，也无法完整描述实际二进制中包含的测试输入。

注释中说生产 CLI 无入口调用部分注入点，但事实上 binary 明确有 `selftest` 子命令，并且 `main` 会启用 test root hooks。

建议：

- 拆成两个 target：
  - `ccs-audit`：生产二进制，无 tests、无 `CCS_SELFTEST_BUILD`
  - `ccs-audit-selftest`：包含全部测试 hook
- artifact 门禁可以用 selftest binary 做完整测试，再用生产 binary 做 runtime smoke。
- 如果必须保留 `selftest` 子命令，应只在非 release 编译中开启。

---

## P1-5：`source_tree_sha256` 不是完整构建输入哈希

Makefile 当前算法只覆盖：

```sh
src/**/*.c/h/conf
configs/**/*.conf
Makefile
```

对应行：[Makefile:545-545](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/Makefile)

但实际二进制还包含：

- `tests/*.c`
- `tools/cp-manifest-json.py`
- build scripts
- `tools/bootstrap-cosmocc.sh`
- `Containerfile`
- CI workflow
- 可能影响编译的 toolchain 配置

因此当前 hash 是“部分源码树 hash”，不是完整 reproducibility input hash。

建议：

- 把 hash 分成两个字段：
  - `runtime_source_sha256`
  - `full_build_input_sha256`
- 明确列出包含/排除规则。
- 如果继续把 tests 链入 binary，tests 必须计入 runtime hash。

---

## P1-6：cosmocc 供应链信任根仍是自测哈希

`tools/cosmocc/VERSION` 如实说明：

- 上游未发布官方校验和/签名
- 当前 sha256 是下载后自测值
- 下载者未知
- 无独立复核

[VERSION:9-29](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/tools/cosmocc/VERSION)

项目对此很诚实，这是优点；但从供应链角度看仍是高残余风险。

建议：

1. 在第二台机器/第二个网络路径重新下载并复核。
2. 把复核记录、下载时间、下载者、GitHub release asset metadata 固化。
3. 若可能，改用可验证的 upstream release provenance 或 Sigstore/GitHub attestation。
4. CI 不应静默信任本机 toolchain，应输出 cosmocc 路径、hash、版本。

---

## P1-7：CI 设计较完整，但没有真实运行证据

CI workflow 设计上确实包含：

- Linux 构建 `-Werror`
- selftest
- cli-smoke
- list-checks 断言
- Windows MSYS2/MinGW job
- sanitizer job
- macOS cosmo cross-build
- artifact job 与 attestation

但项目自己的 `docs/ci-status.md` 明确说仓库没有 remote、CI 从未在 GitHub Actions 实际跑过。workflow 注释里又提到真实 run cancellation 的经验，这两种口径至少需要同步。

结论：

> 当前 CI 只能视为“未执行过的设计稿”，不能作为质量证据。

建议：

- 建私有 fork 或本地 act runner 先跑通。
- 每次发布附上 run URL、run id、artifact attestation。
- 文档统一“从未跑过 / 曾取消 / 已跑通”的状态口径。

---

# 六、P2 / 中优先级与硬化建议

## P2-1：`path_components_nofollow_ok()` 防的是预置链接，不防实时竞态

实现注释已经诚实说明：校验与使用之间仍有竞态窗口。[pathutil.c](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/pathutil.c)

这不是隐藏 bug，但对 root 安全工具而言仍是残余风险。建议关键写入尽量使用：

- dirfd + `openat`
- `O_NOFOLLOW`
- `fstat` 验证
- 在同一 fd 上完成写入/ chmod

而不是先检查路径字符串再重新打开。

## P2-2：`rm_rf()` 递归深度未设上限

`rm_rf()` 用递归删除目录树：[util.c:573-592](file:///Users/qiao/Downloads/ccs-kit-v3%206/ccs-kit/src/util.c)

如果攻击者能制造极深目录树，理论上可能造成栈耗尽。当前是否可被低权限用户触发取决于调用场景，多数场景可能是 root-owned staging/snapshot；但建议改为迭代式遍历或增加深度限制。

## P2-3：scan 的 JSON 可用性已初步验证，但 schema 仍需文档化

本次 `scan --json` 能产生合法 JSON，但未看到稳定的机器可读 schema 文档。建议补充：

- 顶层类型
- item 字段定义
- status enum
- 版本兼容策略
- 空结果/平台不支持时的行为

这对 CI、评分脚本和后续 diff-scan 很重要。

## P2-4：文档数量很多，但需要“权威状态页”

项目文档非常详细，这是优点；但目前存在多个时间切片：

- deep12 review
- deep13/deep14 fix report
- ci-status
- release-checklist
- manifest 内嵌声明

建议增加一个单一权威页面：

```text
docs/CURRENT_STATUS.md
```

明确：

- 当前已验证平台
- 当前未验证平台
- 当前 selftest 状态
- 当前 release blockers
- 当前 artifact 能/不能做什么

否则后续很容易出现“旧报告说已修、新状态实际未验证”的混淆。

---

# 七、建议的优先修复顺序

## 第一优先级：停止任何正式交付表述

在所有 README、release、manifest、交付说明中明确：

- Windows artifact 不可运行
- 当前 artifacts 是 experimental
- selftest/manifest 证据是环境相关的，不是全平台保证

## 第二优先级：让测试重新变得可信

1. 修复所有 `strstr(...) < strstr(...)` UB。
2. 拆分 root/non-root/宿主耦合测试。
3. 修复或定性当前 10/15 个 selftest FAIL。
4. 在 Debian 12 x86_64 干净 VM 中重跑完整 selftest。
5. 只有在权威环境全绿后，manifest 才能写 `0 FAIL`。

## 第三优先级：拆分生产与测试构建

- production binary 不包含 tests/selftest hook
- selftest binary 独立构建
- artifact 只打生产 binary
- manifest 分别记录生产 binary hash 与 selftest binary hash

## 第四优先级：建立真实目标平台验收矩阵

最低限度：

| 平台 | 构建 | scan | fix dry-run | 真实 fix | 验证 |
|---|---|---:|---:|---:|---:|
| Debian 12 x86_64 | native gcc | 必须 | 必须 | 必须 | 必须 |
| Mint 21 x86_64 | native gcc | 必须 | 必须 | 必须 | 必须 |
| Windows Server 2022 | MinGW/native | 必须 | 必须 | 必须 | 必须 |
| Win11 | 训练参考 | 可选 | 可选 | 可选 | 可选 |

## 第五优先级：供应链收口

- 完整 build input hash
- cosmocc 双人/双机复核
- artifact attestation 覆盖所有 artifact
- 发布包附带可复现构建说明和锁定 toolchain 证据

---

# 八、最终评价

这个项目不是“粗糙脚本拼出来的工具”；相反，它在安全边界、事故复盘、防御性设计方面明显投入巨大。尤其是：

- PAM/faillock 锁死问题
- 域控 SYSVOL/NETLOGON 防护
- shell 注入隔离
- baked config 信任分层
- root 写文件防 symlink 劫持

这些都体现出很高的事故意识。

但当前最大短板是**验证闭环没有跟上实现复杂度**。代码已经非常庞大，检查和修复逻辑深度依赖平台语义，而测试却仍受宿主发行版、root 状态和编译器差异影响。这样的项目一旦测试不可复现，文档里再多的“0 FAIL”也不能作为交付依据。

因此我给出的最终评级是：

- **架构与安全意识：高**
- **Linux 静态实现成熟度：中高**
- **测试/发布工程可信度：中低**
- **Windows 交付能力：当前不具备**
- **综合发布状态：不应正式发布；适合继续作为 experimental release candidate 打磨**
