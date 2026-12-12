# 深度审查结论

项目整体工程质量明显高于一般脚本型 CyberPatriot 工具：有明确的信任边界、schema 校验、bake 白名单、事务快照、输出脱敏、终端控制字符净化、子进程环境净化、命令超时与输出上限，而且大量既有高危问题已经在代码中留下针对性修复与回归测试。

但当前仍不适合直接认定为“生产可信/一键满分工具”。核心原因有四类：
1. **仍有一个已动态验证的高危文件覆盖漏洞：`pack -o` 会跟随符号链接。**
2. **存在一个明确的内存越界读风险： malformed JSON 可触发越界访问。**
3. **“事务可回滚”的语义并不覆盖递归删除、账户/服务/包管理等不可逆动作。**
4. **Windows 与真实比赛镜像验证仍不足；当前大量正确性信心来自假根、文本解析器和单元测试。**

---

# 三、中危问题

## M1. `pack` 缺少默认表/回落画像时只是警告，仍产出不完整 artifact

位置：[main.c:1494-1515](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/main.c)

当前逻辑：

- 找不到 `fix_tier_defaults.conf`：只警告；
- 找不到 `profiles/generic.conf`：只警告；
- 只要 `allowed_profiles` 没有显式声称包含 generic，仍可 bake 成功。

我动态验证过：在隔离目录用最小合法配置打包，退出码为 0，同时出现：

```text
pack：警告：未找到 fix_tier_defaults.conf
pack：警告：未找到零匹配回落画像 generic.conf
```

### 影响

产出的 artifact 表面“pack 成功”，但靶机行为会与完整 artifact 不同：

- fix tier 语义依赖代码内兜底；
- 零匹配时可能没有 profile；
- 操作者很容易只看见成功行，忽略警告。

这违背了“单文件复制到靶机后行为确定”的目标。

### 修复建议

P1：

- 默认缺任一关键嵌入文件即 fail-closed；
- 如确有开发场景需要不完整 artifact，增加显式：

```sh
pack --allow-incomplete-artifact
```

- `pack --validate-only` 对缺失关键嵌入件也应返回非零，或至少返回单独状态码并在输出中标为 `INCOMPLETE`。

---

## M2. 事务模型无法覆盖递归删除与多类系统状态变更

不可逆识别逻辑：[txn.c:1677-1685](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/core/txn.c)

代码明确写明：

> 标为不可回滚只影响 dry-run/日志的明示，不改变执行语义。

实际仍存在递归删除调用：

- Web 根高危文件在隔离不可用时直接 `rm -rf`：[checks_v1.c:2948-2960](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/vendor/linux/checks_v1.c)
- SSH `AuthorizedKeysCommand` 相关目录直接 `rm -rf /etc/ssh/keys`：[checks_v1.c:4422-4429](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/vendor/linux/checks_v1.c)

### 影响

这与“每项独立事务，失败回滚”的直觉理解有差距：

- 文件级 snapshot 能覆盖普通文件改写；
- 但递归目录树删除无法靠当前快照粒度完整恢复；
- 账户、服务、包管理、防火墙、挂载变更也只能部分逆向，不能保证恢复原状。

### 缓解因素

默认 CP baked artifact 中：

- `destructive=false`
- `quarantine_enabled=true`
- `auto_fix_authorized=false`

所以这不是默认一键触发路径。问题主要出现在用户显式打开 destructive/aggressive 档位后。

### 修复建议

P1：

1. 所有删除优先强制 quarantine；`quarantine_enabled=false` 时禁止递归删除，除非额外显式确认。
2. 对 `rm -rf` / `chmod -R` / `chown -R` / `find -exec` 设置更高等级的确认门，而不是只在日志中标注。
3. 如要支持目录级回滚，应做受限目录树快照：
   - 文件数上限；
   - 总字节上限；
   - 超限拒绝执行；
   - 绝不无界备份用户目录。
4. UI 文案把“事务”改成更准确的“文件级快照 + 部分服务逆向恢复”。

---

## M3. Windows 正确性仍主要是“未真机验证”

CI 自己已经明确承认：[ci.yml:11-19](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/.github/workflows/ci.yml)

关键点：

- Windows CI 做构建、部分只读 scan、纯函数测试；
- Windows fix 真机执行不在 CI；
- APE 在 Windows 上的实际加载与 Defender 行为不在 CI；
- 注册表 ACL、重解析点、服务恢复、PowerShell 编码等核心语义缺少真实 Windows 11/Server 验证。

这不是代码风格问题，而是项目目标层面的最大正确性风险：Windows 是主要目标平台之一，但目前很多结论仍是“按 API 预期写出”。

### 修复建议

P0/P1：

- 把 M7 真镜像验收作为 release blocker。
- 至少建立两类 VM 快照测试：
  1. Windows 11 干净镜像；
  2. Windows Server 典型角色镜像。
- 每个高风险项至少验证：
  - scan 判定；
  - dry-run 输出；
  - fix 后实际状态；
  - undo/rollback 后状态；
  - Defender/SmartScreen 行为。
- 所有当前“未验证”注释集中到 release checklist，不允许隐含通过。

---

## M4. artifact 的 isolated selftest 不可作为交付验证依据

在隔离空目录运行当前 artifact：

```sh
./ccs-audit-cp-debian.com selftest
```

结果：

```text
退出码 112
selftest 总计：主 FAIL 0 + 扩围/win/compat/M1/M2 FAIL 112 = 112
```

失败主要分两类：

1. 依赖源码树中 `configs/profiles/win11.conf`、`fix_tier_defaults.conf` 等文件；
2. macOS/非 Linux 平台上仍有一些硬断言期望 `OS_LINUX`。

同时总汇总行显示 `SKIP 0`，但各子组明明有 `SKIP 2/3/4/5/8`，汇总口径也不一致。

### 影响

- 这不代表 artifact 扫描逻辑失效；
- 但说明 `selftest` 不能作为“单文件 artifact 在任何机器上自检”的依据；
- 操作者若在靶机上运行 selftest，会得到大量误导性失败。

### 修复建议

P2：

- 把 selftest 分成：
  - `selftest-runtime`：不依赖源码树、可在 artifact 内运行；
  - `selftest-source`：依赖完整源码树；
  - `selftest-platform-linux/windows/bsd`。
- artifact 内要么嵌入测试所需 fixture，要么显式跳过。
- 汇总行正确累计 SKIP。
- 非支持平台应在开头直接输出“平台不支持，selftest 不适用”，不要继续跑硬编码 Linux 断言。

---

# 四、低危/工程质量问题

## L1. macOS “清晰 fail-fast”实际发生得太晚

Makefile 的 Darwin 检查在链接目标 `$(BIN)` 内：[Makefile:183-194](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/Makefile)

但对象文件会先于链接编译。因此本机实测：

```text
gmake gcc
```

先在 `src/util.c` 编译阶段报：

```text
use of undeclared identifier 'O_NOFOLLOW'
call to undeclared function 'flock'
```

然后才失败，没有机会优雅执行 Darwin 提示。

这不是功能漏洞，但与注释中“原生 gcc 目标另有 Darwin 运行时 fail-fast”的设计意图不一致。

修复：把 Darwin 检查前移到 Makefile 解析阶段，或在任何编译前作为 `gcc` 目标第一个依赖执行。

---

## L2. CI 供应链加固仍不完整

CI 未显式设置最小权限：

[ci.yml:22-32](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/.github/workflows/ci.yml)

同时使用浮动 major tag：

- `actions/checkout@v4`
- `msys2/setup-msys2@v2` [ci.yml:80-88](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/.github/workflows/ci.yml)

建议：

```yaml
permissions:
  contents: read
```

并将第三方 action pin 到 commit SHA。

---

## L3. cosmocc 校验体系已改善，但信任根仍是“自测哈希”

`tools/cosmocc/VERSION` 明确写明上游没有官方 sha256，当前哈希是开发者下载后实测值：[VERSION:7-14](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/tools/cosmocc/VERSION)

这比未固定版本好很多，但仍有两层残余风险：

1. 哈希不是上游签名/官方校验值；
2. 工件发布没有签名或透明日志/attestation。

建议：

- 若上游无官方哈希，至少保留下载时间、下载者、独立复核记录；
- release artifact 增加 Sigstore/cosign 或 GPG 签名；
- GitHub release 使用 artifact attestation；
- manifest 中记录构建 CI run id，而不仅是 host/compiler。

---

## L4. 当前源码目录不是 git 仓库，溯源仍不完整

manifest 中有：

```json
"source_commit": "ac22440f5d4a4c16caa5ebf1a72010193fbb5f11",
"source_dirty": "clean"
```

但本地 `/Users/qiao/Downloads/ccs-kit-v3 4/ccs-kit` 不是 git 仓库，无法用本地 `.git` 验证该 commit 与工作树的对应关系。

好处是：`source_tree_sha256` 已与当前树匹配，能证明 artifact 对应当前文件内容。
不足是：无法审查提交历史、变更责任人、曾删除的密钥或大文件。

建议：交付时保留只读 git bundle 或 source archive + commit metadata。

---

# 五、做得比较好的部分

这些设计值得保留：

1. **baked artifact 的信任边界**
   `/zip/ccs-audit.conf` 存在时禁止环境/CWD 模板注入，并有 `allowed_profiles` 白名单。

2. **schema 校验不是摆设**
   未知键、placeholder、非法 inherits、危险组合都会拒绝 bake，本轮已动态验证。

3. **scan 默认只读边界基本可信**
   `cmd_empty` 需要配置开关和本次 CLI 二次确认，项名与输出都有 `[executes shell]` 标记。

4. **输出目录信任检查**
   scan 输出目录要求真目录、非 symlink、属主正确、非组/他人可写：[main.c:536-565](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/main.c)

5. **forensics 输出防 symlink**
   与 `pack` 形成鲜明对比，说明项目已有正确实现模板。

6. **子进程执行环境净化**
   `PATH` 固定、清掉 `LD_PRELOAD`/`LD_LIBRARY_PATH`/`BASH_ENV`/`IFS` 等，且有超时、进程组终止、输出上限：[posix.c:82-108](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/engine/posix.c)

7. **终端与报告安全处理**
   findings 会脱敏并剥离 ANSI/控制字符，降低日志注入和终端劫持风险。

8. **事务文件写实现较成熟**
   同目录临时文件、fsync、rename、父目录 fsync、xattr/mode/owner 保留、nofollow 变体，都比普通脚本稳健。

9. **账户删除家目录守卫**
   `userdel -r` 前会检查家目录是否在 `/home` 下、是否符号链接，能防一类扩大删除面攻击：[txn.c:2481-2489](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/core/txn.c)

10. **forensics walk 已有资源界**
    深度 12、文件数 20000、单文件扫描 4MiB、结果数限制，避免完全无界递归扫描：[forensics.c:55-60](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/core/forensics.c)

---

# 六、优先级修复路线图

## P0：发布前必须修

1. **修 `pack -o` symlink 覆盖**
   - nofollow/atomic output；
   - 加回归测试；
   - 复用 forensics 的输出安全思路。

2. **修 `json_upsert_in_object` NULL/越界读**
   - 先判空再计算 index；
   - 加 malformed JSON ASan 测试。

3. **完成真实 Windows 验证**
   - 至少验证高风险 fix、undo、注册表 ACL、重解析点、Defender 行为；
   - 不允许只凭 fake root/文本 parser 认定 Windows 语义正确。

4. **明确事务边界**
   - 所有不可回滚操作在 UI 中突出显示；
   - 递归删除默认禁止或强隔离。

## P1：进入比赛使用前应当修

1. `pack` 缺关键嵌入件默认 fail-closed。
2. 对递归删除/递归权限修改加额外确认门。
3. CI 最小权限 + action pin SHA。
4. release artifact 签名/attestation。
5. 建立 Linux 容器内可重复构建与 selftest 证明。

## P2：工程成熟度提升

1. 拆分 artifact/runtime selftest 与 source-tree selftest。
2. 修正 selftest SKIP 汇总。
3. 修正 macOS fail-fast 时机。
4. 保留 git bundle 或可验证源码溯源。
5. 为 forensics report/chains 增加全局时间预算，避免多个子命令重复大范围遍历造成慢扫描。

---

# 最终判断

这个项目不是“粗糙危险脚本”，相反，它已经具备相当多的安全工程意识；许多历史上严重的问题也确实被修掉了。当前最主要的问题不是整体架构错误，而是：

- 少数遗漏路径破坏了自身建立的信任边界；
- 内存安全和不可逆操作边界还不够严；
- 真实平台验证落后于代码量与功能宣称。

如果只能先做三件事，我建议按顺序做：

1. **立即修 `pack -o` symlink 覆盖。**
2. **立即修 malformed JSON 越界读。**
3. **暂停把 Windows fix/undo 当作已验证能力宣传，先完成真实镜像 M7 验收。**

## 一、本轮实际验证结果

### 已验证为正常/有效的部分

- `dist/ccs-audit-cp-debian.com` 的 sha256 为
  `7ff75bd6e98ffee9ff8cd49fd56bc27d3d97e6fd25796d887b1e4bb6e6d261e7`，与 `dist/manifest.json` 一致。
- baked 配置哈希与 `configs/cp-debian-baked.conf` 一致。
- artifact 内嵌条目完整：
  - `ccs-audit.conf`
  - `ccs-audit.cp`
  - `fix_tier_defaults.conf`
  - `profiles/debian12.conf`
  - `profiles/general-linux.conf`
  - `profiles/generic.conf`
- 此前已复核：`source_tree_sha256` 与当前源码树一致，说明 artifact 确实对应当前源码。
- 在 macOS 上直接运行 artifact 扫描会正确失败关闭：拒绝把不支持平台当 Linux 扫。
- `CCS_AUDIT_PROFILES_DIR` 注入 baked artifact 会被拒绝，说明 baked 信任边界生效。
- schema 负向测试均按预期拒绝：
  - 未知键：拒绝 bake
  - `destructive=true + quarantine_enabled=false + 自动删除`：拒绝 bake
  - `CHANGEME` placeholder：拒绝 bake
- 未发现硬编码密钥、API token、私钥、GitHub token、云密钥等明显泄露；但这只是基于正则/模式扫描，不等价于完整秘钥审计。

### 受环境限制未能完成的部分

- 本机 Docker 连接卡住，Podman machine 未初始化，因此没有在 Linux 容器里独立跑完整 `make selftest`。
- macOS 原生构建本身不受支持；尝试后确认无法编译。
- 因而 `manifest` 中的 `"selftest 总计 ... FAIL 0"` 是构建时记录，本轮未能在 Linux 上独立复现。

---

# 二、高危问题

## H1. `pack -o` 跟随符号链接，可覆盖任意文件

位置：[main.c:1841-1851](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/main.c)

`pack` 直接执行：

```c
cp selfpath outp
chmod(outp, 0755)
zip ... outp ...
```

没有任何：

- `lstat`/`O_NOFOLLOW` 检查
- 输出父目录信任检查
- 临时文件 + 原子 rename
- 对既有符号链接的拒绝逻辑

我做了动态验证：

```text
echo SENTINEL > victim.txt
ln -s victim.txt out.com
./a.com pack good.conf -o out.com
```

结果：

- `pack` 成功，退出码 0
- `out.com` 仍是指向 `victim.txt` 的符号链接
- `victim.txt` 被覆盖成约 6.3MB 的 APE 可执行文件
- 原文件内容完全丢失

即：

```text
out.com -> victim.txt
victim.txt = MZqFpD... 6385055 bytes
```

### 影响

如果 root 或高权限用户在攻击者可写目录中执行默认：

```sh
ccs-audit.com pack config.conf
```

攻击者可预置：

```text
./ccs-audit-packed.com -> /etc/passwd
```

或其他敏感文件，从而造成任意文件覆盖。

这不是理论问题，已经实测复现。

### 为什么更严重

项目其他模块已经意识到同类风险。例如 forensics 报告输出专门实现了 nofollow 打开，拒绝符号链接：[forensics.c:5328-5356](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/core/forensics.c)

说明这是 `pack` 路径的遗漏，而不是项目威胁模型中明确接受的残余风险。

### 修复建议

P0：

1. 不直接把用户给定输出传给 `cp`/`zip`。
2. 在输出父目录内创建 `mkstemp` 临时文件。
3. 写完、校验完后 `rename` 到目标。
4. rename 前 `lstat` 检查目标：
   - 若存在符号链接则拒绝；
   - 或显式设计 `--force` 才允许替换。
5. 对父目录做与 output dir 类似的信任检查：
   - 真目录；
   - 非符号链接；
   - 属主可信；
   - 非组/他人可写，或明确声明只防本地低权限攻击者。
6. 增加回归测试：预置 symlink 时 `pack` 必须失败且目标内容不变。

---

## H2. malformed JSON 可触发越界读

位置：[checks_v1.c:5494-5500](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/vendor/linux/checks_v1.c)

问题代码：

```c
size_t root_open = (size_t)strchr(s, '{') - (size_t)s;
int root_close_i = json_match_brace(s, root_open);
if (!strchr(s, '{') || root_close_i < 0) return NULL;
```

如果 `strchr(s, '{')` 返回 `NULL`：

1. `root_open` 变成无意义巨大整数；
2. 在检查 `strchr` 是否为 NULL 之前，已经调用 `json_match_brace(s, root_open)`；
3. `json_match_brace` 第一行即访问 `s[open]`；
4. 因此发生越界读。

触发路径：[checks_v1.c:5712-5721](file:///Users/qiao/Downloads/ccs-kit-v3%204/ccs-kit/src/vendor/linux/checks_v1.c)

当 `/etc/firefox/policies/policies.json` 或 `/etc/firefox-esr/policies/policies.json` 存在、但内容不含 `{` 且缺少 `PopupBlocking` 时，`json_upsert_in_object()` 会被调用。

### 影响

当前最直接后果是：

- root 进程崩溃；
- 修复流程中断；
- 在部分 allocator/libc 环境下行为不可预测。

由于文件通常位于 `/etc`，普通用户默认不能直接写，因此这不是最容易被低权限用户利用的漏洞；但比赛镜像本身可预置异常文件，安全工具也不应依赖输入文件“应该合法”。

### 修复建议

P0：

```c
const char *openp = strchr(s, '{');
if (!openp) return NULL;
size_t root_open = (size_t)(openp - s);
int root_close_i = json_match_brace(s, root_open);
if (root_close_i < 0) return NULL;
```

同时：

- 为“无 `{`”“未闭合字符串”“嵌套损坏”“键名出现在字符串值里”添加 ASan 回归测试。
- 中长期建议不要继续手写 JSON 编辑器；至少把 JSON 解析与文本编辑分离，先完整 validate，再做最小 patch。
