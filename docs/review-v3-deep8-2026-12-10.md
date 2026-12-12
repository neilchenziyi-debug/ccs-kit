# CCS Kit v3 独立代码与交付审查

**结论：暂缓跨平台自动加固发布。** 随包 Debian 二进制的来源记录一致，在 Debian 12 arm64 可以加载内嵌画像并执行检查。会改变文件的命令仍有两类高风险行为：操作者要求预览时发生真实还原，修复计划会禁用应保留的第三方软件源。只读扫描也存在能影响判分的误报和漏报。M7 验收脚本本身有可复现的阻塞。

审查基线为交付目录中的 `ccs-kit/`，Git bundle HEAD 为 `7feb16a6fa6076ec53d5f0f5059df42aa9259078`。下文行号均相对此目录。优先级按用户影响排列。标注“实测”表示运行过相应入口或标明的组件，“源码”表示沿实现确认，尚无对应平台的端到端结果。

## 一、需要优先修的产品问题

| 优先级 | 问题与证据 | 修复与验收条件 |
|---|---|---|
| 高 · 实测 | **A1　`undo --dry-run` 真实还原文件。** 通用参数解析接受该标志，帮助将其范围标为 fix/auto，undo 分派却没有拒绝。普通用户在专属临时目录运行后，目标文件出现，隔离区原件消失，退出 0。见 `src/main.c:2713`、`src/main.c:2596`、`src/core/txn.c:3993`。 | 为子命令规定可用选项。在支持 undo 预览前直接报用法错误，且必须在任何还原前完成校验。回归测试同时断言目标文件和隔离区状态。 |
| 高 · 实测 | **A2　Debian 安全更新源停用后仍报 PASS。** 临时根含正常主源，唯一安全源是设有 `Enabled: no` 的 deb822 段。真实检查函数输出“Debian 安全源存在”。解析器只保留 URIs、Suites 和 Types，随后直接把套件计入有效源。见 `src/vendor/linux/checks_debian.c:701`、`src/vendor/linux/checks_debian.c:667`。 | 按 deb822 启用状态筛选整段，再计算二进制包源可用性。验证“仅停用”“停用加一个启用”“未写 Enabled”三种配置，并对照 APT 实际读取结果。 |
| 高 · 实测 | **A3　Debian 修复会禁用合法第三方仓库。** 在正常 Bookworm 主源和安全源之外增加一个使用自有 `stable` 套件的供应商源。扫描同时给出“软件源代号不符”和“用户自定义镜像已保留（不修改）”；同一生产检查的 dry-run 排入 1 条 `FS_COMMENT`。该项出厂修复开关为 1。见 `src/vendor/linux/checks_debian.c:614`、`src/vendor/linux/checks_debian.c:936`、`configs/fix_tier_defaults.conf:72`。 | 区分 Debian 发行版镜像和独立供应商仓库。对未明确归类的仓库只提示。验收时检查整个修复队列与源文件字节，已知错误 Debian 源仍须能修。 |
| 高 · 实测 | **A4　隔离区部分不可读时，整轮 undo 漏还原并返回 0。** 普通用户夹具含一个无遍历权限的子目录。undo 完成后，目录内的文件仍在隔离区。列目录失败直接返回 0，父层也忽略删除子目录的失败。见 `src/core/txn.c:4004`、`src/core/txn.c:4010`、`src/core/txn.c:4376`。 | 只将可选隔离根不存在视为无事可做。对已发现目录的访问或遍历错误累计失败，输出未还原的路径，并通过 CLI 返回非零。 |
| 高 · 源码 | **A5　Windows 画像 APE 缺少运行时 Windows 引擎分派。** `cp-artifact-win` 复用与 Debian 相同的 `ccs-audit.com`，改变内嵌配置。Windows 与 POSIX 引擎由编译期宏互斥选择。可在 Linux 运行的 POSIX 版本中，真实平台探测只有 Linux 和三个 BSD 分支，其余映射到 OS_OTHER；scan 对此直接拒绝。见 `Makefile:354`、`Makefile:520`、`src/engine/windows.c:49`、`src/engine/posix.c:757`、`src/main.c:633`。 | 交付已实现的原生 Windows 构建，或为 APE 实现真正的运行时引擎选择。用最终交付的文件在 Windows VM 验证只读 scan 实际走 Windows API，且返回 Windows 检查的结果。当前包只含 Debian APE。 |
| 中 · 实测 | **A6　显式选择其他平台的检查会空跑成功。** Debian 原生 CLI 执行 `scan --only win_defender_status --json --quiet`，输出空数组，退出 0。ID 验证查所有平台，执行阶段只查当前平台。见 `src/main.c:256`、`src/main.c:492`、`src/main.c:708`。 | 区分全局已知与本机可执行。显式请求的检查无法执行时，输出带 ID 的不适用结果或返回用法错误。测试须校验实际执行或解释的 ID 集合。 |
| 中 · 组件实测 | **A7　Windows hosts 检查把行尾注释当作生效映射。** 对打印机映射加上普通文档说明，只有注释提到微软域名，生产判定函数仍返回 1。修复函数复用同一判断并丢弃整行，可能移除有效内网映射。见 `src/vendor/windows/checks.c:1617`、`src/vendor/windows/checks.c:1694`。 | 解析 IP 和主机名字段，剥离注释后按域名边界判定。分别验证匹配的真实映射、仅注释命中及同一行多个别名。判定函数已在 Linux 链接测试，未在 Windows 改写 hosts。 |
| 中 · 实测 | **A8　取证搜索把不存在的显式起点报告为正常零匹配。** 对新临时目录里一个不存在的路径搜索，显示“共 0 处匹配；已扫文件 0”，退出 0。读取目录失败及深度或数量上限也缺少完整性反馈。见 `src/core/forensics.c:621`、`src/core/forensics.c:669`、`src/core/forensics.c:3178`。 | 显式起点不可访问应失败。对子树不可读或命中遍历上限，标为部分结果，分别报告原因与计数。保留此前修好的“跳过单文件后继续遍历”行为。 |
| 中 · 实测 | **A9　报告比对接受损坏的 JSON。** 正常报告与对象末尾多一个逗号的文件作比较，`diff-scan` 返回 0，汇总为未变。解析器消费逗号后允许对象立即结束。见 `src/diff.c:156`、`src/diff.c:170`。 | 要求逗号后必须有下一个成员，同时校验字符串转义和输入结束位置。用标准 JSON 解析器交叉验证测试样本，非法输入必须走退出码 2。 |
| 中 · 源码 | **A10　回滚部分失败时，CLI 仍打印“已按文件级快照还原本项”。** 底层能识别还原失败、保留快照并告警，但结果没有单独传给 fix/auto，两处上层消息无条件宣称已还原。见 `src/core/txn.c:1794`、`src/core/txn.c:3902`、`src/main.c:1069`、`src/main.c:1222`。 | 把动作失败、回滚成功和回滚不完整分别传回。验收时在同一条 CLI 路径上检查最后的摘要、保留快照路径和失败项计数。 |

## 二、构建、发布和验收缺陷

| 优先级 | 证据 | 修复与验收条件 |
|---|---|---|
| 高 · 实测 | **B1　Windows 构建达不到仓库自己的 CI 门槛。** 使用真实 x86_64 MinGW-w64 GCC 16.2.0，默认参数能链接为 PE32+。相同源码使用 Windows job 的 `-Werror` 参数，从头编译得到 34 条错误，涉及 6 个源文件。其中 23 条在 `tests/selftest.c`，其余涉及未使用的函数或变量、带符号比较等。见 `.github/workflows/ci.yml:197`、`src/core/txn.c:460`、`src/vendor/windows/checks.c:1554`。 | 按目标平台编译实用函数和用例，消除类型问题；保留严格构建，再在 MSYS2 runner 上执行 selftest。不能把这次交叉链接成功计为 Windows 运行通过。 |
| 高 · 实测 | **B2　M7 正向验证第 09 步使用两个未注册检查 ID。** 将脚本的 scan 参数交给交付版对应的 Linux 构建，明确报 `required_group_members` 和 `required_software` 不存在，退出 1。必需服务检查也没有执行。见 `tests/m7/run-round.sh:440`。 | 账户组核对采用注册表中的 `group_members`；必需软件需要实际的正向验证实现。准备镜像前先校验每个平台的检查 ID，再核对 JSON 是否覆盖全部预期项。 |
| 中 · 实测 | **B3　QEMU 验收把确实存在的 clean 快照判为缺失。** 在新建的 1 MiB qcow2 上创建 clean 快照，QEMU 11.0.2 的列表显示第二列 TAG 为 clean，行尾是 ICOUNT。脚本匹配行尾的快照名，verify 返回 1。见 `tests/m7/snapshot.sh:166`。 | 使用结构化快照信息，或严格读取 TAG 列；用已有和缺失两个名字做契约测试，分别校验退出码。 |
| 中 · 源码 | **B4　M7 远程执行与手工交接协议均会中断。** SSH 分支读取摘要和退出码时，未加引号的 `~/…` 先在控制机展开。控制机与 guest 家目录不同即读取错误位置。manual/vmrun 分支只把命令写入文件，未提供读取人工执行结果的通道，步骤 06 得到空退出码后失败；此前步骤 05 却已记“底稿已生成”。见 `tests/m7/run-round.sh:240`、`tests/m7/run-round.sh:372`、`tests/m7/run-round.sh:391`。 | 远端路径在 guest 求值；手工模式等待带退出码和实际产物的完成记录。用宿主和 guest 用户名不同的夹具验一次完整流程。 |
| 中 · 实测 | **B5　Linux 普通用户全量自检有 15 个失败断言。** 在 Debian 12.15、uid 501、umask 022、有 nft 和 Python 3 的环境，9542 行 PASS，主组 3 FAIL、扩围组 12 FAIL、25 SKIP、0 个跳过组，退出 15。12 个扩围断言集中在画像信任与环境选择，源码包含普通用户路径与 root 专用期望混用；另外 3 个属于 authorized_keys 夹具的复扫和内容断言，根因仍需单独定位。示例见 `tests/selftest_fix20251205b_profile.c:214`、`tests/selftest.c:1519`、`tests/selftest.c:2767`。 | 分别跑 root 和非 root 两套门槛，明确定义各自断言。保留对删除或保留实际密钥内容的验证。发布报告记录执行身份及跳过原因。 |
| 中 · 源码 | **B6　发布 manifest 的最后一次自检复核吞掉非零退出码。** Debian 与 Windows 配方都把 selftest 接入 grep、head，只要求出现非空总计行。若前置门禁已过、最后一次复核出现失败，仍可写出 manifest。GitHub workflow 另有字段断言，本地 release 入口没有等价兜底。见 `Makefile:491`、`Makefile:568`、`.github/workflows/ci.yml:307`。 | 将自检完整输出写入临时日志，先检查程序退出码，再提取摘要，成功后原子发布 manifest。用“打印总计且退出非零”的测试替身验证本地发布会失败。 |

## 三、已通过的独立验证

- **源码一致性。** bundle 可克隆，`git fsck --full` 通过。HEAD 与 manifest 一致。逐个比较 368 个 Git 跟踪文件，交付目录中的文件字节及所有者执行位与检出副本一致。
- **交付物一致性。** Debian APE 的 SHA-256 为 `3a6921a7b704d39530a29bd3ca80d831d20ae3d3c599a1eae224ecf5d5d04123`。二进制、baked 配置、全部 6 条内嵌项以及按 Makefile 口径重算的源码树摘要均匹配，ZIP CRC 校验通过。这验证了包内一致性，发布者身份和逐字节可重建性仍需各自的证据。
- **Linux 原生入口。** Debian 12 arm64、GCC 12.2.0 全量原生编译成功，编译日志零警告。注册表脚本通过，Linux 118 项、Windows 61 项、BSD 10 项。普通构建的 CLI 冒烟 10 项通过。清单数量只表示条目存在。
- **随包 APE。** 从临时目录运行 Debian APE 的副本，`show-config` 退出 0，选择 baked 的 cp-debian 画像，通过严格 schema 校验（798 个条目）。定向扫描 `debian_release_identity` 退出 0，返回实际主机 Debian 12.15 的 JSON finding。
- **Sanitizer 抽查。** 使用 ASan+UBSan 重新编译，打开泄漏检测并要求 UBSan 遇错停止。注册表脚本及 10 项 CLI 冒烟通过。该结果仅覆盖脚本断言；脚本会重定向部分 stderr，不能据此宣称全程序无 sanitizer 诊断。

## 四、审查边界与修复顺序

审查在副本、现有 Debian 虚拟机的独立临时目录及合成夹具中完成。下载目录未改动。审查重点覆盖 CLI 分派、扫描选择、Debian 与 Windows 检查样例、报告与 diff、取证遍历、文件级事务和还原、CI、发布配方及 M7 验收脚本。结构索引含 5558 个节点、23726 条边；vendor 和 dist 在索引排除范围，main.c 有局部解析缺口，相关结论通过直接读源码、检查产物或运行程序补证。

未执行真实系统加固、Windows/BSD 真机验收、官方比赛镜像与 Answer Key 验收，未从锁定 cosmocc 重建 APE，未重跑全量 sanitizer 自检或 fuzz。包内历史报告的运行数字未计入本轮。M7 真镜像验收在项目自己的 `docs/release-checklist.md:20` 仍列为发布阻塞。

建议先修 **A1–A4**，将“预览无副作用、还原有结果、软件源判定与修复队列一致”设为验收条件。Windows 路线同时处理 **A5、B1**。在使用真实镜像前先修 **B2–B4**，让验收工具自身在临时镜像上通过，再用它衡量产品。

## 附录：Linux 全量自检失败明细

以下为本轮普通用户运行的原始断言和程序总计，行号对应本报告基线。

```text
FAIL test_vendor_extended:1519  (findings_status(&fa2) == F_PASS)
FAIL test_vendor_extended:1523  (c && strstr(c, "goodkey") && !strstr(c, "AAAABAD"))
FAIL test_pw_empty_gecos:2767  (findings_status(&f2) == F_PASS)
FAIL test_no_detect_template_excluded:214  (profile_load_all(NULL, NULL) == -1)
FAIL test_no_detect_template_excluded:237  (profile_load_all(NULL, NULL) == -1)
FAIL test_no_detect_template_excluded:251  (profile_load_all(NULL, NULL) == -1)
FAIL test_baked_env_conflict_predicate:295  (profile_load_all(NULL, NULL) == -1)
FAIL test_allowlist:326  (profile_load_all(NULL, NULL) == -1)
FAIL test_p1_2_cwd_template:316  (rc != 0)
FAIL test_p1_2_cwd_template:317  (out && strstr(out, "fail-closed") != NULL)
FAIL test_p1_1_env_auto_select:251  (rc != 0)
FAIL test_p1_1_env_auto_select:252  (out && strstr(out, "fail-closed") != NULL)
FAIL test_p1_1_cwd_message_no_env_pointer:386  (rc != 0)
FAIL test_p1_1_cwd_message_no_env_pointer:387  (out && strstr(out, "fail-closed") != NULL)
FAIL test_p1_1_cwd_message_no_env_pointer:390  (out && strstr(out, "--config") != NULL)
selftest 总计：主 FAIL 3 + 扩围/win/compat/M1/M2 FAIL 12 = 15，SKIP 25，SKIP-GROUP 0 组
```
