# 修复报告 2026-12-09h：compat 正则 emit_node 左深递归栈溢出

- 轮次：deep6 收尾单项（fuzz 首跑新发现，非 N1–N5 本身）
- 基线：3568037（deep5 P1 9 项 + deep6 N1–N5 已合入并交付）
- 报告日期：2026-12-09

## 1. 问题

fuzz 首跑（deep6 N3 恢复的 `make fuzz-run`）命中新 crash：`emit_node`
对平坦长字面量左深递归栈溢出。种子 `tests/fuzz/corpus/regex/023-long-literal`
（5000 字符字面量 + 同长主题串）。

根因（与 N1 不同递归点）：

- `parse_concat` 是循环、左折叠：`acc = A_CAT(acc, a)`，5000 字符字面
  量生成 5000 节点左深 `A_CAT` 链；`parse_alt` 长分支链、连续量词
  （`a****…` 层层包 `A_STAR`）同理。N1 加的括号嵌套上限
  （`CCS_REG_MAX_DEPTH 256`，只守 `parse_atom` 的 `(` 分支）兜不住
  它——折叠本身不产生嵌套。
- 递归 `emit_node` 沿左 spine 每节点一帧，ASan 下约 3–4k 节点即栈
  溢出（独立复现：ASan `fuzz_regex` 跑 023 种子 rc=1，
  `stack-overflow`，栈顶 `emit_node compat.c:539` 经 `:571`
  的 `A_CAT` 左递归；原生 8MB 栈 20 万字符仍存活，Windows 默认栈
  更小，风险高于 Linux）。
- 同根的第二处：`ast_free` 同样递归释放。修好 emit 后，编译成功
  路径与错误路径（`ccs_regcomp` 的 `ps.err` 分支、parse 失败分支）
  都会在同一条左深链上溢出——必须同修，否则崩溃只是换个位置。

## 2. 修复（src/compat.c，产品行为不变）

- `emit_node` 改为显式栈帧状态机（`struct emit_frame` + `emit_push` /
  `emit_deliver`）：`CAT/ALT` 双孩子、`STAR/PLUS/QUEST` 单孩子、
  `REP`（空前缀 JMP → m 次重发 → `{m,}` 再发一次 star 包装 /
  `{m,n}` 再发 quest 包装）与递归版逐指令同序发射；REP 的
  star/quest 包装不复制 anode，子帧以类型覆盖指向同一 REP 节点。
  栈数组在堆上翻倍扩容，不消耗调用栈；`e->err` 置位即停，
  `ccs_regcomp` 按编译失败收场（与递归版 unwind 后同一结局）。
- `ast_free` 改为显式栈迭代释放（`ast_stack_push` 翻倍扩容）；
  扩容 OOM 时宁可泄漏余树也不递归崩溃。
- 更新 N1 注释块（`CCS_REG_MAX_DEPTH` 上方）：原“cap 只加解析入口
  即够”已过时，注明 2026-12-09h 已把 `ast_free` / `emit_node`
  迭代化。
- 未动：parse 侧（循环已安全）、Pike VM `add_state`（长字面量编出
  的是 `RI_CHAR` 链，不经其递归；`JMP/SPLIT` 链短）、`emit_inst`
  的 `CCS_REG_MAX_INS` 熔断。

## 3. 回归测试（tests/selftest_compat.c，新组 7 断言）

`run_flat_deep_cases()`，在 `run_compat_selftests()` 里接在
`run_depth_cap_cases()` 之后：

| 用例 | 断言 |
|---|---|
| 平坦字面量 5000 字符，匹配 [0,5000) | 1 |
| 平坦字面量 100000 字符，匹配 [0,100000) | 1 |
| 平坦字面量 5000 字符，末字符改 y，失配 | 1 |
| 5000 分支 `x\|x\|…`，匹配 [0,1) | 1 |
| 5000 重量词 `a****…`，匹配 `aaa` [0,3) | 1 |
| 5000 字面量 + 未闭合 `(`，编译失败（错误路径释整树） | 1 |
| `(5000 字面量){2}`，匹配 10000 字符 [0,10000) | 1 |

- `tests/fuzz/known-crashes.txt`：`023-long-literal` 已移除（修好
  后不再是已知崩溃，回归为普通种子与变异基底）；`050-deep-nest-40000`
  保留（N1 项，与本轮无关）。

## 4. 验证（本机，umask 022）

| 检查 | 结果 |
|---|---|
| 动态复现（ASan `fuzz_regex` + 023 种子） | 修前 rc=1 stack-overflow（`emit_node:539/:571`）；修后 rc=0 |
| `make gcc`（clean 重建） | rc=0，警告 0 条 |
| `make selftest`（原生） | rc=0，**0 FAIL**；9562 个 `^PASS` 行，SKIP 6；compat 组 197/197 PASS（新增 7 断言） |
| `make selftest-sanitizers`（ASan+UBSan 三路） | rc=0，**0 FAIL、0 sanitizer 报错**；9556 个 `^PASS` 行，SKIP 7；ASan 构建警告 6 条全部既有（`src/core/forensics.c` 的 `-Wformat-truncation`，非本次文件），新增 0 条 |
| `make fuzz-run`（默认 2000 轮，seed 20261208） | rc=0，**result PASS**；4 入口各 500 轮，语料 39/36/24/20，**新 crash 0、timeout 0、known crashes 0**（023 已按普通种子跑过） |
| `make cp-artifact`（含 [4/5] 门禁） | 见打包节 |

## 5. 打包

（打包验证后补：新包大小/文件数/md5/sha256、备份包、verify.log、manifest 核对。）

## 6. 残余（本轮未动，如实记录）

1. 默认 ASan 配置（leak 检测开启）下 20 个 pack FAIL：既有泄漏
   `main.c:2795` opt.pos 8 字节（累计 8775 字节/216 处）；CI 口径
   （`detect_leaks=0`）下全过。本轮未修。
2. 既有抖动用例 `test_p1_1_forensics_output_links:260`：断言对含
   实时进程命令行的底稿做 "OLD" 子串匹配，多次偶发失败，单独跑
   通过；建议后续换 marker 串。
3. N2 写路径未动（假根下 `sysctl -w` 仍排队写活体内核，仅测试基础
   设施可见）；`cp-artifact-win` 无 APE runtime 门禁；CI 未接
   `fuzz-run`；libFuzzer/AFL++ 未验证（本机无 clang）。
4. 长期未验证项不变：Windows/macOS 真机、MinGW 构建、GitHub
   Actions 全流程、容器执行、M7 真镜像；deep6 报告里的架构建议
   （巨型文件拆分、首次跑通 CI、Windows 真机冒烟）本轮未做。
5. `050-deep-nest-40000` 仍在已知崩溃清单（N1 项；N1 已修但清单
   未同步移除，本轮未动——它不再 crash，仅不再作变异基底）。
