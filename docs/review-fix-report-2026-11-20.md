# ccs-audit High 级问题修复报告（2026-11-20）

审查来源：`docs/code-review-2026-11-20-xiaoxuan.md`（小玄，worker-3）。
范围：只修 High 五条 + 版本号；中（8 条）/低（12 条）一律未动，列于文末待办。
版本：`0.1.0` → `1.0.0`（`src/main.c` 的 `CCS_VERSION` 与 `src/report.c`
报告 JSON 的 version 字段，全树仅此两处定义）。

## 高-1　run_cap / run_cap2 恒返回 0 —— 已修

核实结论：属实。`checks_v1.c` 两个 helper 都是 `eng_result_free(&r)`
之后 `return r.rc`，而两个引擎的 `eng_result_free` 都把 `r->rc` 清零，
子进程只要 spawn 成功返回值恒为 0，真实退出码被丢弃。

改动：
- `src/vendor/linux/checks_v1.c`：`run_cap`（约 171 行）与 `run_cap2`
  （约 5568 行）均改为 free 之前先 `int rc = r.rc;` 保存再返回。
- `src/engine/posix.c`、`src/engine/windows.c`：`eng_result_free` 内
  各加一行注释——「本函数会把 rc 清零，调用方须在 free 之前先保存退出码」。
- 同文件新增自检钩子 `ccs_test_run_cap`（转发 static 的 `run_cap`，
  声明在 `src/vendor/linux/checks.h`；生产路径不调用）。

自检证据：`tests/selftest_linux3.c` 新增 `test_run_cap_rc`（6 条断言：
`true`→0、`false`→1、`sh -c "exit 3"`→3、`echo` 输出捕获、不存在的
命令→-1）。它为何能抓住旧 bug：断言直接消费 `run_cap` 的返回值，
旧实现下 `false` 与 `exit 3` 两条期望非 0 的断言必然得到 0。
实证：在临时副本中把 `run_cap` 回退为旧写法重构建自检，
`test_run_cap_rc` 精确 FAIL 2 条（983/986 行），其余全过；
修复版 6 条全 PASS。

## 高-2　子进程执行无超时 —— 已修（Windows 侧未真机验证）

核实结论：属实。`posix.c run_argv` 的 poll 循环超时为 -1（无限等），
`windows.c run_process` 的 PeekNamedPipe 轮询同样无截止。

改动：
- `src/engine/engine.h`：新增 `eng_set_cmd_timeout(long secs)` 声明
  （与既有 `eng_set_argv0` 同为 main→engine 注入点）。
- `src/engine/posix.c`：新增静态超时值（默认 60 秒）与 setter
  （<=0 回落 60）；子进程 `setpgid(0,0)` 自成进程组（父进程亦调用
  `setpgid(pid,pid)` 防竞态）；poll 循环以距截止的剩余时间为超时
  （单次 ≤60 秒分片复查）；超时后 SIGTERM 整个进程组 → 宽限 2 秒
  （期间继续排空管道，已产出输出不丢）→ 仍不退出则 SIGKILL；
  返回 `rc=-1`，err 追加 `ccs-audit: timeout: command exceeded
  N seconds; process group killed`。
- `src/engine/windows.c`：对称最小改动——轮询中以 `GetTickCount64`
  复查截止，过期 `TerminateProcess` 并置 exited 让双管排空至 EOF，
  收尾返回 `rc=-1`，err 追加同格式 timeout 说明。**未做真机验证**
  （本机无 Windows、无 mingw 交叉编译器，连编译校验亦未做；
  改动保持最小且与 posix 对称，留待 M2 Windows VM 验收）。
- `src/main.c`：`load_config_or_die` 在配置加载后读
  `[core] cmd_timeout_secs`（默认 60）注入引擎；<=0 时打印警告
  并回落 60——不允许「不限时」。
- `src/config.c`：默认配置模板 `[core]` 段补注释键
  `#cmd_timeout_secs = 60`；`docs/config-key-mapping.md` 键表补一行。

自检/回归证据：既有 938 条自检无一依赖长命令（全树无 sleep 类
用例），加超时后自检仍全过（见文末回归总表）。功能实测：
配置 `cmd_timeout_secs = 2` + 自定义检查 `cmd=sleep 30`，
整轮 scan 2.08 秒结束（命令在 2 秒被终止），无超时时需 30 秒。

## 高-3　CI 的 Linux 计数断言过期 —— 已修

核实结论：属实。`.github/workflows/ci.yml` linux job 断言
「共 53 项」，实际 92。

改动：仅该步——步骤名「linux 53」→「linux 92」，grep 断言
`共 53 项` → `共 92 项`。其他 job 结构未动。
**CI 含 Windows job（MSYS2/MinGW 构建 + selftest + list-checks
断言「共 20 项」），用户 2026-11-20 确认保留，本轮核对无误、未删改。**
注：CI 仍从未在 GitHub 上实际跑过（本轮无 GitHub 环境可验），
断言已按本地实测计数对齐。

## 高-4　配置信任边界 —— 已修（口径见下）

核实结论：属实。`cfg_load_default_search` 对 exe 目录与 /etc 的
配置不查属主/权限即加载，而配置可携带明文初始密码、离线 .deb
目录、经 shell 执行的 custom cmd。

改动（`src/config.c`）：
- 新增 `search_path_trust_ok`：exe 目录配置与 `/etc/ccs-audit.conf`
  在 `geteuid()==0` 时只接受「属主为 root 且 `mode & 022 == 0`」，
  不满足则拒绝加载并在 stderr 说明当前 uid/mode 与整改办法
  （chown root、chmod 600），`cfg_load_default_search` 返回 -1
  （scan/fix 路径随之以「配置加载失败」退出，不回退到其他配置）。
- 口径取舍（按任务书）：非 root 运行时不满足条件**只警告、仍加载**，
  避免破坏普通用户与自检的既有用法；自检全部经 `cfg_load` 直调、
  不走搜索路径，未受影响（949 条全过为证）。
- `--config` 显式指定（调用方明确意图）与 `/zip` 内嵌（随二进制
  分发）不查信任、按原样加载。
- 新增 `load_and_log`：经搜索路径（含 --config、/zip）实际加载
  成功时，stderr 打印一行 `config: 已加载配置文件 <路径>`。
- 文档：`docs/config-key-mapping.md`「查找顺序」下补信任要求
  一段（属主 root、chmod 600）。

功能实测（本机 root）：exe 目录放 0664 配置 → 被拒绝、scan 以
「配置加载失败」退出；改 0600 → 正常加载并打印来源行；
以 nobody 身份运行同一 0664 配置 → 打印警告且仍加载。三分支均符合口径。

## 高-5　custom-checks 校验缺失 —— 已修

核实结论：属实。`parse_line` 从不校验 cmd 中的分隔符，
`param_get` 按 `;` 切参数会静默截断 cmd；`file_mode_max` 的 mode
用未校验 `strtoul`，垃圾值（如 `abc`）得 0，fix 时 chmod 0000。

改动（`src/custom.c`）：
- 新增 `cmd_seg_truncated` 并在 `cmd_empty` 分支校验：cmd 是该
  类型唯一参数，若 cmd 段之后还有非空段，即原始 cmd 写了 `;`
  已被静默截断 → 按坏行拒绝，stderr 带行号报错
  「cmd 不得含 '|' 或 ';'」（`|` 在取出的 cmd 中出现时同拒）。
- `file_mode_max` 的 mode 改为 `strtoul` + endptr 全量校验：
  整串须为合法八进制（endptr 落在串尾且有数字）且 ≤ 07777，
  非法按坏行拒绝（走既有「参数缺失或不完整」报错路径）。
  与同文件 `file_perm` 的既有校验口径一致。

自检证据：`tests/selftest.c` 新增 `test_custom_bad`（5 条断言：
`cmd=echo hi; echo yo` 被拒、`mode=abc` 被拒、`mode=0999` 被拒、
合法 mode/cmd 仍可加载且计数为 2）。旧代码回退实证（同高-1 的
临时副本）：三条坏行断言全 FAIL（旧实现照常加载），修复版全 PASS。

## 回归总表（全部本机实测，2026-11-20）

| 项目 | 结果 |
|---|---|
| `make gcc` | rc=0，0 警告（-Wall -Wextra -Wpedantic） |
| `./ccs-audit selftest`（原生） | **949/949 PASS，0 FAIL**（主 332 + linux2 232 + linux3 347 + win 38；旧基线 938，新增 11 条） |
| 旧代码回退实证 | 高-1 用例 FAIL 2 条、高-5 用例 FAIL 3 条，其余全过 |
| `make bsd-native` | 构建通过（clang -static），产物可运行 |
| cosmocc APE | 构建通过；APE selftest 947 PASS + 2 SKIP（crypt 用例的既有跳过）+ 0 FAIL |
| `list-checks --platform` | linux 92 / windows 20 / bsd 10（不变） |
| 完整 `scan` | 跑完并落盘报告，本轮实测 2m0.1s（审查时 75s，VM 负载差异） |
| 高-2 功能实测 | `cmd_timeout_secs=2` 下 `sleep 30` 于 2.08s 内被终止 |
| 高-4 功能实测 | root 拒绝/root 接受/非 root 警告三分支均符合口径 |
| `./ccs-audit --version` | `ccs-audit 1.0.0` |

自检结构说明：949 = 938 + 高-1 的 6 条（linux3 组）+ 高-5 的 5 条
（主组）。没有自检用例依赖长命令，故 60 秒默认超时不影响自检；
需要更长单命令时调 `[core] cmd_timeout_secs` 即可。

## 打包

- **设计文档已随包**：用户设计文档 v1 全文（§§1–11）已复制为
  `docs/design-v1.md`（文件头一行注明出处，正文未改），补上审查
  指出的「包里只有 §3/§7 摘录」缺口。
- 本报告 `docs/review-fix-report-2026-11-20.md` 与审查原文
  `docs/code-review-2026-11-20-xiaoxuan.md` 亦随包。
- 打包口径与上一版一致：源码树（`.github`、`Makefile`、`docs`、
  `src`、`tests`、`tools`），排除 `*.o` 与全部构建产物。
  `~/workspace/ccs-kit-v1.tar.gz` 与 `~/workspace/ccs-kit-m1.tar.gz`
  为同一份字节（cp 同步），sha256 与大小见交付摘要。

## 未动待办（中/低，本轮按范围纪律未修）

中-1 MASK/RELOAD/KILL 降级说明在成功路径被丢弃；中-2 报告/日志
落点无视 [core] output_dir；中-3 单实例锁可预测路径、无 O_NOFOLLOW、
undo 不加锁；中-4 diff.c 手写 JSON 解析器健壮性；中-5 txn 引擎
健壮性缺口（FS_WRITE 父目录、CRLF、OOM 回滚等）；中-6 list-checks
--platform 静默忽略 --custom-checks；中-7 registry 合并表静默截断/
重复 id/比较器开销；中-8 file_contains 的 fix 把正则原样追加。
低-1～低-12：数值解析未校验、用户名未转义、file_perm 3 位 mode、
id 路径穿越、ops 小工具、posix 引擎加固项、端口上限、BSD 小缺口、
文档过期（gap-audit 的「61 项」等）、Windows 引擎已知局限、
Makefile -lcrypt/自检宏注释、cfg_get_int/bool 静默默认值。
另：windows.c 的高-2 改动与 Windows/BSD 全部真机行为仍待
M2 VM 验收；CI 待首次在 GitHub 上跑绿。
