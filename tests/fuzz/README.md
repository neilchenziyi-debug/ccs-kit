# fuzz 基础设施（deep6 N3：v2 失传后恢复）

v2 基线有 `make fuzz-run` 质量门（设计文档 §1.1 自述“fuzz 2000 轮
0 crash”）；v3 重构时失传：Makefile 无 fuzz 目标、全仓库
`find -iname '*fuzz*'` 零命中，`selftest-asan` / `selftest-ubsan`
便捷目标同样失传（CI 手工传 sanitizer 标志）。本目录恢复它们。

## 入口（四个驱动，全部以 ASan+UBSan 构建）

| 驱动 | 入口函数 | 语料 | 说明 |
|---|---|---|---|
| `fuzz_config` | `cfg_load_layered(path, CFG_SRC_EXPLICIT)`（src/config.c） | `corpus/config/`（39） | INI 解析：config 是最大不可信输入攻击面；语料复用 deep4 的 34 个畸形配置思路 |
| `fuzz_regex` | `ccs_regcomp/regexec` + `ccs_fnmatch`（src/compat.c 强制启用引擎） | `corpus/regex/`（36） | 自定义 Thompson NFA（MinGW 实际跑的那份）；Linux 原生平时走系统 regex，不经过它 |
| `fuzz_detect` | `detect_eval_pred()`（src/core/detect.c） | `corpus/detect/`（24） | on_command 只走只读白名单；on_file 只放行不存在/常规小文件 |
| `fuzz_diff_json` | `diff_scan_files()`（src/diff.c） | `corpus/diff_json/`（20） | 输入对半切成旧/新两份 JSON 报告 |

驱动约定：**非崩溃恒返回 0**（解析失败、求值错误都是正常结果），
runner 据此按退出码判定 crash；超时（默认 10s）判 hang。

## 选型与限制

- 本机无 clang（无 libFuzzer）也无 AFL++，故不用覆盖引导式 fuzz：
  用 standalone 驱动 + 确定性变异 runner（`run-fuzz.py`，纯标准库），
  同样满足“可重复的质量门”。有 clang/AFL++ 的环境可后续把同一
  驱动改成 `LLVMFuzzerTestOneInput` 入口（驱动已按“读输入→调入口→
  返回 0”的结构写好，迁移只需换 main）。
- 变异后输入 ≤64 KiB；config 解析器本身另有 64 MiB 文件 / 64 KiB
  行上限，语料里有 100 KiB 长行种子覆盖该拒绝路径。
- `fuzz_regex` 覆盖的是 compat 引擎，不是 glibc regex：Linux 原生
  的 custom/detect 走系统 regex；compat 引擎只在 MinGW 构建启用，
  但 N1（递归无深度上限）正在它身上，fuzz 它就是在 fuzz 风险点。

## 用法

```sh
make fuzz          # 构建四个驱动（ASan+UBSan，见 Makefile FUZZ_*）
make fuzz-run      # 每入口：语料各跑一次 + 500 轮变异（合计 2000 轮，呼应 v2 口径）
make fuzz-run FUZZ_ROUNDS=2000   # 每入口 2000 轮
make selftest-asan        # 单 ASan 构建 + 全量自检 + list-checks + cli-smoke
make selftest-ubsan       # 单 UBSan 同上
make selftest-sanitizers  # CI 同款双 sanitizer（ASan+UBSan）+ 自检 + list-checks + cli-smoke + scan 冒烟
make fuzz-corpus   # 从 tests/fuzz/gen-corpus.py 重新生成语料（已提交的语料是生成结果）
```

`make fuzz-run` 的日志与 crash 用例留在 `tests/fuzz/work/`（已
gitignore，不提交）；每次运行的摘要写 `tests/fuzz/work/summary-<入口>.txt`。
`FUZZ_ROUNDS`、`FUZZ_SEED` 可在命令行覆盖；变异是确定性的（同一
seed 下轮次与变异完全一致），便于复现 crash。

sanitizer 目标会 `make clean` 后重建整树，跑完后树内是 sanitizer
构建；要恢复普通构建请 `make clean && make gcc`。

## 已知问题

`tests/fuzz/known-crashes.txt`：语料阶段 crash 记为 KNOWN、不判
失败，且不作变异基底。当前唯一条目是 `regex/050-deep-nest-40000`
（deep6 N1：40k 层嵌套括号在 ASan 下栈溢出，另一分片修复；
N1 修好后从该文件移除，门自动变严）。
