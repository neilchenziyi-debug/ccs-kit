# 构建验证项 1–3 实测记录（M4 集成）

日期：2026-11-15（EST 晚间执行）
环境：Ubuntu 24.04.5 LTS（**非** Debian 12，设计验证基线为 Debian 12，
结论仅对本机成立）、x86_64、cosmocc 4.0.2（~/workspace/tools/cosmocc）。
构建：`make clean && make` 零警告（gcc 原生 + cosmocc APE 双产物）。

## 验证项 1：APE 在本机运行 selftest + scan

产物 `ccs-audit.com`（cosmocc 构建）直接执行：

- `./ccs-audit.com selftest`：主自检 **277/277 PASS，2 SKIP**；
  linux2 扩围 **232/232 PASS**；win 纯函数 **29/29 PASS**；总计 FAIL 0。
  2 个 SKIP 是 T_LINUX 机制（返工 #7）：cosmocc 不定义 `__linux__`，
  `eng_probe()->os == OS_LINUX` 与 `pkg == PKG_APT` 两条 Linux 专属
  断言计 SKIP 不计 FAIL——机制按设计工作。
- regcomp 方言用例：selftest 的 ERE 守护用例
  `(^|[^[:alnum:]_])PermitRootLogin`（字符类边界改写）在 APE 下 PASS
  （含于上述 277 条内）；另有 LC_ALL 切换不影响判定的守护同 PASS。
- `./ccs-audit.com scan`：可正常完成全量 53 项扫描并落盘报告
  （退出码 2 = 本机存在 FAIL 项，属预期审计结果，非运行失败）。
- 集成期修复的 APE 兼容问题（记录备查）：
  1. cosmocc 4.0.2 libc 无 `open_memstream`（头文件未声明、链接无符号）
     → tests/selftest.c 加 `__COSMOPOLITAN__` 垫片（fmemopen 替代）。
  2. APE 运行时 `/proc/self/exe` 指向 loader 提取物（~/.ape-1.10），
     不是 .com 本身 → eng_self_dir 的 cosmo 分支改用
     `GetProgramExecutableName()`；pack 的自身路径同改。

## 验证项 2：`cat ccs-audit.com | sh` 管道执行

**结论：不可行（与预期一致）。** 实测：

```
$ cat ccs-audit.com | sh
ape error: /usr/bin/sh: ELF has PT_INTERP which isn't supported
```

原因：本机 /bin/sh 对管道输入按脚本解释时，APE 的多语言头最终尝试以
ELF 方式加载管道内容，loader 拒绝带 PT_INTERP 的镜像。APE 的受支持
启动方式是文件执行（`./ccs-audit.com`）或 assimilate 后的原生 ELF，
管道执行不在其设计内。本工具不依赖该启动方式。

## 验证项 3：assimilate 尾部 zip 保留 + pack 三连幂等

- assimilate：对已 pack 的产物 `p3.com` 执行
  `~/workspace/tools/cosmocc/bin/assimilate assim.com`（原地转原生 ELF）：
  `unzip -l assim.com` 中 `ccs-audit.conf` 仍恰好 **1 条**（尾部 zip
  保留完好），且 `./assim.com list-checks` 正常输出 53 项。
- pack 三连：以含 `[core] disabled_checks = sysctl` 的配置连续 pack：
  `ccs-audit.com pack → p1.com`、`p1.com pack → p2.com`、
  `p2.com pack → p3.com`，每次 rc=0 且 `unzip -l` 校验
  `ccs-audit.conf` 恰好 **1 条**（pack 内置校验：先 `zip -d` 旧条目
  再 `zip -j` 加入，幂等成立）。
- 产物仍可执行且 /zip 配置真实生效：`./p3.com selftest` 全 PASS；
  `./p3.com scan --json` 结果为 **52 项**（sysctl 被内嵌配置禁用，
  证明 config.c 的 `/zip/ccs-audit.conf` 查找在 `__COSMOPOLITAN__`
  下确实命中）。
- 原生（非 APE）构建执行 pack 给出明确错误并退出 1：
  “pack：需要 cosmocc 构建的 APE 产物（make cosmo）…”。
