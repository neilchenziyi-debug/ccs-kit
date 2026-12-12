# 用户转交的审查（2026-12-11 16:33 主聊粘贴，对象 HEAD 79307e43a24a67a14a5f074f24e6424edf0c5e00）

审查结论：不建议按当前状态发布或用于真实靶机自动修复。源码与 bundle HEAD 完全一致；Linux 构建、全量自检、CLI 冒烟、注册表检查、M7 契约测试都通过。但复现了 4 个会影响真实判定/修复安全性的缺陷，其中两个会直接破坏 Debian APT 源。

## 高危

### 1. Debian 修复可用正则元字符套件名误伤全部正常源 — 已实测复现
`debian_security_sources` 把不可信 suite 字符串直接当作 ERE 传给 `FS_COMMENT`（checks_debian.c:1019-1029），而 `FS_COMMENT` 实际执行的是正则匹配，不是字面量匹配（txn.c:2522-2534）。在 Debian 12 VM 中放入：

```
deb http://deb.debian.org/debian bookworm main
deb http://security.debian.org/debian-security bookworm-security main
deb http://deb.debian.org/debian bookworm+ main
```

修复后三行全部被注释，包括两条正确源。原因是模式 `bookworm+` 作为正则仍匹配 `bookworm`。

**建议：**不要以 suite 作为 ERE 修行。应按解析时记录的文件与行号/stanza 精确注释；至少也必须做 ERE escaping 并加行级锚定。回归测试要断言正常 `bookworm` / `bookworm-security` 行字节不变。

### 2. Debian 官方源识别使用子串匹配，伪造域名会被当作官方源并自动禁用 — 已实测复现
当前判断只是查 URI 是否包含 `debian.org`（checks_debian.c:584-601）。用：

```
deb https://debian.org.evil.example/repo stable main
```

实测扫描判为 Debian 错代号，修复后该行被注释。也就是说 A3“第三方仓库只提示、不修改”的保护可以被子串域名绕过。

**建议：**真正解析 URI，按 host 精确匹配或 `.debian.org` 域名边界匹配；`debian-security` 也不应做任意子串匹配。错误发行版 URI 名单同样需要 host-aware 判定。

## 中危

### 3. Windows hosts 豁免可被同行别名绕过 — 已组件实测
只要行内任意主机名命中 allowlist，整行都被豁免（checks.c:1671-1701）。实测：

```
win_hosts_is_hijack("127.0.0.1 printer microsoft.com", {"printer"}, 1) == 0
```

即 `microsoft.com` 劫持被 `printer` 豁免掩盖。

**建议：**豁免应作用于“具体被观察名单命中的主机名”，不能整行豁免；一行同时含合法主机与未豁免 watchlist 主机时应 FAIL/WARN 并要求人工拆分。

### 4. `required_software` 把目录或非可执行文件也算“已安装” — 已实测复现
当前只用 `eng_exists()` 判断路径存在（checks_m2.c:337-351），而它只是 `stat()`（posix.c:537-541）。创建目录 `/usr/bin/chromium` 后，检查输出 `PASS 必需软件 chromium：已安装`。

**建议：**至少要求 regular file 且 `access(X_OK)`；更严谨的做法是区分“包已安装”和“同名可执行体存在”，不要合并成单一已安装结论。

## 中低危 / 交付质量

### 5. diff-scan 仍会接受非法 UTF-8，并因 \u0000 截断身份而误报“未变” — 已实测
解析器把 `\u0000` 直接写进 C 字符串（diff.c:77-132）。实测：`a\u0000x` 与 `a` 被判为同一 id，输出“未变 1”；含原始 0xff 的非法 UTF-8 JSON 也被接受并判“未变”。
**建议：**拒绝 NUL、非法 UTF-8 与重复 id/sev 键，或使用带长度的 JSON 值模型。

### 6. manifest JSON 由 shell printf 拼接，字段未转义
见 Makefile:446-452。可覆盖路径、主机名、编译器版本或摘要中若含 `"`、`\`、换行，manifest 会成为非法 JSON 或错误溯源。建议用 Python/JQ 生成 JSON。

### 7. Windows 交付仍是事实阻塞，不是新问题但必须继续阻断发布
cp-win11 artifact 仍是 POSIX-only APE，Windows 宿主上会拒绝 scan/list-checks（Makefile:545-555、posix.c:768-781）。manifest 已诚实标注，但文件名和交付形态仍容易被误用。Windows 真机/MinGW/M7 验收未完成前，不应把它作为 Windows 产品交付。

## 已通过验证
- 384 个 git 跟踪文件与交付目录逐字节一致，执行位一致。
- Debian 12 arm64 VM：`make gcc` 退出 0，零警告。
- 非 root 全量 selftest：退出 0，FAIL 0，SKIP 29，SKIP-GROUP 0。
- `tests/ci-list-checks.sh`：PASS，Linux 119 / Windows 62 / BSD 10。
- `tests/cli-smoke.sh`：10 项全 PASS。
- M7 契约测试按正确方式 bash 运行：snapshot 11/11 PASS，transport 12/12 PASS。
- 两个 manifest 均为合法 JSON，artifact SHA-256 与实际文件一致。
- `gcc -fanalyzer` 对核心 12 个 TU 未报告警告；这只是阴性参考，不等于无内存问题。

**修复优先级建议：**先修 1、2，并用复现的两个 APT 夹具做回归；再修 3、4；最后处理 diff/manifest 的完整性问题。Windows 发布阻塞继续保留。
