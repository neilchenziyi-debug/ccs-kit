# 自定义检查项（custom_checks）

用户可用一个纯文本数据文件定义自己的检查项，无需改代码。加载方式：

- 命令行：`ccs-audit scan --custom-checks <文件>`（fix/auto/list-checks 同样可用）
- 配置：`[core] custom_checks_file = <路径>`（命令行优先）

加载后注册为检查项参与 scan/fix/auto/list-checks：`group=custom`，
风险默认 MED，修复序走 group 兜底（显式序之后）。

## 文件格式

每行一条：`id|类型|参数|修复动作`

- `#` 开头的行是注释；空行跳过。
- 坏行（字段不足/过多、字段为空、未知类型/动作组合、参数缺失）报错并带
  行号，整个文件加载失败（不注册任何项）。
- 最多 64 项；id 在一次加载内应唯一（与内置 id 冲突时 registry_find 先
  命中内置项，请避开内置 id）。

参数是 `;` 分隔的 `key=value` 串。支持的类型/动作对（定死，不可混搭）：

| 类型 | 参数 | scan 判定 | 修复动作 | fix 实现 |
|---|---|---|---|---|
| file_contains | `path=..;text=..` | 文件内容匹配 text（POSIX ERE 正则）为 PASS | append_line | FS_APPEND 追加该行（幂等） |
| file_not_contains | `path=..;text=..` | 文件内容未命中 text（ERE）为 PASS；文件不存在也 PASS | comment_lines | FS_COMMENT 给命中行加 `#` 前缀（幂等） |
| file_absent | `path=..` | 文件不存在为 PASS | quarantine | QUARANTINE 隔离到备份目录 |
| file_mode_max | `path=..;mode=0644` | 权限位无超出 mode 的位（位掩码）为 PASS | chmod | chmod 到 当前权限 & mode |
| file_perm | `path=..;mode=0644` | 权限八进制逐段 ≤ mode 为 PASS（bash perm_le 语义）；文件不存在不判失败 | chmod | chmod 到 mode 精确值 |
| service_disabled | `unit=..` | 服务未启用且未运行为 PASS | svc_disable | SVC STOP + DISABLE |
| sysctl_equals | `key=..;value=..` | /proc/sys 实时值等于 value 为 PASS | sysctl_set | FS_SET 持久化到 sysctl.d + `sysctl -w`（argv 直传，失败可容忍） |
| cmd_empty | `cmd=..` | 命令 stdout 为空（尾部换行剥除后）为 PASS；项名与明细带 `[executes shell]`，执行另须 `--allow-cmd-empty-shell` 二次确认（见下文） | none | 无修复（fix 返回跳过） |

与 bash 版四类型的对齐说明（2026-11-19）：

- bash 的四种类型是 file_contains / file_not_contains / file_perm / cmd_empty，
  本格式全部有对应（上表）；file_absent / file_mode_max / service_disabled /
  sysctl_equals 是 C 版自有类型，保留。
- text 是 **POSIX ERE 正则**（bash 用 `grep -Eq`，按行匹配：`^`/`$` 按行
  锚定、`.` 不跨行）。纯字面文本按正则解释——含 `.` `*` 等元字符时
  语义与字面不同，写数据文件时注意。file_contains 在 2026-11-19 前
  是子串匹配，为对齐 bash 已改为 ERE。
- file_perm 与 file_mode_max **语义不同，不要混用**：file_perm 是 bash
  perm_le 的逐段比较——如实际 0300 对上限 0400，逐段 3≤4、0≤0、0≤0
  判 PASS，但位掩码看 0300 有 0400 没有的位、判 FAIL。file_perm 的
  mode 写 3 位八进制（可带一个前导 0）；实际权限为 4 位（如 setuid
  4755）时逐段比较不成立、判 FAIL（bash 原行为）。文件不存在时
  file_perm 只记一条 info 明细（不判失败），file_mode_max 判 FAIL。
- cmd_empty 的 cmd 经系统 shell 执行（命令来自使用者自己的数据文件，
  与 bash 版同信任级）；只看 stdout，stderr 丢弃，退出码不参与判定。
  cmd 里不得含 `|` 和 `;`（本文件格式的字段/参数分隔符限制）。
  P1-5（2026-12-05）：执行须过两道门——(1) 配置 `[core]
  custom_allow_cmd_empty=true`（默认 false；baked artifact 钉死 false）；
  (2) 本次运行显式加 `--allow-cmd-empty-shell` 二次确认。只满足 (1)
  时加载照常、scan 拒绝执行（记 F_UNSUPPORTED，不碰 shell）。无论执行
  与否，cmd_empty 项的项名（list-checks/checklist）与 scan 明细都带
  `[executes shell]` 标记。改名说明：审查建议的 `cmd_query_shell_unsafe`
  未采用——改名会破坏既有配置键与 baked 钉值（`custom_allow_cmd_empty`），
  收益低于成本；标记 + 二次确认已达到同等警示效果。
- file_not_contains 的 fix 是注释命中行而非删除：锚定模式（如
  `^net.ipv4.ip_forward=1`）注释后即不再命中；无锚模式注释后仍能
  匹配到注释行文本，复扫会继续 FAIL——这是注释式修复的固有限制。

文件路径经 `CCS_AUDIT_ROOT` 环境变量根钩子（与内置检查同语义），仅供
沙箱/离线验证；正式使用写绝对路径即可。scan/fix 语义全部经 txn 动词
实现，fix 享受与内置项相同的文件级快照还原/undo 待遇。

## 示例

```
# /etc/ccs-custom.txt
banner_text|file_contains|path=/etc/issue;text=Authorized uses only|append_line
no_rhosts|file_absent|path=/root/.rhosts|quarantine
shadow_mode|file_mode_max|path=/etc/shadow;mode=0640|chmod
telnet_off|service_disabled|unit=telnet.socket|svc_disable
aslr_on|sysctl_equals|key=kernel.randomize_va_space;value=2|sysctl_set
```

用法：

```sh
ccs-audit scan --custom-checks /etc/ccs-custom.txt
ccs-audit fix --custom-checks /etc/ccs-custom.txt --dry-run
```

自检守护：tests/selftest.c 的 test_custom 覆盖示例文件加载、
registry_find 命中、file_contains 与 file_mode_max 两类完整三段
（scan FAIL → fix → 复扫 PASS）与坏行报错；test_custom_v1 覆盖
file_not_contains 三段、file_perm 三段 + 逐段语义区分用例 +
不存在文件 info 语义、cmd_empty 两向判定、file_contains 的
ERE 命中证明。
