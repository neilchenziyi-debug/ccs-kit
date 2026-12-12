# 安全审查修复报告（2026-12-01）

基线：用户提供的 ccs-kit-v2-r3 压缩包（审计结论：不建议在当前版本上以 root
执行真实 `fix`/`auto`；核心原因是 root 修复路径会跟随用户可控符号链接，
审计方在一次性 Debian 12 容器里复现了普通用户借由 `authorized_keys` 修复把
`/etc/passwd` 写成 0 字节、且工具仍报告“修复完成并复扫通过”）。

本轮按审计建议的优先顺序修复，另修了验证中发现的一个前置缺陷（见“验证中
发现的前置问题”）。未修改任何审计范围外的行为；Windows/BSD 真机端到端
验证仍无（见“已知限制”）。

## 本轮改动

| 审计项 | 状态 | 改动 |
|---|---|---|
| P0 root fix 跟随用户可控 symlink | 已修 | 见下“P0 修复细节” |
| P0 `pw_load()` strtok 折叠空 GECOS | 已修 | `ccs_split_colon()`（util.c）按 `:` 切分保留空字段；Linux/BSD 两处 `pw_load` 与四处 group 解析改用它并加严格校验：恰好 7/4 段、末段不含 `:`、name 非空、uid/gid 严格数字（endptr 指到串尾、首字符数字、≥ 0）。`checks_v1.c` 的同名 static `split_colon` 已删除，改用共享版 |
| P1 回滚：原 symlink target 未恢复 | 已修 | `restore_entry()`（txn.c）两条链接分支都先 `readlink` 比对当前 target 与快照 target，不同则 unlink 后按快照重建；内容写到快照 target（不是当前 target） |
| P1 回滚：chown→chmod 顺序丢 setuid/setgid | 已修 | `restore_entry()` 统一为 chown（仅 root 且 have_owner 时）→ 复制/恢复 xattr/ACL → 最后 chmod；chmod 失败计入还原失败，不再静默忽略 |
| P1 事务回滚不覆盖服务/进程/账户/包管理/目录树副作用 | 已修（语义诚实化 + 服务逆向恢复） | 见下“不可逆动作” |
| P2 `CCS_AUDIT_OUT_DIR` 绕过输出目录信任校验，`.shadowfp` 可随 symlink 覆写文件 | 已修 | `users_shadow_fingerprint()` 对解析出的目录做与 `ensure_out_dir()` 相同的校验（lstat 真目录非链接、属主 == geteuid、mode & 022 == 0），不满足则整个指纹逻辑静默跳过；`.shadowfp` 读用 `open(O_RDONLY\|O_NOFOLLOW)`、写用 `open(O_WRONLY\|O_CREAT\|O_TRUNC\|O_NOFOLLOW, 0600)` + write + fsync；lstat 显示是符号链接时不读不写 |
| P2 白名单子串匹配，注释即可绕过 | 已修 | `key_line_authorized()`（strstr 子串）已删除；`ccs_ssh_key_authorized()`（util.c）解析 `[options] keytype blob [comment]`，白名单只匹配完整 key blob 或 MD5 指纹（条目可带 `MD5:` 前缀），注释永不参与判定，无法解析的行视为未授权。`docs/config-key-mapping.md` 与 `docs/bsd.md` 的白名单语义说明同步更新（旧子串条目不再生效） |
| P2/P3 终端输出未净化控制字符 | 已修 | 新增 `sanitize_terminal()`（util.c）：剥离 ANSI CSI/OSC/DCS/SOS/PM/APC 序列与除 `\n` `\t` 外的控制字符（含 DEL）；`ui_print_findings()` 经 `mask_secrets()` 后再过 `sanitize_terminal()` 打印 |
| P2/P3 文件读取无大小上限（M6 仍成立） | 部分 | `eng_read()`（POSIX/Windows）加 64 MiB 累计上限（`CCS_ENG_MAX_READ_BYTES`，engine.h），超限返回失败；txn 快照的 `copy_file_bytes()` 是独立流式拷贝，不受该上限约束。统一遍历缓存、条目数/耗时预算仍未做 |
| P2/P3 `q_step` 注释与实现不符 + argv 数组泄漏 | 已修 | 注释改成准确表述（txn 深拷贝 argv 数组与每个字符串，调用方排队后可释放自己的数组）；`q_step2/3/4`、webroot 的 chown/find 数组、`fix_accounts_hygiene` 与 `fix_empty_password_fields` 的 usermod 数组均在排队后 free（数组本身；字面量元素不释放，堆字符串由调用方释放） |
| P2/P3 `ops_recent` 数字解析宽松 | 已修 | `ops_recent()` 小时数用 strtol 严格解析：必须耗尽整个字符串、0 ≤ h ≤ 876000（约 100 年，避免 hours*3600 溢出）；非法输入落入既有“按目录处理/报错”分支 |
| 测试缺口 | 已修 | 新增 8 个 selftest 用例（见“回归测试”） |

## P0 修复细节：root fix 不再跟随用户可控 symlink

分层处理，默认拒绝跟随、只在 root 持有系统路径上保留跟随行为：

- **写原语**（txn.c）：`atomic_write()` 拆为 `atomic_write_impl(path, data, len, follow)`；
follow=1 保留原 realpath 行为（仅 /etc 等 root 持有路径）；follow=0（新
`atomic_write_nofollow()`）在 lstat 显示符号链接或非普通文件时拒绝，
rename 前再复核一次（竞态窗口内出现链接也只替换链接本身，永不写目标）。
`read_file_nofollow()`（O_NOFOLLOW + 普通文件 + 大小上限校验）供 nofollow
读路径用。`exec_fs()` 的 FS_WRITE 与其他 FS 动词在 `no_follow` 时走
nofollow 读/写分支；新排队 API `txn_queue_fs_write_nofollow()` /
`txn_queue_fs_comment_nofollow()`。
- **`authorized_keys`**（Linux/BSD checks.c，镜像修复）：scan 侧 lstat，
符号链接报 `F_FAIL "authorized_keys 是符号链接，拒绝跟随检查：%s"` 并计入
bad（不读目标、不静默跳过）；存在但非普通文件同样 F_FAIL。fix 侧写前校验：
文件须为普通文件且非符号链接、属主为该用户或 root；父目录 `~/.ssh` 须为
真目录、属主为该用户或 root、mode & 022 == 0；任一不满足跳过该用户（复扫
报 FAIL，不谎报成功）；校验通过后用 nofollow 写。scan/fix/rollback 走同一
条安全打开路径，复扫不再因空 passwd 误判“0 把密钥全部合规”（pw_load 已修）。
- **浏览器目录权限修复**（checks_v1.c）：`chmod go-rwx` 前 lstat 校验，只当
目标是真实目录（S_ISDIR，天然排除符号链接）才排队；`file_exists()` 的
stat 跟随链接，不再用作此判断。
- **Web 根修复**（checks_v1.c）：defaced 首页重写改 nofollow；`chown -R` 改
`chown -R -h`；两条 find 在路径后加 `-xdev`（不跨越挂载点）。
- **其他用户家目录 FS 动词**（checks_v1.c 全文件分类）：umask 注释
（`~/.bashrc`）、client_hygiene 的 ssh/git 修复（`~/.ssh/config`、
`~/.gitconfig`）、persistence rc 文件、Chrome/Thunderbird 偏好文件均改
nofollow；`/etc` 下的系统文件与配置驱动的 `answer_files`（管理员显式授权
的配置路径）保持原样。

## 不可逆动作（P1 语义诚实化）

- `struct action` 新增 `no_follow` / `irreversible` / 服务原状态字段
（`svc_prev_active` / `svc_prev_enabled` / `have_svc_prev`）。
- 不可逆判定：`txn_queue_quarantine`、`txn_queue_pkg_install`、全部非查询
SVC 操作、全部非 STATUS 防火墙操作置 `irreversible=1`；`step_is_irreversible()`
按 argv 首词判定：userdel/usermod/useradd/groupdel/groupadd/pkill/kill/
killall/systemctl/service/ufw/iptables/nft/firewall-cmd/apt-get/apt/dpkg/
yum/dnf/zypper/pacman/mount/umount 恒为不可逆；rm/chown/chmod/chgrp 仅递归
标志（-R/--recursive/-r/-rf）时不可逆；find 仅含 `-exec` 时不可逆
（单文件操作仍由 `run_step_snapshot_guard` 覆盖，保持可回滚）。
`action_desc()` 在 dry-run 与日志中追加“（不跟随符号链接）”/
“（不可回滚）”标注；txn.h 头注释与 `docs/verb-semantics.md` 同步更新
回滚覆盖边界（快照只覆盖文件内容、链接本身、属主与 mode）。
- 服务逆向恢复：SVC 执行前记录原 active/enabled 状态（IS_ACTIVE/
IS_ENABLED 结果）；回滚时按相反方向恢复：DISABLE→ENABLE、MASK→UNMASK
（原启用时）、原运行中则 START、RELOAD 且原未运行则 STOP；失败记日志并
计入回滚失败数。`EngSvcOp` 新增 START/ENABLE/UNMASK（systemd verb 映射、
FreeBSD sysrc/service、OpenBSD rcctl、Windows sc.exe/Set-Service 均已实现；
MASK 的逆操作在无 mask 语义的平台上退化为 enable，不启动服务；Windows
ENABLE/UNMASK 不记录原始启动类型，diag 注明）。

## 回归测试

tests/selftest.c 新增 8 个用例（均在 POSIX 主组末尾注册），另更新
test_vendor 的白名单夹具（`goodkey` → 完整 blob `AAAAGOOD`，与新语义一致；
旧子串夹具在新匹配下会被当成未授权而删错行）：

| 用例 | 覆盖 |
|---|---|
| test_split_colon_empty_fields | `ccs_split_colon` 保留空字段；字段不足/多余冒号的判定 |
| test_pw_empty_gecos | 空 GECOS 用户被枚举：未授权密钥 scan FAIL，fix 后复扫 PASS |
| test_ak_symlink | P0 容器复现的 selftest 版：authorized_keys→/etc/passwd 链接时 scan FAIL 含“符号链接”文案、fix 不写目标、passwd 字节不变、链接未动、复扫仍 FAIL |
| test_key_whitelist_comment | 注释夹带白名单串不授权；blob 全等授权；MD5 指纹（带/不带 `MD5:` 前缀）授权（指纹值以 md5sum 独立验证）；无法解析的行 fail-closed |
| test_rollback_setuid | 4755 文件事务失败回滚后 mode 仍为 4755、内容恢复 |
| test_rollback_symlink_target | 原 `link -> orig`，事务内 `ln -sf evil link` 后失败回滚：链接指回 orig、orig 内容恢复、evil 未动 |
| test_atomic_write_nofollow | nofollow 写符号链接提交失败，目标内容与链接本身都不动 |
| test_shadowfp_symlink | `.shadowfp` 符号链接指向重要文件时 scan 不跟随写，重要文件内容不变 |

## 验证中发现的前置问题（审计范围外，修复时顺带记录）

1. **selftest 在 umask 0007 下段错误（前置缺陷，与本次修复无关）**：
本机 shell 默认 umask 为 0007，`wfile()` 以 fopen 创建夹具文件得 mode
0660；custom 文件信任校验拒绝组可写文件 → `custom_load_file()` 失败 →
`registry_find("cust_banner")` 返回 NULL → `test_custom` 在
`it->scan(&f1)` 处读 NULL+0x20 段错误（169 PASS 后崩溃，ASan 定位
tests/selftest.c:1759）。**原版代码同样崩溃**（pristine 备份复现一致），
不是本次改动引入；审计报告的“selftest 0 FAIL”应是在 umask 022 的容器
环境下得到的。本次验证改在 `umask 022` 下进行，原版与修复版均全过。
建议后续把 `wfile()` 夹具 chmod 0600 或在 `test_custom` 里对 NULL `it`
提前返回，把环境相关的崩溃变成 FAIL；本次未动测试框架，只记录。
2. **审计报告的 fanalyzer 告警**：本次 `gcc -fanalyzer` 全量构建结果见
“验证”；double-free/null-deref 类告警仍以人工复核为准。

## 验证

- Linux 原生 gcc（-Wall -Wextra -Wpedantic，零警告）：构建通过。
- `make selftest`（umask 022）：**1151 PASS，0 FAIL**（原版 1101 PASS；
新增 50 条 PASS 断言），compat 179/179 PASS；扩围/win/compat 0 FAIL。
- 负向对照：把 Linux `pw_load` 还原为 strtok_r、scan/fix 的 symlink 防护
还原为旧行为后重建，selftest 中 test_pw_empty_gecos 与 test_ak_symlink
按预期失败（其余用例不受影响），证明新测试确实能抓住旧 bug；对照副本
在 /tmp/negctl（临时验证用，不随项目分发）。
- `gcc -fanalyzer` 全量构建：构建通过，**16 条告警**，逐条复核后无新增真实
  问题——2 条在新增的 util.c（`ccs_ssh_key_blob` / `ccs_ssh_key_md5_fp`
  的“leak of 'dec'”）：经代码审阅为误报，`b64_decode` 所有失败路径内部
  已 free 且不写 `*out`，调用方 `dec` 保持 NULL；ASan+LSan 实测亦无该路径
  泄漏（见下）。其余 14 条为既有代码（selftest.c 6 条、posix.c eng_shell
  的 fd 泄漏 7 条等），审计报告已述“mostly 是分析器误报”，本次未动。
- ASan+UBSan 构建（`detect_leaks=1`）：无堆越界/越界读写/未定义行为；
  LSan 报告 **2373 字节 / 75 处泄漏**，全部位于既有 vendor 代码的 argv
  字符串泄漏路径（与审计 P2/P3 所述同类），**无一处来自本次新增代码**；
  原版同条件为 **3606 字节 / 108 处**——本次修掉的 q_step/webroot/
  hygiene 几处泄漏已反映在减少量里（剩余泄漏不在本次审计修复范围内，
  未动）。
- P0 容器复现：CCS_AUDIT_ROOT 为 selftest 门控，真实 root 容器复现不可直接
用本二进制跑；selftest 用例 test_ak_symlink 即为该场景的等价复现（假根
+ 注册表 fix + 事务提交 + 复扫）。

## 已知限制 / 声明

- Windows 真实 fix 仍默认拒绝（保守设计未变）；Windows 的 SVC 逆操作与
eng_read 上限仅在 Linux 下编译通过，未真机验证。BSD 同理：checks.c 已
镜像修复，仅 Linux 下编译与 selftest 验证，未在 BSD 真机验证。
- 服务逆向恢复是 best-effort：原状态未知（查询失败）时不尝试恢复；Windows
不记录原始启动类型，ENABLE/UNMASK 后 diag 注明。
- `eng_read` 64 MiB 上限意味着超大文件会被 scan 跳过（返回失败），不是静默
截断；M6 的统一遍历缓存、条目数/耗时预算仍未做。
- 白名单语义变更是**破坏性**的：旧配置里的子串条目（如 `goodkey`）不再生效，
须改为完整 key blob 或 MD5 指纹；无法解析的密钥行一律视为未授权。
- 扫描仍非严格只读：`users` 检查会把 shadow 指纹写入输出目录（继承 bash 版
语义，仅写输出目录，不改系统）；指纹目录现受信任校验保护。
- 递归 `chown -R` / `find -exec` 仍用外部命令（已加 `-h` / `-xdev` 约束），
目录级操作无法逐文件回滚，标注“（不可回滚）”；`rm -rf`、`userdel`、`pkill`
等动作无逆操作，失败时不谎报“已回滚”。
