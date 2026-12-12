# ccs-kit v3 复审：deb822 软件源与发行版识别深查

审查对象：ccs-kit-v3_tar_1.gz（提交 6da2312）｜审查日期：2026-12-12｜方法：chroot 假 Debian 12 / Mint 根目录，直接运行真实二进制

（用户 2026-12-11 21:03 EST 在主聊粘贴；同日稍早还有一份叙述版，内容一致，存 user-review3-2026-12-11.md。）

## 1. 结论
这一轮找到一处很可能影响 Mint 轮次的问题，以及三处软件源解析与 apt 不一致的地方。整段注释修复、undo 还原、vsftpd 平台拆分等核心路径表现正常。

## 2. 新发现
### 2.1 真实 Mint 21 很可能自动识别不到 cp-mint（中高，未在真机验证）
- mint21 的检测条件由继承叠加：general-linux、debian12 与 /etc/linuxmint/info 存在，三者必须同时成立。
- debian12 要求 /etc/debian_version 匹配 ^12.。据我的记忆，真实 Mint 21.x 的该文件内容是 bookworm/sid，不是 12.x，所以条件永远不成立。
- 实测：我造的 Mint 环境（debian_version 为 bookworm/sid，/etc/linuxmint/info 存在）选中的是 general-linux，不是 mint21 或 cp-mint。
- 项目里唯一用到 bookworm/sid 的测试只测发行版分类，没有测画像检测。
- 后果：Mint 镜像上不显式指定 --profile cp-mint，就会落到 base 档位，Mint 专项检查和 cp-core 档位都不生效。
- 建议：在真 Mint 21 虚拟机上运行 cat /etc/debian_version 确认。若确为 bookworm/sid，让 mint21 不继承 debian12 的版本正则，或把检测改为“任一匹配”。

### 2.2 Enabled: off 被当成启用（中，false PASS）
- parse_bool_val 只认 true、yes、1 与 false、no、0。据我所知 apt 还接受 on/off、enable/disable、with/without，这一点我没有查源码核实。
- 实测：安全源段写 Enabled: off 时，debian_security_sources 仍报 PASS“安全源存在”，而实际该源已被 apt 忽略。Enabled: no 与 Enabled: False 则正确判为缺失。
- 该函数在 checks_debian.c 和 checks_mint.c 各有一份拷贝，容易漂移。建议补全取值并合并为一份。

### 2.3 CRLF 的 .sources 文件会误判（低到中，false FAIL）
- skip_sp 只跳过空格和制表符，\r 不算空白，CRLF 文件里的空行不被识别为段分隔，相邻段被合并。
- 实测：主源与 updates 源被报“缺失”，其实都存在。
- 我记得 apt 能容忍 CRLF，但这点没有验证。

### 2.4 字段名大小写敏感（低，false FAIL）
- deb822 字段名按规范不区分大小写，我认为 apt 也是如此（未验证）。
- 实测：小写的 uris:、suites: 会让主源、updates、安全源三仓全部报缺失。

## 3. 确认正常的部分
| 项目 | 结果 |
|---|---|
| 整段注释修复 | 错代号段、cdrom 段被整段注释，合法段和文件头注释原样保留；带多行内嵌 Signed-By 密钥块的段也注释正确 |
| undo 还原 | 还原后与原文件逐字节一致（diff 为空） |
| fix 部分成功 | 已做的注释不会因“缺安全源”这种无法自动补的问题被回滚，仅该项计为失败 |
| legacy 与 deb-src | [trusted=yes] 能抓到；只有 deb-src 的安全源段被判为缺失；被注释的官方安全源给出 WARN |
| P0-2 vsftpd | Debian 与 Mint 的 deny 清单已拆分，Mint 上代码级豁免 vsftpd，并新增 mint_vsftpd_anon 检查 |
| host 判定 | security.debian.org.evil.example 这类后缀仿冒不会被当作官方源；但它被当作“自定义镜像”保留并报 PASS，没有告警 |
| 安全姿态 | root 运行时拒绝从当前目录加载出厂模板（fail-closed） |

## 4. 建议顺序
1. 在真 Mint 21 虚拟机确认 /etc/debian_version，再决定如何修 mint21 的检测条件。这决定 Mint 轮次是否必须依赖手动 --profile cp-mint。
2. 补全并合并 parse_bool_val，使 Enabled 的取值与 apt 一致。
3. split_lines 与 skip_sp 统一处理 \r，字段名匹配改为不区分大小写。
4. 考虑对后缀仿冒域名（如 security.debian.org.evil.example）给 WARN 而非 PASS。

## 5. 未覆盖
- required_software 的三分证据（U4）、persistence_shell 词边界、user_password_age、Mint 服务清单：只读了修复报告，没有动态验证。
- Windows 相关代码未运行；本轮没有重跑 ASan 与 fuzz。
- 所有 Mint 相关结论依赖我对真实 Mint 文件内容的记忆，需要真机核实。
