/* winutil.h — Windows 命令行/PowerShell 编码纯工具（设计文档 §5）。
 *
 * 本组函数不依赖 windows.h、不依赖任何平台 API，纯 C11 实现，
 * 在 Linux/BSD 上同样可编译、可 selftest（引号与编码规则在 M2 前定死，
 * 见设计 §5「规则在 M2 前定死并配 selftest」与 tests/selftest_win.c）。
 *
 * 1) 引号规则：微软文档《Everyone quotes command line arguments the wrong
 *    way》与 CommandLineToArgvW 的解析规则互为逆运算——
 *    - argv 元素不含空格/制表/换行/纵向制表/换页/双引号且非空时原样输出；
 *    - 否则整体包双引号：引号前的 n 个反斜杠写 2n+1 个再写 \"，
 *      其余位置的反斜杠原样，结尾（闭合引号前）的 n 个反斜杠写 2n 个。
 *    责任收归 engine（windows.c 的 eng_shell_argv），调用方不预转义。
 * 2) EncodedCommand：PowerShell -EncodedCommand 要求脚本先编码为
 *    UTF-16LE 字节流再做标准 base64（RFC 4648，带 '=' 填充）。
 *    输入脚本按 UTF-8 解码（含 4 字节序列 → UTF-16 代理对），
 *    非法 UTF-8 字节以 U+FFFD 替代（与 PowerShell 容错行为近似）。
 *
 * 所有函数返回 malloc'd 字符串（调用方 free），失败（OOM/空指针）返回 NULL；
 * win_quote_arg(NULL) 与空串均返回 "\"\""（一个空的带引号元素）。 */
#ifndef CCS_WINUTIL_H
#define CCS_WINUTIL_H

#include <stddef.h>

/* 对单个 argv 元素按上述规则加引号转义，返回 malloc'd 结果。 */
char *win_quote_arg(const char *arg);

/* 把 NULL 结尾的 argv 数组逐元素 win_quote_arg 后以单空格拼接为
 * CreateProcess 的 lpCommandLine 整行，返回 malloc'd 结果。
 * argv 为 NULL 或 argv[0] 为 NULL 时返回 malloc'd 空串。 */
char *win_build_cmdline(const char *const argv[]);

/* 把 UTF-8 脚本编码为 PowerShell -EncodedCommand 载荷
 * （UTF-16LE → base64），返回 malloc'd 结果；空脚本返回空串。 */
char *win_ps_encoded_command(const char *script_utf8);

/* 解析 wevtutil.exe qe <log> /f:xml 的 XML 输出：统计指定 Event ID
 * 的事件条数。first_date 非 NULL 时回填首个命中事件的 SystemTime 值
 * （TimeCreated 属性；无命中时写空串）。text 为 NULL 返回 -1；
 * deep10 D-21：空/纯空白输出是 wevtutil 无匹配事件的真实形态
 * （rc=0、无输出），返回 0（无事件）；非空但完全没有 <EventID>
 * （格式不对/旧文本格式）返回 -1（调用方按 F_UNSUPPORTED 处理，
 * 不把“解析不到”误报为“无事件”——D4-P2-33 的 false PASS 方向
 * 仍堵住）。<EventID> 带属性（如 Qualifiers="..."）同样解析。
 * 纯文本解析，无平台依赖，供 win_eventlog_cleared 与 selftest 共用。 */
int win_wevtutil_count_events(const char *text, long event_id,
                              char *first_date, size_t dsz);

/* ---- deep10 D 分片：Windows 命令输出纯解析器（真实样本格式） ----
 * 全部纯函数、无平台依赖，供 checks.c / windows.c 与 selftest 共用；
 * E 分片（checks_win_*.c / checks_server.c）如需同口径解析请复用
 * 这里，不要再写子串首行匹配版本。 */

/* auditpol /get /category:* 中某子类别的 Setting：
 * 返回 1=记录成功（Success / Success and Failure），
 * 0=No Auditing 或仅 Failure（未记录成功），-1=未找到/无法解析。
 * D-09：逐行精确匹配——trim 后行须以子类别名开头、名后为空白，
 * 且其后 Setting 须整串等于已知取值；类别标题行（"Account Logon"、
 * "Logon/Logoff"）永不命中子类别 "Logon"/"Logoff"。 */
int win_auditpol_subcat_setting(const char *text, const char *subcat);

/* deep14：同上逐行精确匹配，但要求 Success and Failure 双开：
 * 返回 1=双开，0=已找到子类别但未双开（Success/Failure/No
 * Auditing），-1=未找到/无法解析。Server 高级审计口径用。 */
int win_auditpol_subcat_both(const char *text, const char *subcat);
/* deep14 G：Setting 原始枚举 0/1/2/3（-1 未找到），CIS mask 判定。 */
int win_auditpol_subcat_mask(const char *text, const char *subcat);

/* reg.exe query 输出的键路径行是否为 parent 的子键（D-08）：
 * parent 可用 HKLM\/HKCU\ 简写，输出行是 HKEY_LOCAL_MACHINE\ 全称，
 * 内部归一后比较；行恰等于 parent（父键本身）返回 0，
 * parent + '\' + 子键名返回 1，其余返回 0。大小写不敏感。 */
/* deep14 G：netsh profile Firewall Policy/InboundUserNotification 解析。 */
int win_netsh_fw_policy(const char *text, int *inbound_block,
                        int *notif_disabled);
int win_reg_output_key_is_child(const char *line, const char *parent);

/* reg.exe query 值行解析（D-22）：真实格式
 * "    <值名>    REG_SZ    <数据>"，值名可含单个空格，列分隔为
 * 2 个以上空白 + REG_<类型> + 空白。成功返回 0 并填 name/type/data
 * （任一输出可为 NULL）；键路径行/空行/无类型列返回 -1。 */
/* deep33 B-P2-3：REG_DWORD 数据严格解析单实现（尾随垃圾/
 * 超 DWORD 范围/空数据均失败），七处复制收敛于此。0=成功。 */
int win_parse_dword_data(const char *data, long *out);
int win_parse_reg_value_line(const char *line,
                             char *name, size_t nsz,
                             char *type, size_t tsz,
                             char *data, size_t dsz);

/* sc.exe qc 输出的 START_TYPE 数值（行首锚定 "START_TYPE" + ':' +
 * 数字）：0 BOOT / 1 SYSTEM / 2 AUTO / 3 DEMAND(Manual) /
 * 4 DISABLED；解析不到返回 -1。D-14 语义：Manual(3) 不是禁用——
 * 必需服务面 0..3 均算已启用，危险服务面只有 4（或未安装）合规。 */
int win_sc_start_type(const char *text);

/* sc.exe query 输出的 STATE 数值（行首锚定 "STATE" + ':' + 数字，
 * 4=RUNNING，1=STOPPED）；解析不到返回 -1。不再子串找 "RUNNING"。 */
int win_sc_state(const char *text);

/* sc.exe 失败输出是否为指定错误码：真实形态
 * "[SC] OpenService FAILED 1060:"——按 "FAILED <code>" 词界匹配，
 * 不再裸子串（1060 出现在其他数字里不误报）。 */
int win_sc_error_is(const char *text, int code);

/* secedit /export INF 文本中 PasswordComplexity 的值（D-01）：
 * 行首锚定 "PasswordComplexity = <数字>"；返回该值（0/1），
 * 未找到返回 -1。 */
int win_secedit_password_complexity(const char *text);
/* deep14 G：secedit INF 通用数值（key = 数字），未找到 -1。 */
int win_secedit_value(const char *text, const char *key);

/* SID 串的 RID 是否为内置账户（500 Administrator / 501 Guest /
 * 503 DefaultAccount / 504 WDAGUtilityAccount，D-36）：
 * 按末段数字精确比较，不按账户名（本地化/改名均可识别）。 */
int win_sid_is_builtin_account(const char *sid);

/* netsh advfirewall show <profile> state 输出的 State 值（D-35
 * 同类子串收窄）：行首锚定 "State"、值整 token 等于 ON/OFF；
 * 返回 1=ON，0=OFF，-1=未找到（本地化输出走 -1 保守方向）。 */
int win_netsh_state_on(const char *text);

/* ---- deep9 P1-3 / 疑似1：裸命令名白名单与参数校验（纯函数） ----
 * CreateProcessA(NULL, cmdline) 的搜索顺序把 CWD 放在 PATH 之前，
 * 裸名执行可被 CWD 预置的同名 .exe/.bat/.cmd 劫持（提权身份运行）。
 * win_system_exe_relpath：裸名在系统 exe 白名单内时返回其相对
 * %SystemRoot% 的固定路径（如 "System32\\sc.exe"；powershell 在
 * System32\\WindowsPowerShell\\v1.0\\ 下；winrm 是 System32\\winrm.cmd
 * 批处理，调用方须经 cmd.exe /c 包装）。不在白名单（winget/zip/
 * zipinfo/cp 等）返回 NULL——调用方必须改用经校验的绝对路径或
 * fail-closed 拒绝，绝不裸名执行。大小写不敏感；含路径分隔符/
 * 冒号的名字一律 NULL（那不是裸名）。 */
const char *win_system_exe_relpath(const char *name);

/* where.exe 输出的 winget 绝对路径是否可信：须为盘符绝对路径、
 * basename 恰为 winget.exe、位于 WindowsApps（App Installer 别名/
 * 包目录）或 System32 之下，且无引号/控制字符/.. 路径分量。
 * CWD 相对路径、用户自建目录下的 winget.exe 一律拒绝。 */
int win_winget_path_is_trusted(const char *path);

/* winget 包 id 字符集校验（疑似1）：只允许 [A-Za-z0-9._+-]，
 * 不以 '-'（选项注入）或 '.' 开头，不含 ".."，长度 1..128。
 * 入库（解析 winget list / 注册表 ID）与排队 uninstall 前都须过。 */
int win_winget_id_is_valid(const char *id);

/* WinRM 监听地址校验（疑似1）：只允许 IP/主机名/'*' 字符集
 * [A-Za-z0-9._:*-]（含 IPv6 冒号与通配符 *），拒绝 '+'/'?'/'='/
 * 空白/引号/斜杠等可改写 winrm selector 查询语义的字符，
 * 不以 '-' 开头，长度 1..255。 */
int win_winrm_address_is_valid(const char *addr);

/* ---- deep12 B-P2-2：PowerShell pipe 分隔输出转义 ----
 * vendor PS 脚本以 'KEY='+$值+'|KEY2='... 拼接结构化行，值内
 * '|' / 换行不转义时，注册表可控字段（服务/应用 DisplayName 等）
 * 可伪造后续字段（如 DISP 内嵌 |MS=True|SIG=Valid 遮蔽真实尾部
 * 字段，UNINST 被改写致 fix 卸载任意 MSI）。PS 侧统一经 ccsE
 * 转义（%→%25 先行，再 |→%7C、CR→%0D、LF→%0A），C 侧
 * win_pipe_unescape 还原；win_pipe_field_value 另取末次命中，
 * 使未转义的伪造字段被真实尾部字段覆盖（双保险）。 */
#define WIN_PS_PIPE_ESCAPE_FN \
    "function ccsE($s){if($null -eq $s){return ''};" \
    "return ([string]$s).Replace('%','%25').Replace('|','%7C')" \
    ".Replace([string][char]13,'%0D').Replace([string][char]10,'%0A')};"

/* 原地解码 ccsE 转义（%25/%7C/%0D/%0A，大小写不敏感；其余 %XX
 * 原样保留，如 %SystemRoot% 不受影响）。s 为 NULL 时无动作。 */
void win_pipe_unescape(char *s);

/* "K=V|K2=V2" 行内段取值（末次命中 + 解码）：成功返回 0 并填
 * out（截断至 sz-1），未命中返回 -1 且 out 置空。 */
int win_pipe_field_value(const char *seg, const char *key,
                         char *out, size_t sz);

#endif /* CCS_WINUTIL_H */
