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
 * 输出中完全没有 <EventID>（空输出/格式不对）同样返回 -1（调用方按
 * F_UNSUPPORTED 处理，不把“解析不到”误报为“无事件”——D4-P2-33，
 * 旧 /f:text 实现的 false PASS 方向已修）。纯文本解析，无平台依赖，
 * 供 win_eventlog_cleared 的 scan 判定与 selftest 共用。 */
int win_wevtutil_count_events(const char *text, long event_id,
                              char *first_date, size_t dsz);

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

#endif /* CCS_WINUTIL_H */
