/* forensics.h — 取证辅助子命令族（v3 M2 Linux 面 + M4 Windows 适配与
 * ctime/mtime 聚类，设计文档 §3.12）。
 * 定位：CP forensics questions 是人工问答题；本模块不做自动答题机，
 * 只提供只读候选答案底稿。硬约束：
 *   - 默认只读：除 decode 的纯内存变换外，各子命令默认只读；写文件、
 *     更新 locate 数据库、终止进程、清理证据一律不在默认路径里。
 *   - 唯一写文件的子命令是 report，且只写显式 --output（文本）与
 *     显式 --json-output / --ndjson-output（机读）指定的路径。
 *   - 每条候选尽量带时间/用户/路径三要素；无法取得时写 unknown，
 *     不得编造。
 *   - 聚类（timeline --cluster，M4）与 Guesser（src/core/guesser.c，
 *     §3.13）只输出候选清单，fix_tier 为 audit-only：不修、不删、
 *     不写答案文件、不与 scoring service 交互。
 * 路径口径：Linux 探测路径走 ccs_audit_root() 前缀（与 facts.c 的
 * rooted() 同语义）；生产环境 root 为空即真实系统，selftest 用
 * CCS_AUDIT_ROOT 假根。Windows 探测路径走 fr_win 映射：真实 Windows
 * 宿主用 C:/... 原路径，假根下用 <root>/C/...（selftest 以假根内
 * 存在 C/ 目录判定为 Windows 夹具）；Linux 宿主无假根时 Windows
 * 分支一律诚实降级（F_UNSUPPORTED 口径的说明行），不得假成功。
 * 只读探测一律用引擎原语 eng_read/eng_exists/只读命令 argv，禁止
 * shell 拼接。
 * 期望值读取（如需）统一走 profile_expected_value()（M2-D 提供）；
 * 本模块以弱符号引用，链接期缺失时退化为 NULL（不取期望值）。 */
#ifndef CCS_CORE_FORENSICS_H
#define CCS_CORE_FORENSICS_H

#include <stdio.h>
#include <time.h>

/* forensics 子命令通用选项（由 forensics_cmd 解析 CLI 填充）。 */
struct forensics_opts {
    const char *path;        /* --path：walk/search 作用域（绝对路径走假根前缀） */
    const char *user;        /* --user：按 owner 名或 uid 过滤 */
    const char *since;       /* --since：YYYY-MM-DD[ HH:MM:SS] */
    const char *until;       /* --until：同上 */
    long limit;              /* --limit N：输出条目上限（0=各子命令默认值） */
    const char *keyword;     /* search <keyword> 的关键字 */
    const char *output;      /* report --output：文本报告路径（唯一写入口之一） */
    const char *json_output; /* report --json-output：机读 JSON 路径 */
    const char *ndjson_output; /* report --ndjson-output：机读 NDJSON 路径 */
    int force;               /* report --force：允许覆盖已存在的输出文件
                              *（D4-P1-1：缺省拒绝覆盖；--force 仍受符号链接/
                              * 硬链接/敏感目标/父目录信任检查约束）。 */
    const char *decode_input;  /* decode 的输入串（或 --file 的文件路径） */
    int decode_is_file;      /* decode_input 是否为 --file 路径 */
    int json;                /* --json：单子命令也输出一行 JSON 摘要到 stdout */
    int cluster;             /* timeline --cluster：做 ctime/mtime 聚类找埋点 */
    long cluster_window;     /* --cluster-window 秒：聚类窗宽（0=缺省 3600） */
    int cluster_min;         /* --cluster-min N：峰值窗最少文件数（0=缺省 5） */
    /* --time-budget 秒换算成的毫秒（P2-5 全局时间预算）：
     *   >0 = 本次显式预算；==0 = 未指定（走环境变量/默认值）；
     *   <0 = 不限（CLI/env 里 0 或负数同样表示不限）。 */
    long time_budget_ms;
    unsigned seen_mask;      /* D11-P2-7：CLI 已设选项位（适用性校验） */
};

/* 子命令入口：argv[0] 为子命令名（timeline/users/.../report），其后为
 * 该子命令的参数。out 为人类可读输出流。返回进程退出码（0=成功，
 * 1=执行失败，2=用法错误）。 */
int forensics_cmd(int argc, char **argv, FILE *out);

/* ---- decode 纯函数（可单测，无 I/O） ---- */
/* base64 解码：忽略空白；缺失 padding 自动补齐；非法字符返回 NULL。
 * out_len 为解码字节数（不含 NUL；返回串另补 NUL 方便当文本用）。 */
char *forensics_b64_decode(const char *s, size_t *out_len);
/* ROT13（对合；输入 NULL 返回 NULL）。 */
char *forensics_rot13(const char *s);
/* hex 解码：偶长度、全 hex 字符，否则 NULL。 */
char *forensics_hex_decode(const char *s, size_t *out_len);
/* URL 解码：%XX 与 '+'→空格；非法 % 序列原样保留。 */
char *forensics_url_decode(const char *s);
/* HTML 实体解码：&amp; &lt; &gt; &quot; &apos; &#NN; &#xNN;；未知实体原样保留。 */
char *forensics_html_decode(const char *s);

/* 解码链搜索（BFS，深度上限 3，变换：base64/ROT13/hex/URL/HTML/reverse）。
 * 找到可读候选（置信度 >= 0.6）返回 1 并置 plain_out（malloc'd 明文）、
 * chain_out（malloc'd，如 "base64->rot13"；输入本身可读时为 "(input)"）、
 * conf_out（0..1，仅用于排序，不得包装为“正确答案概率”）。
 * 无候选返回 0（plain_out 与 chain_out 置 NULL，conf_out 置 0）。
 * 输入过长（>4096 字节）返回 -1。 */
int forensics_decode_best(const char *input, char **plain_out, char **chain_out,
                          double *conf_out);

/* ---- 各子命令收集器（供 report 复用；写人类可读输出到 out，
 * 返回找到的条目数，<0=执行错误）。收集器在 report 模式下同时向
 * 机读条目表追加记录（见 forensics_collect_enable）。 ---- */
int forensics_run_timeline(const struct forensics_opts *o, FILE *out);
int forensics_run_users(const struct forensics_opts *o, FILE *out);
int forensics_run_find_media(const struct forensics_opts *o, FILE *out);
int forensics_run_search(const struct forensics_opts *o, FILE *out);
int forensics_run_startup(const struct forensics_opts *o, FILE *out);
int forensics_run_procs(const struct forensics_opts *o, FILE *out);
int forensics_run_browser(const struct forensics_opts *o, FILE *out);
int forensics_run_logs(const struct forensics_opts *o, FILE *out);
int forensics_run_decode(const struct forensics_opts *o, FILE *out);
int forensics_run_report(const struct forensics_opts *o, FILE *out);

/* ---- 机读条目表（report 模式） ---- */
void forensics_collect_enable(int on);
int forensics_collect_count(void);
/* 以 JSON 数组文本写出全部条目（调用方释放返回串；无条目时为 "[]"）。 */
char *forensics_collect_json(void);
/* 以 NDJSON 文本写出全部条目（每行一个对象；无条目时为空串）。 */
char *forensics_collect_ndjson(void);

/* 机读条目快照（供 Guesser 消费；与 forensics_collect_json 同源）。
 * 返回深拷贝数组（调用方用 forensics_collect_snapshot_free 释放）；
 * 无条目时返回 NULL 且 *n_out=0。调用前须先 forensics_collect_enable(1)
 * 并跑过收集器；快照后调 forensics_collect_reset() 清空表。 */
struct forensic_entry {
    char *section;
    char *time_s;
    char *user;
    char *path;
    char *detail;
    double confidence; /* -1=不适用 */
};
int forensics_collect_snapshot(struct forensic_entry **out);
void forensics_collect_snapshot_free(struct forensic_entry *v, int n);
void forensics_collect_reset(void);
/* D11-P1-7：条目表上限丢弃计数与按节明细（JSON 对象文本）。 */
long forensics_collect_dropped(void);
char *forensics_collect_dropped_json(void);

/* ---- 时间解析与安装时间（聚类/Guesser 共用） ---- */
/* "YYYY-MM-DD[ HH:MM:SS]" → time_t；失败返回 (time_t)-1。 */
time_t forensics_parse_time(const char *s);
/* 系统安装时间（只读代理值）：Linux 取 /etc/machine-id 的 mtime
 *（安装时创建、极少被改；缺失时取 /var/log/installer 目录 mtime，
 * 再缺失返回 (time_t)-1）；Windows 取 CurrentVersion\InstallDate
 *（注册表值；假根下读 C/Windows/install-date.txt 的 epoch 秒）。
 * 事实缺失时返回 (time_t)-1（unknown），不猜测。 */
time_t forensics_install_time(void);
/* 当前是否应走 Windows 分支：真实 Windows 宿主，或假根内存在 C/
 * 目录（Windows 夹具）。Linux 宿主无假根时返回 0。 */
int forensics_windows_available(void);

/* ---- ctime/mtime 聚类找埋点（M4，设计文档 §3.2.1 取证 deep 第 4 项、
 * §3.12 timeline、§3.13 新 pattern） ----
 * 缺省参数（自测锁定，见 tests/selftest_m4_forensics.c）：
 *   窗宽 FORENSICS_CLUSTER_WINDOW_SEC = 3600 秒（1 小时）；
 *   峰值最少文件数 FORENSICS_CLUSTER_MIN_FILES = 5；
 *   ctime 权重 1.0（难伪造），mtime 权重 0.5（易伪造）。
 * 判定：mtime 与 ctime 双路分桶取并集（D-P1-5 deep12）。mtime 路：
 * 加权分 = mtime 桶内文件数×0.5 + 同窗 ctime 亦落窗数×1.0。ctime 路：
 * 加权分 = ctime 桶内文件数×1.0 + 同窗 mtime 亦落窗数×0.5，且须有
 * >=min_files 个文件 mtime 在窗外（timestomp 形态：mtime 被摊开或
 * 统一改旧、ctime 集中），并满足 mtime 跨度 >7 天或 >=min_files 个
 * 文件 ctime-mtime >30 天——ctime 退化为同一时刻且 mtime 亦集中、
 * 或过半文件 ctime 同窗（批量拷贝/安装退化）不单独成峰。峰值须同时满足主信号桶内文件数
 * >= min_files 与（加权分 >= 2 × 其余同路桶加权分的下中位数，或
 * 主信号文件数 >= 2×min_files——大量等高 decoy 桶抬高 median 时
 * 大峰不被压掉）。窗按
 * 加权分倒序返回，最多 cap 个；无峰值返回 0。
 * 误报排除不在本纯函数内：由 forensics_run_timeline_cluster 按
 * 安装时间与包管理/更新日志交叉排除，排除后仍命中的才列为候选。
 * fix_tier：audit-only（只输出候选清单，不修、不删）。 */
#define FORENSICS_CLUSTER_WINDOW_SEC 3600
#define FORENSICS_CLUSTER_MIN_FILES 5
#define FORENSICS_CLUSTER_CTIME_WEIGHT 1.0
#define FORENSICS_CLUSTER_MTIME_WEIGHT 0.5
#define FORENSICS_CLUSTER_MAX_WINDOWS 5

struct forensics_time_point {
    time_t mtime;
    time_t ctime;
};

struct forensics_cluster_window {
    time_t start, end;   /* 窗 [start, end) */
    int n_files;         /* 窗内去重文件数（ctime 或 mtime 落窗） */
    int n_mtime;         /* 窗内 mtime 落窗文件数 */
    int n_ctime;         /* 窗内 ctime 落窗文件数 */
    int ctime_peak;      /* 1=ctime 路成峰（timestomp 形态） */
    double score;        /* 加权分 */
    int excluded;        /* 0=候选，1=已排除（仅 runner 填写） */
    char reason[320];    /* excluded 时为排除说明，否则为空串 */
};

int forensics_cluster_find(const struct forensics_time_point *pts, int n,
                           long window_sec, int min_files,
                           struct forensics_cluster_window *out, int cap);
/* timeline --cluster 入口：全盘 ctime/mtime 聚类，输出峰值窗 + 窗内
 * 文件（时间/用户/路径三要素）+ 排除说明；返回候选窗内文件数，
 * <0=执行错误。输出同时含机器可解析行（CLUSTER-WINDOW: /
 * CLUSTER-FILE: 前缀）供 Guesser pattern 7 消费。 */
int forensics_run_timeline_cluster(const struct forensics_opts *o, FILE *out);

/* ---- M5 deep：决赛深度取证扩展（设计文档 §3.2.1 取证 deep 行、
 * §3.12/§3.13，§5.5 先审计后修复；全部 audit-only，只报告、不判定
 * 为确定后门、不修、不删） ----
 * D1 深度持久化：WMI event subscription 三元组、Run 键变体（RunOnce /
 * Policies Run / IFEO 调试器劫持 / AppInit_DLLs / Winlogon
 * Shell-Userinit）、fileless 命令链、伪装名服务/任务耦合、systemd
 * timer 链与 path 触发（Linux 等价面）。
 * D2 反取证检测：每种形态的定义见各纯函数注释；只对定义形态报警。
 * D3 痕迹链关联：时间线/登录/持久化/进程/日志/浏览器证据按时间/
 * 用户/路径关联成链，缺失要素写 unknown。 */

/* fileless 命令链分类（纯函数）：解释器 + 远程/编码载荷才算候选。
 *   powershell/pwsh + (-enc|-EncodedCommand|FromBase64String|IEX|
 *     Invoke-Expression|DownloadString|DownloadFile|WebClient)
 *   wscript/cscript + 远程脚本（http/https/UNC 的 .vbs/.js/.wsf）
 *   mshta + (http/https/javascript:)；rundll32 + (javascript:|http)
 *   bitsadmin + (/transfer + http)；certutil + (-urlcache/-f + http)
 *   regsvr32 + (/i:http|scrobj.dll)
 *   Linux：bash/sh/python/perl/ruby + (curl|wget 管道进解释器 |
 *     base64 -d 管道 | /dev/tcp/)
 * 命中返回 1 并置 kind_out（如 "powershell-encoded"、
 * "shell-pipe-download"）；否则返回 0（kind_out 置空串）。
 * 注意：仅解释器本身（如 powershell -File script.ps1）或仅下载工具
 * （curl http://...）不算 fileless——那是 M4 的可疑命令标记。 */
int forensics_fileless_classify(const char *cmd, char *kind_out, size_t kind_n);

/* 名称相似性：不区分大小写的 Levenshtein 编辑距离（纯函数）。
 * 伪装名判定用它：与已知系统名距离 <=2 且路径证据不一致时才标候选。 */
int forensics_name_distance(const char *a, const char *b);

/* WMI 三元组完整性（纯函数）：filter/consumer/binding 三者均非空
 * 才算完整订阅；缺任一者为孤儿（WMI-ORPHAN），只报告、不当作订阅。 */
int forensics_wmi_triple_complete(const char *filter, const char *consumer,
                                  const char *binding);

/* RecordID/序列缺口（纯函数）：对按文件顺序给出的记录号序列，
 * 仅当前进跳变（rec > prev+1）计一次缺口，缺口 [prev+1, rec-1]、
 * 缺失条数 missing = rec-prev-1；倒序/重复记录号不计（轮转/重放
 * 不是缺口）。返回缺口数（<=cap），out 按出现顺序填充。 */
#define FORENSICS_RECORD_GAPS_MAX 8
struct forensics_record_gap {
    long long start_record, end_record; /* 缺失区间（含）；RecordID 是 64 位域 */
    long long missing;                  /* 缺失条数估计 */
};
int forensics_record_gaps(const long long *recs, int n,
                          struct forensics_record_gap *out, int cap);

/* log-clear 三联判定（纯函数）：清除事件 + 缺口 + 残留索引三者齐备
 * 才报警。调用方传入的 has_gap 必须是“与清除事件相邻的缺口”
 * （缺口窗与清除事件时间相距 <=3600 秒，或记录顺序上清除事件在
 * 缺口后 10 条记录内；时间与记录顺序均不可得时不传 1）。
 * has_residual：首记录号 >1（更早记录曾存在），或轮转/归档日志
 * 文件存在且含更早条目，或清除后事件引用了保留日志中无创建事件
 * 的对象。任一信号单独出现只记 SINGLE-SIGNAL 注记，不报警。 */
int forensics_logclear_triple(int has_clear, int has_gap, int has_residual);

/* 异常批量时间戳分组（纯函数）：按 identical mtime（精确到秒）分组，
 * 组内文件数 >= FORENSICS_BATCH_MIN_FILES 且 ctime 至少有 2 个不同
 * 值（ctime 不同才说明“同一 mtime 秒是后改的”，ctime 全相同则
 * 可能是同一秒内正常创建）。返回组数（按文件数倒序），out 填充
 * mtime/文件数/不同 ctime 数/ctime 跨度。包管理日志交叉排除不在
 * 本纯函数内：由 runner 判定（窗内包管理日志 >=3 行且多数文件在
 * 系统目录 → 正常批量安装，不报警）。 */
#define FORENSICS_BATCH_MIN_FILES 3
struct forensics_batch_group {
    time_t mtime;
    int n_files;
    int n_ctime_distinct;
    time_t ctime_min, ctime_max;
};
int forensics_batch_groups(const struct forensics_time_point *pts, int n,
                           struct forensics_batch_group *out, int cap);

/* timestomp 三方矛盾（纯函数）：仅当 mtime/ctime 矛盾（ctime-mtime
 * > 30 天）且至少一个第三方来源（日志时间 log_time 或 USN/journal
 * 时间 journal_time，-1=unknown）落在 ctime 前后 7 天内（佐证
 * ctime 为真实事件时间、mtime 为异常值）才返回 1。第三方来源
 * 均 unknown 时返回 0（只保留 M4 的 TIMESTOMP? 注记）；第三方
 * 来源佐证 mtime（落在 mtime 前后 7 天内）时返回 0（备份恢复/
 * 归档解压的 mtime 可能是真实的，不报警）。 */
int forensics_timestomp_cross(time_t mtime, time_t ctime, time_t log_time,
                              time_t journal_time);

/* 痕迹链关联（纯函数，供 report 与 chains 子命令共用）：
 * 关联规则（打印在每条链首，缺失要素写 unknown）：
 *   R1 同对象+同用户+时间窗：同一对象（路径 basename 或 detail 中
 *       的路径对象）在 >=2 个 section 出现，且用户相同（一方
 *       unknown 时容忍），且已知时间跨度 <=24 小时；
 *   R2 同用户+时间窗：同一用户在 >=3 个 section 出现，且已知时间
 *       跨度 <=24 小时（已知时间 <2 个时窗写 unknown，仍成链）；
 *   R3 同路径（时间可缺）：同一路径对象在 >=2 个 section 出现，
 *       时间要素缺失或跨度 >24 小时也成链，但规则标 R3、窗写
 *       unknown 或实际跨度，由人工判断是否为同一事件。
 * 每条链以 "CHAIN:" 行输出（id/rule/object/user/window/sections/
 * evidence 数），其后逐条证据（section/time/user/path/detail，
 * 缺失写 unknown）。同一条目只进一条链（按组规模倒序贪心分配）。
 * 无链返回 0。 */
int forensics_trace_chains(const struct forensic_entry *ents, int n, FILE *out);
/* chains 子命令入口：自跑收集器（timeline/users/find-media/startup/
 * procs/browser/logs）后调 forensics_trace_chains；返回链数，<0=失败。 */
int forensics_run_chains(const struct forensics_opts *o, FILE *out);
/* antiforensics 子命令入口：汇总 logs + timeline --cluster + timeline
 * 的深层反取证信号（log-clear 三联、RecordID/序列缺口、批量时间戳、
 * timestomp 三方矛盾），打印各信号与总 verdict；返回信号数，<0=失败。 */
int forensics_run_antiforensics(const struct forensics_opts *o, FILE *out);

/* ---- 全局时间预算（P2-5，2026-12-06：report/chains 等多子命令重复
 * 大范围遍历造成慢扫描） ----
 * 语义：一次顶层调用（forensics_cmd 分发的一条子命令，或直接调
 * forensics_run_report/chains/antiforensics）共享一个 deadline；
 * deadline 用单调时钟（Linux clock_gettime CLOCK_MONOTONIC /
 * Windows GetTickCount64）算，不受系统时间跳变影响。
 * 预算来源（优先级自高向低）：
 *   1. opts->time_budget_ms（CLI --time-budget <秒> 换算而来）；
 *   2. 环境变量 CCS_AUDIT_FORENSICS_TIME_BUDGET（秒，可带小数）；
 *   3. 默认 FORENSICS_TIME_BUDGET_DEFAULT_MS（120 秒）。
 * 0 或负数表示不限（CLI/env 口径；结构体字段 0 表示“未指定”，
 * 走 env/默认）。无效 env（非数字、NaN、尾随杂字符）静默走默认，
 * 不报错——预算是防护栏，不是配置校验。
 * 不用 [forensics] 配置项的原因：forensics 分发路径不加载配置文件
 * （main.c 的 cmd_forensics 不走 load_config_or_die），配置值能否
 * 生效取决于调用路径；CLI/env 在任何调用路径下都明确生效、可测试。
 * 默认值 120 秒的理由：单次 walk 上限 20000 文件，正常磁盘上
 * timeline/find-media/search 各只需数秒；report 内部约 7 次
 * walk + 若干定长文件读取，正常在 120 秒内完成，不会误触发；
 * 只有重复大范围遍历（超大目录树、慢盘、report+chains 连跑）
 * 才会触顶。触顶不是错误：遍历干净停止，已收集的部分结果
 * 照常输出，并打印“时间预算耗尽，已停止遍历，已产出部分结果”。
 * 检查粒度：每 64 个目录项与每次进入子目录各检查一次；单文件
 * 内容扫描（上限 4MiB）与定长文件读取不在检查点内——它们已有
 * 各自的大小界，单次耗时有界。
 * 生效范围：经 fr_walk_rec/fr_walk_abs_roots 的全部 walk
 * （timeline、timeline --cluster、find-media、search），从而覆盖
 * report（内含 timeline/users/find-media/search×2/startup/procs/
 * browser/logs + chains 节）与 chains（内含 7 个收集器）以及
 * antiforensics（内含 logs + timeline + timeline --cluster）。
 * 不直接调 walk 的收集器（users/startup/procs/browser/logs 的
 * 定长文件读取）不受预算截断，但它们不遍历目录树、耗时有界。
 * start 已在一次调用内启用时保持原 deadline（report 经
 * forensics_cmd 进入时不延长预算）；finish 清掉本次状态
 * （active 与 exceeded 均复位），供同进程内下一次调用重建。
 * 预算 deadline 钳到“现在 + 100 年”，极大预算值不会溢出。 */
#define FORENSICS_TIME_BUDGET_DEFAULT_MS 120000L
#define FORENSICS_TIME_BUDGET_ENV "CCS_AUDIT_FORENSICS_TIME_BUDGET"
/* 生效预算毫秒；<=0 表示不限（-1 为约定返回值）。 */
long forensics_effective_budget_ms(const struct forensics_opts *o);
/* 按 o（可为 NULL，走 env/默认）建立本次 deadline；已启用时保持原值。 */
void forensics_budget_start(const struct forensics_opts *o);
/* 清掉本次预算状态（active 与 exceeded 均复位）。 */
void forensics_budget_finish(void);
/* 本次是否已到 deadline（未启用返回 0；首次到时置 exceeded 标志）。 */
int forensics_budget_expired(void);
/* 本次是否触发过超时（供各收集器在 walk 后打印预算提示用）。 */
int forensics_budget_exceeded_flag(void);
/* 本次生效预算秒；不限/未启用返回 -1。 */
double forensics_budget_seconds(void);
/* 剩余预算毫秒；不限/未启用 -1，已耗尽 0。 */
long forensics_budget_remaining_ms(void);

/* ---- config 接入（设计文档 §3.12 末段） ---- */
/* forensics_autorun：读 [forensics] autorun 列表（cfg_get_list 口径）。
 * 未配置返回 NULL（*n_out=0）。返回数组用 cfg_free_list 释放。 */
char **forensics_autorun_list(int *n_out);
/* P2-6：配置解析失败时 1（部分条目已清空，custom/autorun 拒绝执行）。 */
int forensics_config_broken(void);
/* 自定义取证步骤：读 [forensics.custom] <name> 的 argv 声明（空白切分，
 * 支持单/双引号分组），以 eng_shell_argv 直传执行，输出进 out。
 * 0=成功，1=未声明该步骤，-1=执行失败。禁止 shell 拼接。 */
int forensics_run_custom_step(const char *name, FILE *out);

#endif /* CCS_CORE_FORENSICS_H */
