/* facts.h — 通用事实层（v3 M1，设计文档 §3.1.2 / §4.1）。
 * 事实键是 detect 求值器的唯一输入来源；新增事实键只能进本层，
 * detect/profile 里不写事实专用的 if 分支。
 * 事实键（M1 冻结集 + M3S Windows Server 扩展）：
 *   os_release.id / .version_id / .id_like / .version_codename /
 *   .pretty_name / .name（另：/etc/os-release 其余字段以
 *   os_release.<小写键名> 同样收录，供后续 profile 复用）
 *   os.name（Linux/Windows/FreeBSD/OpenBSD/NetBSD/Other）
 *   os.version / default_shell / pkg_manager / service_manager /
 *   firewall_backend（均取 eng_probe()）。
 *   windows.product_type（Server/Client；见下）
 *   windows.product_type_raw（WinNT/ServerNT/LanmanNT 原值；deep14：
 *     LanmanNT=域控制器，归一化为 Server 后 DC 身份丢失，故保留原值）
 *   windows.is_dc（1=LanmanNT 域控制器，0=WinNT/ServerNT 非 DC；
 *     ProductType 读不到时缺席=unknown，不猜测）
 *   windows.build（CurrentBuildNumber 原值，如 17763=2019、20348=2022）
 *   windows.caption（ProductName 原值，如 "Windows Server 2022 Datacenter"）
 *   windows.installation_type（Server Core / Desktop Experience；见下）
 *   windows.roles（已安装角色名逗号串，如 DNS,DHCP,Web-Server）
 *   windows.features（已安装角色+功能名逗号串）
 * Windows 事实采集通道（只读探测，与 vendor/windows/checks.c 同源）：
 *   product_type/build/caption/installation_type 走 reg.exe query
 *   （ProductOptions\ProductType；CurrentVersion 下 CurrentBuildNumber /
 *   ProductName / InstallationType）；roles/features 走 PowerShell
 *   Get-WindowsFeature -EncodedCommand（只读枚举）。
 * 归一化（只做值域映射，不编造值）：ProductType WinNT→Client、
 *   ServerNT→Server、LanmanNT→Server（域控制器亦为 Server 安装）；
 *   InstallationType "Server"→Desktop Experience、"Server Core"保持；
 *   其余原值原样收录。任一通道失败只缺失对应键，不影响其余键。
 * unknown 语义：非 Windows 宿主上不尝试采集，windows.* 键一律
 *   缺席（fact_get 返回 NULL）；Windows 上采集失败同样缺席。缺席的键
 *   在 detect 求值里是未命中（0），不是错误；角色检查据此判不适用。 */
#ifndef CCS_CORE_FACTS_H
#define CCS_CORE_FACTS_H

struct fact_entry {
    char *key;
    char *value;
};

struct fact_set {
    struct fact_entry *entries;
    int n;
    int cap;
};

/* 收集当前环境事实：解析 /etc/os-release（走 ccs_audit_root()，
 * selftest 可用假根），其余取 eng_probe()。Windows 下 os-release
 * 不存在时只填平台事实。每次调用重新探测，不缓存（调用方决定缓存）。
 * 失败只返回空/部分事实集，不返回 NULL（内存耗尽除外：xmalloc 行为）。
 * Windows 事实只在 eng_probe() 判 Windows 时采集；非 Windows 宿主上
 * windows.* 键一律缺席（unknown），不伪造。 */
struct fact_set *facts_collect(void);

/* 按扫描缓存的事实集（M3S-B，设计 §3.8：一次 Get-WindowsFeature 约
 * 数秒，单次扫描内多项角色检查不得各调一次 facts_collect）。
 * 首次调用采集并缓存，后续调用返回同一事实集（调用方不得释放/修改）；
 * 扫描结束由调用方调 facts_cached_release() 释放（生产扫描进程短命，
 * 退出时由系统回收亦可；自检与长驻调用方必须显式释放）。
 * facts_cached_inject() 接管给定事实集的所有权并作为缓存内容
 * （旧缓存先释放），供自检注入 fake 事实；注入后 facts_collect_cached()
 * 直接返回它，不再重新采集。NULL 注入无操作。 */
struct fact_set *facts_collect_cached(void);
void facts_cached_release(void);
void facts_cached_inject(struct fact_set *fs);

/* 新建空事实集（调用方 facts_free）。供自检注入 fake 事实：
 * 只有 facts_collect 做真实采集；本函数只建容器，不探测。 */
struct fact_set *facts_new_empty(void);

/* 注入或覆写一条事实（通用；detect 求值器只读本表）。
 * key/value 为 NULL 或空串时不做任何事。 */
void facts_put(struct fact_set *fs, const char *key, const char *value);

/* 未知键返回 NULL。返回指针归 fact_set 所有，调用方不得释放/修改。 */
const char *fact_get(const struct fact_set *fs, const char *key);

void facts_free(struct fact_set *fs);

#endif /* CCS_CORE_FACTS_H */
