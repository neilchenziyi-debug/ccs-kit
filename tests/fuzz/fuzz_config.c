/* fuzz_config.c — config 解析 fuzz 驱动（deep6 N3）。
 *
 * 用法：fuzz_config <输入文件>
 * 以 CFG_SRC_EXPLICIT（显式 --config 口径，不经特权信任判定）调
 * cfg_load_layered() 解析整个输入，再枚举条目、复位。解析失败是
 * 正常结果（返回 -1），驱动恒返回 0；只有崩溃 / sanitizer 报错
 * 才算 fuzz 命中（由 runner 按退出码判定）。
 *
 * config 解析器是本工具最大的不可信输入攻击面（schema/继承链/
 * 检测谓词全部由此进），故语料覆盖 deep4 的 34 个畸形配置思路：
 * 截断、随机翻转、NUL 注入、重复拼接、10 万字符长行、去括号、
 * 空文件、5000 字符键值、二进制字节。
 */
#include <stdio.h>
#include <stdlib.h>

#include "config.h"

int main(int argc, char **argv)
{
    if (argc < 2) return 0;
    /* 解析（失败也正常：畸形配置应被干净拒绝，不应崩溃）。 */
    (void)cfg_load_layered(argv[1], CFG_SRC_EXPLICIT);
    /* 顺带走一遍条目枚举/取值路径，扩大解析后状态的覆盖面。 */
    int n = cfg_entry_count();
    for (int i = 0; i < n; i++) {
        (void)cfg_entry_section(i);
        (void)cfg_entry_key(i);
        (void)cfg_entry_value(i);
        (void)cfg_entry_source(i);
    }
    int ns = 0;
    char **secs = cfg_list_sections(&ns);
    if (secs) {
        for (int i = 0; i < ns; i++) {
            int nk = 0;
            char **keys = cfg_list_keys(secs[i], &nk);
            if (keys) cfg_free_list(keys, nk);
        }
        cfg_free_list(secs, ns);
    }
    (void)cfg_get("core", "schema_validation");
    cfg_reset();
    cfg_reset_load_audit();
    return 0;
}
