/* fuzz_regex.c — 自定义正则（compat Thompson NFA）fuzz 驱动（deep6 N3）。
 *
 * 用法：fuzz_regex <输入文件>
 * 输入格式（行分隔）：
 *   第 1 行：ERE 模式
 *   其余行：待匹配主题串（最多 64 行，每行截断到 8 KiB）
 * 对每种常用 cflags 组合做 ccs_regcomp + ccs_regexec + ccs_regfree，
 * 并对同一模式/主题串再做一次 ccs_fnmatch。编译失败是正常结果，
 * 驱动恒返回 0；只有崩溃 / sanitizer 报错才算 fuzz 命中。
 *
 * 注意：本驱动链接的是 tests/compat_engine.o 形态的 compat 实现
 * （-DCCS_COMPAT_REGEX -DCCS_COMPAT_FNMATCH 强制启用），即 MinGW
 * 平台实际跑的那份引擎；Linux 原生构建平时走系统 <regex.h>，
 * 不经过这份代码。已知缺口（deep6 N1，另一分片修复）：解析器
 * 递归无深度上限，深嵌套括号会在 ASan 下栈溢出；语料里有一份
 * 40k 层嵌套回归种子，见 tests/fuzz/known-crashes.txt。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CCS_COMPAT_REGEX 1
#define CCS_COMPAT_FNMATCH 1
#include "compat.h"

#define MAX_SUBJECT_LINES 64
#define MAX_SUBJECT_LEN 8192

static char *read_all(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 1u << 16, len = 0;
    char *buf = malloc(cap);
    if (!buf) { fclose(f); return NULL; }
    for (;;) {
        if (len == cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); fclose(f); return NULL; }
            buf = nb;
        }
        size_t r = fread(buf + len, 1, cap - len, f);
        len += r;
        if (r == 0) break;
    }
    fclose(f);
    if (len == cap) {
        char *nb = realloc(buf, cap + 1);
        if (!nb) { free(buf); return NULL; }
        buf = nb;
    }
    buf[len] = '\0';
    *len_out = len;
    return buf;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 0;
    size_t len = 0;
    char *data = read_all(argv[1], &len);
    if (!data) return 0;

    /* 第 1 行 = 模式；其余行 = 主题串。 */
    char *pat = data;
    char *nl = strchr(data, '\n');
    char *subjects = NULL;
    if (nl) {
        *nl = '\0';
        subjects = nl + 1;
        /* 去掉模式行尾的 \r（CRLF 语料）。 */
        size_t pl = strlen(pat);
        if (pl && pat[pl - 1] == '\r') pat[pl - 1] = '\0';
    }

    /* 主题串按行切分（截断到上限，超限行直接跳过剩余部分）。 */
    char *subj[MAX_SUBJECT_LINES];
    int nsubj = 0;
    if (subjects) {
        char *p = subjects;
        while (*p && nsubj < MAX_SUBJECT_LINES) {
            char *e = strchr(p, '\n');
            if (e) *e = '\0';
            size_t sl = strlen(p);
            if (sl && p[sl - 1] == '\r') p[--sl] = '\0';
            if (sl > MAX_SUBJECT_LEN) p[MAX_SUBJECT_LEN] = '\0';
            subj[nsubj++] = p;
            if (!e) break;
            p = e + 1;
        }
    }
    if (nsubj == 0) {
        /* 没有主题串时仍编译一次模式（光编译就足以覆盖解析器）。 */
        static char empty[] = "";
        subj[nsubj++] = empty;
    }

    static const int flagsets[] = {
        REG_EXTENDED,
        REG_EXTENDED | REG_ICASE,
        REG_EXTENDED | REG_NEWLINE,
    };
    for (size_t fi = 0; fi < sizeof(flagsets) / sizeof(flagsets[0]); fi++) {
        ccs_regex_t re;
        if (ccs_regcomp(&re, pat, flagsets[fi]) != 0) continue;
        for (int i = 0; i < nsubj; i++) {
            ccs_regmatch_t m;
            (void)ccs_regexec(&re, subj[i], 1, &m, 0);
            (void)ccs_fnmatch(pat, subj[i], 0);
        }
        ccs_regfree(&re);
    }
    free(data);
    return 0;
}
