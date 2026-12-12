/* fuzz_diff_json.c — diff-scan JSON 解析 fuzz 驱动（deep6 N3）。
 *
 * 用法：fuzz_diff_json <输入文件> [工作目录]
 * 把输入按字节对半切成两份旧/新 JSON 报告，写进工作目录（缺省
 * 当前目录）下的 mkstemp 临时文件，调 diff_scan_files() 比对，
 * 输出丢到 /dev/null。返回码（0/1/2）都是正常结果，驱动恒返回
 * 0；只有崩溃 / sanitizer 报错才算 fuzz 命中。临时文件用后即删。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "diff.h"

static char *read_all(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 4096, len = 0;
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
    *len_out = len;
    return buf;
}

static int write_tmp(const char *dir, const char *prefix,
                     const char *data, size_t len,
                     char *path_out, size_t path_sz)
{
    if (snprintf(path_out, path_sz, "%s/%sXXXXXX",
                 dir, prefix) >= (int)path_sz)
        return -1;
    int fd = mkstemp(path_out);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); return -1; }
    if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    if (fclose(f) != 0) return -1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 0;
    const char *dir = (argc >= 3) ? argv[2] : ".";
    size_t len = 0;
    char *data = read_all(argv[1], &len);
    if (!data) return 0;

    size_t half = len / 2;
    char oldp[4096], newp[4096];
    if (write_tmp(dir, "fuzz-diff-old-", data, half, oldp, sizeof(oldp)) != 0) {
        free(data);
        return 0;
    }
    if (write_tmp(dir, "fuzz-diff-new-", data + half, len - half,
                  newp, sizeof(newp)) != 0) {
        unlink(oldp);
        free(data);
        return 0;
    }
    FILE *out = fopen("/dev/null", "w");
    (void)diff_scan_files(oldp, newp, out ? out : stdout);
    if (out) fclose(out);
    unlink(oldp);
    unlink(newp);
    free(data);
    return 0;
}
