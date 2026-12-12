/* fuzz_detect.c — detect 谓词求值 fuzz 驱动（deep6 N3）。
 *
 * 用法：fuzz_detect <输入文件>
 * 输入格式（行分隔，最多 7 行；缺失行按空处理）：
 *   行 0：kind（0=on_command，1=on_file，2=fact；非法值按 2 处理）
 *   行 1：target（命令 argv 串 / 文件路径 / 事实键）
 *   行 2：expect（精确值；空行 = 未设）
 *   行 3：expect_regex（ERE；空行 = 未设）
 *   行 4：expect_contains（子串；空行 = 未设）
 *   行 5：expect_exit（整数；空行 = 未设）
 *   行 6：exists（0/1；空行 = 未设）
 * 以一组固定 fake 事实集求值（os.name=Linux 等），求值错误（-1）
 * 是正常结果，驱动恒返回 0；只有崩溃 / sanitizer 报错才算命中。
 *
 * 安全边界：on_command 只走 detect.c 的只读白名单（uname /
 * lsb_release / 只读 hostname / cmd /c ver），execve 直接执行、
 * 不经 shell；on_file 只对 stat 失败（不存在）或 stat 为常规
 * 文件且 ≤1 MiB 的目标求值，FIFO/设备/套接字等一律跳过，避免
 * 畸形输入把求值器挂在阻塞读上。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "core/detect.h"
#include "core/facts.h"
#include "core/profile.h"

#define MAX_FIELD_LEN 4096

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

    /* 按行切分 7 个字段（超长行截断到 MAX_FIELD_LEN）。 */
    char *field[7] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    char *p = data;
    for (int i = 0; i < 7 && *p; i++) {
        char *e = strchr(p, '\n');
        if (e) *e = '\0';
        size_t fl = strlen(p);
        if (fl && p[fl - 1] == '\r') p[--fl] = '\0';
        if (fl > MAX_FIELD_LEN) p[MAX_FIELD_LEN] = '\0';
        field[i] = p;
        if (!e) break;
        p = e + 1;
    }

    struct detect_pred pred;
    memset(&pred, 0, sizeof(pred));
    int kind = 2;
    if (field[0] && *field[0]) {
        long k = strtol(field[0], NULL, 10);
        if (k >= 0 && k <= 2) kind = (int)k;
    }
    pred.kind = kind;
    if (field[1] && *field[1]) pred.target = field[1];
    if (field[2] && *field[2]) pred.expect = field[2];
    if (field[3] && *field[3]) pred.expect_regex = field[3];
    if (field[4] && *field[4]) pred.expect_contains = field[4];
    if (field[5] && *field[5]) {
        pred.expect_exit = (int)strtol(field[5], NULL, 10);
        pred.has_expect_exit = 1;
    }
    if (field[6] && *field[6]) {
        pred.exists = (field[6][0] == '1') ? 1 : 0;
        pred.has_exists = 1;
    }

    /* on_file 安全边界：只放行不存在或常规小文件。 */
    if (kind == 1 && pred.target) {
        struct stat st;
        if (stat(pred.target, &st) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_size > (1 << 20)) {
                free(data);
                return 0;
            }
        }
    }

    /* 固定 fake 事实集（与 selftest_m1_detect.c 的 fake 事实同口径）。 */
    struct fact_set *fs = facts_new_empty();
    if (fs) {
        facts_put(fs, "os.name", "Linux");
        facts_put(fs, "os.version", "6.8");
        facts_put(fs, "os_release.id", "ubuntu");
        facts_put(fs, "os_release.version_id", "24.04");
        facts_put(fs, "os_release.id_like", "debian");
        facts_put(fs, "default_shell", "/bin/bash");
        facts_put(fs, "pkg_manager", "apt");
        facts_put(fs, "service_manager", "systemd");
        facts_put(fs, "firewall_backend", "ufw");
        char *detail = NULL;
        (void)detect_eval_pred(&pred, fs, &detail);
        free(detail);
        facts_free(fs);
    }
    free(data);
    return 0;
}
