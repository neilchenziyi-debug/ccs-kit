# fix-report 2026-12-23cx modprobe/logrotate/single_user_auth 语义对齐

审查（HEAD 9895231）P2 三项，同类全扫：

1. modprobe 禁用判定旧子串：`install cramfs /bin/falsey`、
   `install cramfs /sbin/modprobe cramfs # /bin/true` 假 PASS，
   只看 /etc/modprobe.d。重写 kmod 语义：/etc > /run > /usr/lib
   > /lib 同名掩盖、*.conf 字典序合并后 install 覆盖先、
   /etc/modprobe.conf 先读；禁用 = 有效 install 首 token 精确
   true/false（/bin、/usr/bin、裸名）；模块名 -/_ 归一。
   fix 改写 99-zzz-ccs-audit.conf（字典序靠后防覆盖），两处
   append 同改。
2. logrotate 纯子串：注释行、stanza 内 rotate 0、路径含 daily
   假 PASS；include 多空格/tab/尾斜杠假 WARN + fix 重复追加。
   改按行解析全局段（深度 0）：rotate 值（0 FAIL）、周期 token、
   include 路径 token；fix 缺失行插入首个 include/stanza 前、
   全局 rotate 0 就地改 4、干净返回 2。
3. single_user_auth 任一文件含 sulogin 子串即 PASS：/etc 覆盖
   免密 shell + /lib 旧文件假 PASS。改只判最高优先级
   rescue.service（/etc>/run>/lib>/usr/lib），解析 [Service]
   ExecStart（含 .d drop-in、空值重置、systemd-sulogin-shell
   认 sulogin、含 shell FAIL），emergency.service 同判。
   残余：drop-in 同名掩盖为近似（低→高处理覆盖状态，无重置行
   时低优先级同名文件仍参与），fix 仍返回 2 人工。

回归 tests/selftest_linux2.c：modprobe 后排序覆盖/falsey FAIL、
logrotate 注释假配置+rotate 0 全周期、rescue /etc 覆盖 FAIL。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
