# fix-report 2026-12-23de limits core 有效值模型

旧判定子串 "hard core 0"：alice 行冒充 *、hard core 01、
后行 unlimited 覆盖、* 不覆盖 root、具体域放行全误判。
新 limits_core_bad_mask 按 pam_limits 语义解析
limits.conf + limits.d/*.conf 字典序行序后胜，* 与 root
分别判定，type hard/-，具体用户/组域非 0 计坏。
fix 注释全部坏 core 行并写 99-zzz drop-in 钉 * 与 root 0。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
