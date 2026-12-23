# fix-report 2026-12-23cz 引号 junk 丢弃 + auditd disk action/规则内容

审查（HEAD 9895231）P3 两项，同类全扫：

1. cv 后闭引号紧贴 junk 变独立名单项（"svc"junk, alice
   解析出 junk）。config.c 与 schema.c（逗号/无逗号两分支）
   统一：junk 丢弃到分隔符（逗号模式丢到逗号），空格/逗号
   后后续项照常；schema 第二起引号项与首项同 A-11 语法
   （'a' 'O'Brien' 不截断）。
2. auditd：新增 disk_full_action/disk_error_action 判定
   （缺省 suspend 静默停审计、ignore 同 FAIL；halt/single
   停机类不认，fix 写 syslog）；action_mail_acct 验账户/
   邮箱形态；规则文件内容判定（空/全注释 WARN、生效
   -e 0 FAIL，rules.d 字典序后值胜），fix 注释全部 -e 0
   行、无实际规则补 identity 规则；v1 auditd_rules 同步
   -e 0 scan/fix 口径。

回归：cfg 引号 junk 名单、auditd -e 0 FAIL、disk_full
ignore FAIL；旧 auditd 合格夹具补 disk action 两行。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
