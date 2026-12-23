# fix-report 2026-12-23dn chrony 时间源判定

旧子串 pool/server：注释、其他键值、noselect/offline
-only 源全误判已配置。新解析 pool/server/peer 指令行，
选项含 noselect/offline 不算有效源；主文件与
sources.d/conf.d 同口径 scan/fix 共用。timesyncd
FallbackNTP 计入已配置。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
