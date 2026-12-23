# fix-report 2026-12-23co drop-in 同类残余

pwquality 键只在 drop-in 时 scan 假 FAIL/fix 降级强值：
scan/fix 先判有效值。journald 主文件缺失 scan 看 drop-in、
fix 恒写 drop-in+later 注释。umask profile 末值 token 判定。
ENCRYPT_METHOD 末值胜。kv_find_last 首 token 去尾注释。
collector XML 属性脱敏、EncodedCommand 行首/冒号形态。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
