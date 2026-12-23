# fix-report 2026-12-23cc collector 多行脱敏整类

审查 P1-1/P2-2/P2-3：行级脱敏被多行值绕过。
sh redact_copy 加状态机：敏感键行尾无值→下一非空行
整行脱敏（YAML/JSON 折行）；XML 敏感元素、TOML
三引号、行尾反斜杠续行、Authorization Bearer/Basic
折行同理。ps1 同表（已有 pending，补 XML/auth/续行/
TOML 三引号）。旧哈希补 $apr1$/$sha1$/shadow DES
13 字符；位置载体补 openssl enc -k、vault login。
实测 12 形态全脱敏、normal 行保留。bash -n OK，
selftest FAIL 0 SKIP 20。collector 改动待升版重打包。
