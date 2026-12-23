# fix-report 2026-12-23cl collector 编码/作用域 + drop-in 末值

审查 P1：UTF-16 文件整份漏脱敏、EncodedCommand 不脱敏、
多行列表/XML 只护一行。sh redact_copy 编码探测转 UTF-8
再脱敏；pending 跨空行+列表/数组持续；XML 属性/命名空间；
TOML 同行起值；YAML 引号键；URL token@；散文 for/paren。
ps1 XML 持续状态+pending 同构+EncodedCommand。
Linux v2_dropin_kv/v2_effective_kv 改文件内末值胜、
空值重置不回落主文件。实测样本全脱敏，
make gcc 0 警告，selftest FAIL 0 SKIP 20。
