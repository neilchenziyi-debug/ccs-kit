# fix-report 2026-12-23dw audit -D 有效规则

audit 规则 -D 删除此前全部规则：scan 按合并序有效
规则数判定（尾部 -D 后无规则 WARN），fix 注释致
规则清零的 -D 行并补 identity 规则。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
