# fix-report 2026-12-23ct auth 路径规范化 + 操作数上限

审查 P0-3/P1-4：rm /etc/./shadow 绕过 auth 判定；
操作数超 24 静默丢弃。d50_auth_target 改
path_has_component_seq 规范化；超限 fail-closed。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
