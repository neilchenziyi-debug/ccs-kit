# fix-report 2026-12-23eb 服务路径面去重

role_hardening 服务二进制路径面多角色共享服务去重，
不再逐角色重复 sc qc 与重复 finding。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
