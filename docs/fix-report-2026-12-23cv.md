# fix-report 2026-12-23cv 引号名单截断 + collector 截断提示

引号项后空格分隔项被静默丢弃（config/schema 两处），
改继续解析。collector 按原始字节判 64MB 截断。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
