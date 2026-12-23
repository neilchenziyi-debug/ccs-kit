# fix-report 2026-12-23ea Apache Include 顺序

Apache 生效值按 Include 位置展开（递归、glob 排序、
leading-dot 规则），主文件 Include 后指令覆盖被包含
文件；主文件无 Include 时回落 conf-enabled/sites。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
