# fix-report 2026-12-23dk NFS/Samba/mounts 有效集

全新上下文 Linux 审查 P1 三项：
1. NFS：scan/fix 枚举 exports.d 的 .exports 文件；
   行内 -opts 默认规格合并到后续 spec（旧当主机名
   假 PASS）；运行态未知危险导出 FAIL。
2. Samba：scan 展开 include（限深、绝对路径），无法
   展开的 include/copy WARN 且不 PASS（guest 共享藏
   被包含文件旧假 PASS）。
4. mounts：nodev/nosuid/noexec 按顺序有效值判定，
   defaults 后置覆盖加固不再假 PASS；fix 末尾追加
   有效缺失项收敛。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
