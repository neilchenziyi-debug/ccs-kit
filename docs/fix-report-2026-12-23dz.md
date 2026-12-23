# fix-report 2026-12-23dz group 合并/PAM faillock/apt arch

6. accounts_hygiene /etc/group 单次合并重写（NIS +
   行与 shadow/GID0 清理同份内容，不再互相覆盖）。
9. PAM preauth 与 unix 间未知 sufficient 模块判布局
   不成立；fix 改 [success=N default=ignore] 落
   authsucc（sss 成功仍重置计数）。
10. apt 源 arch=/Architectures 与本机架构比对，
    异架构源不计存在性。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
