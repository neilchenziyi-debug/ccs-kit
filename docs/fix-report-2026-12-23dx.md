# fix-report 2026-12-23dx Linux 主文件 P1/P2

全新上下文审查：
1. SUID 基线文件查 root 属主、group/world 写、危险
   capability，fix 保留 suid 位修完整性。
2. modprobe install shell 复合命令不算禁用；目录表
   补 /usr/local/lib；fix 注释排序靠后文件 install 行。
4. sshd Include glob leading-dot 规则。
5. systemd 有效值大小写敏感。
11. permissions 追加项 optional 初始化。
12. log 遍历截断 WARN 不 PASS。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
