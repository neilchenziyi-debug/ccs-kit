# CI run #33 非 windows job 修复（2026-12-18br）

run #33 windows job 全绿出 exe；linux/sanitizers/artifact sub=11 FAIL、
windows-sanitizers、macos 红。经 PAT Actions 读权限拉 job 日志定位。

## linux/sanitizers/artifact sub=11

本地 root 全过、CI euid=1001。11 项分三类：

- 产品沙箱宿主泄漏：BSD sshd fix 无条件排宿主 `/usr/sbin/sshd -t`
  validate，CI 有 sshd 且假根属主非 root → 整项回滚。validate+reload
  加 `!ccs_audit_root()` 门控；同类全扫 svc_config 宿主 sshd -t、
  fail2ban-client -t 一并门控。authorized_keys 属主校验跳过时 skip
  原因误报，改如实报 MANUAL。
- 测试假设 root：vsftpd 属主、root authorized_keys 两组 euid 分叉，
  root 断言不变，非 root 断言正确拒绝/保留行为。
- 测试假设宿主：sysctl 组改假根夹具两态确定性断言；permissions_cron
  加 systemctl 桩固定 disabled，与宿主 cron 状态解耦。

验证：root 整套 selftest FAIL 0/SKIP 20；非 root（nobody）+ 模拟 CI
宿主（失败 sshd 桩、cron enabled 桩）整套 FAIL 0/SKIP 106。

## macos

bootstrap-cosmocc.sh 写死 `make`，撞 macOS make 3.81 被 Makefile 拒绝；
die 信息全角括号紧贴变量在 bash 3.2 set -u 下 unbound。改 MAKE 环境
变量 > gmake > make 选择，全角紧贴变量全扫加 ${}。sh -n/dry-run 桩测过。

## windows-sanitizers

MSYS2 mingw64 gcc16 无 sanitizer runtime，-lasan/-lubsan 链接失败。
改 UBSan trap 模式（无 runtime，UB 触发 trap 异常退出），如实标注
MinGW 无 ASan 覆盖（ASan 仍在 Linux sanitizers job）。本地 MinGW
新 flags 全量构建 rc=0 0 警告。

## ci.yml 合并

树内 ci.yml 与远端分叉（远端有 windows exe 步、树内有
cp-artifact-server 步），本次合并两边 + windows-sanitizers 改动，
windows job 一字不动。YAML 校验过。artifact attestation 步与
cp-artifact-server 步 CI 首跑待验证。
