# fix-report 2026-12-23dg 中央守卫/ scenario 四项

全新上下文审查（txn/collector/schema）P1/P2 先行四项：
1. cp/mv/ln 目标为目录/-t 时有效落点 dst/basename(src)
   过 protected（cp /tmp/grub /etc/default/ 旧漏）；
   rm 受保护祖先目录（/etc/default、/boot 等）拒绝。
3. stdin 宿主表扩版本化解释器（python3.11/perl5/php8/
   lua5/ruby/node）、csh/tcsh/tclsh/deno/bun/ssh/nsenter/
   machinectl、docker/podman/kubectl exec/run。
8. scenario 未知键编辑距离按小写算，AUTHORIZED_USERS
   类大小写变体报错不再静默失效。
9. file_content_forbidden 只接受普通文件（FIFO fopen
   阻塞挂死守卫），跨块重叠 256→8192。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
残余：选项缩写建模、collector 多行脱敏、名单语法统一
下批。
