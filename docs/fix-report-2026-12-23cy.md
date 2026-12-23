# fix-report 2026-12-23cy systemd 有效值全层分节 + ClamAV daily + AIDE 基线

审查（HEAD 9895231）P2/P3 三项，同类全扫：

1. systemd drop-in 有效值旧只看 /etc 且不分节：错误节键假
   PASS，/run、/usr/lib 坏 drop-in 看不见。新增
   ccs_systemd_effective_kv（checks.h 导出）：主文件
   /etc>/run>/usr/lib>/lib 首个存在、drop-in 四层同名掩盖
   字典序合并、空值重置不回落主文件、; 注释。消费方全换：
   journald[Coredump 同]、coredump、timesyncd NTP；v1
   system_hardening 的 DefaultEnvironment 与 coredump、
   log_health 的 journald 同换有效值（v1/v2 口径统一）。
   fix 侧 journald/coredump 后序 drop-in 注释扩到 /run；
   DefaultEnvironment fix 注释 /etc+/run 并写重置 drop-in
   zzz-ccs-audit.conf 覆盖低层；v1 journald drop-in 用
   99-zzza 名避免同轮覆盖 v2 全量 drop-in。
2. ClamAV 签名新鲜度旧五文件取最新：daily 过期、main 被
   touch 假 PASS；未来 mtime 钳 0。改以 daily.cvd/.cld
   为准（空文件不计数），未来 mtime FAIL，scan/fix 共用
   clamav_daily_mtime。
3. AIDE 基线旧 aide.db.new/.gz 也算初始化（--check 读不到）。
   改只有非空 aide.db 算；.new 单独 WARN，fix 对 .new 排
   mv 启用而非重跑 aideinit。

回归：journald 错误节不算 + /run 坏 drop-in FAIL 后全周期、
ClamAV daily 过期/main 新 FAIL + 未来 mtime FAIL、AIDE
只有 .new 非 PASS。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
