# fix-report 2026-12-23cw Samba global 默认继承 + NFS 超限 fail-closed

全新上下文审查（HEAD 9895231）P1 三项 + P2 一项，同类全扫：

1. Samba `[global]` 的 guest ok/writable/valid users 是所有共享
   默认值，旧 scan/fix 完全不建模：global guest=yes + 共享节不写
   guest 时假 PASS，fix 也不动 global。新增 `smb_global_state`
   共用判定：defaults 作为每共享初值、节内覆盖；global guest=yes
   本身 FAIL；fix 删 global guest/public 行并在节尾写 guest ok=no。
2. Samba 共享内键粘性 OR 不认 last-wins（guest yes 后 no 仍判
   guest）：`smb_parse_share` 改 last-wins（writable/read only/
   valid users 空值同口径）。
3. fix global 判定 any-wins 与 scan last-wins 不一致（restrict
   anonymous 2 后 0 永不收敛）；无 `[global]` 节时 fix 空转却
   声称已修。统一走 `smb_global_state`；无 global 节时 fix 补建
   `[global]` + map/restrict/guest 三行。
4. NFS exports 16 规格上限静默丢弃：17+ 的 `*(rw,no_root_squash)`
   scan 漏判，fix 整行重写删合法规格；host/opts 超长截断同类。
   `nfs_parse_line` 超限返回 -2：scan WARN 且不给 PASS，fix 原样
   保留该行。opts token 尾随空格同类修（opts_has + fix）。

回归：tests/selftest_m2_shared.c 新增 global guest 继承 FAIL+fix
收敛、last-wins PASS、restrict 2→0 fix 收敛、无 global 补建、
NFS 17 规格 WARN + fix 不删规格。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
