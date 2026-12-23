# fix-report 2026-12-22by：deep53 打包升版

主人 2026-12-22 批准打包 deep53 继续优化，优化循环到
圣诞节（12月25日）停止。

- collector 版本 deep52-2026-12-16 → deep53-2026-12-22：
  sh/ps1 启动打印、manifest 核对、README 现行节与全部
  selftest source_lock 同步（git grep 全树替换版本串，
  历史注释中的 deep52 轮次标记保留）。
- 本包含 deep52 后全部修复：Windows 交互提示改 stderr
  与 operator 豁免（bq）、LimitBlank 恒修/强制改密默认关/
  普通用户特权自动收回（bs）、holder ctx 健壮化与
  scenario 兜底（bu/bv）、ctx COMPUTER= 标签中央防线
  误杀修复（bw）、stale 缓存 epoch 化 + Server P0 三项
  （bx），及 CI 六 job 全绿修复（br/bt）。
- 铁律不变：fix 不重启/不关机、不换 display manager、
  scenario 覆盖 baked 不取并集、grub 只查不改。
- 残余：Win11 自动修复真机最高 92/100（手动补齐 100，
  镜像已删），ctx 修复版 exe 未真机验证，一次性自动
  满分未证明；Server 未真机验证；Debian/Mint 修复后
  未真机复测自动收敛。

## 补：cp-artifact 最终自检 MAKEFLAGS 泄漏

deep53 打包 cp-artifact 两次死在 manifest 最终自检：
test_cp_manifest_gate_script 2 FAIL。根因：外层
`make cp-manifest CP_MF_REQUIRE_PROVENANCE=1` 的命令行
变量经 MAKEFLAGS 环境漏进自检内嵌套的 gate 脚本 make，
假 BIN 门禁被 provenance 要求误拒。本地以
MAKEFLAGS='CP_MF_REQUIRE_PROVENANCE=1' 复现（PASS 64
FAIL 2），修复后同条件 PASS 66 FAIL 0。修复：gate
run_gate 嵌套 make 清 MAKEFLAGS 并显式
CP_MF_REQUIRE_PROVENANCE=0；Makefile cp-manifest
最终自检清 MAKEFLAGS 防同类泄漏进其他测试。
