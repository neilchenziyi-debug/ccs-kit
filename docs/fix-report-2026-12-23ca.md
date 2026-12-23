# fix-report 2026-12-23ca：scan 打点

速度 P0 先行项：ccs_scan_item 唯一收口加 env
CCS_TIMING=1 每项 scan 毫秒打 stderr（单调时钟，
Windows GetTickCount64/Linux CLOCK_MONOTONIC），
默认关、零语义变化。真机跑 CCS_TIMING=1 即可定位
慢项，验收后续原生注册表读/服务快照/补轮合并。
本地验证：make gcc 0 警告，CCS_TIMING=1 scan
--only root_lock 输出 [timing] scan root_lock 1ms。
