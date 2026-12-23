# fix-report 2026-12-23dj scenario 名单语法统一

审查 P2-7：schema split_list 逗号模式保留未引号项内
空格（John Smith, alice = 2 项），cfg_get_list 却空白
逗号都切（=3 项），校验与消费名单不一致可多授权。
cfg_get_list 对 [scenario] 段采用同一逗号模式语法
（引号项、闭引号 junk 丢到逗号）；非 scenario 配置
清单保持空格+逗号混切（test_config 夹具）。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
