# fix-report 2026-12-23da-dc Windows P1 七项

全新上下文 Windows/Server 审查 P1 全修：

da：① DC 身份未知时 win_account_password_state 账户面
scan/fix 保守跳过（旧只 DC==1 跳过，未知时 net user/
Set-LocalUser 可能改域账户；LimitBlank 恒修保留）。
④ optional features required 与默认禁用/prohibited 冲突
scan FAIL 明示 MANUAL、fix 不禁用 required。
⑦ 防火墙必需端口清点 fail-closed：DC 身份未知、Server
角色采集失败、filter 失败一律 MANUAL（旧非 DC/未知仍
启用 Block；客户端 SKU 无 Get-WindowsFeature 不拦）。

db：② 防火墙三类 filter 采集失败输出 FW_FILTER_ERR=1
（旧 catch{} 空，C 侧 UNSUPPORTED 分支永不触发）。
③ scan/fix 共用 fw_rule_verdict 分类：冲突/WARN/builtin
绝不自动禁用，只禁用 FAIL（旧 fix 禁用冲突、出站 WARN、
builtin prohibited 规则）。

dc：⑤ 签名 MS 判定须 Authenticode Status=Valid 且签名者
含 Microsoft，System32 不免验签（服务+监听两脚本）；
scan 未签名判定去掉 SYS 豁免。⑥ 代理逐段判定（一段
命中不豁免整串 http=good;https=evil），PAC 按
scheme/host/port/path 分量判定。

回归：proxy 多段/PAC 端口 scheme、firewall source-lock
更新、服务镜像夹具 SIG=Valid。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
