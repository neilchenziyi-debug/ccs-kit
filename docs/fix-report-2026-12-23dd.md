# fix-report 2026-12-23dd Windows P2 五项

全新上下文 Windows/Server 审查 P2 全修：

8. runkeys 扩展面 FAIL（隐藏账户/AppCertDlls/ActiveSetup/
   PrintMonitor/CLSID）fix 旧返回 0 假成功。统计未覆盖数：
   只有扩展面返回 2+MANUAL 原因，混合 partial 明示；
   干净返回 2。Shell/Userinit fix 补 allowlist 口径。
9. PS Logging ModuleNames 空键 (Default) REG_SZ 误判已
   配置。解析值行要求 *=*，scan/fix 共用。
10. collect_service 只有明确 1060 才判未安装，其余
    ACL/超时/截断返回采集失败 UNSUPPORTED（旧全当未
    安装，RemoteRegistry/Spooler 假 PASS）。
11. File ACL：Everyone 豁免只豁免 Everyone write、精确
    路径（旧子串整路径跳过）；fix 覆盖 config Everyone
    read，loose owner 计 MANUAL partial 不假成功。
12. Media/Shares allowlist 与 scenario 取并集违覆盖语义：
    scenario 已声明只用 scenario（显式空=无豁免），
    未声明才回落 EV/config。

make gcc 0 警告，selftest FAIL 0 SKIP 20。
