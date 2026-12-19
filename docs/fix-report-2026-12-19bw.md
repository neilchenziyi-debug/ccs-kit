# fix-report-2026-12-19bw — Win11 92pts ctx 中央防线误杀

真机手动 secedit 摘 wyatt/SeSecurityPrivilege、darius/SeTakeOwnershipPrivilege
后 100/100。工具侧根因：holder ctx 脚本首行输出标签 `'COMPUTER='`
与后段 `Get-CimInstance Win32_Service` 同脚本，中央防线全 payload
窗口扫描时 bare splatting 前缀匹配把 `COMPUTER=` 当 `-ComputerName`
参数（值取下一 token 非 localhost），判远程 CIM 拒绝执行，ctx 恒
rc=-1，auto_revoke 靠 scenario 兜底判可摘但 fix 未到达 secedit 步。

## 修复

- ctx 标签 `COMPUTER=` 改 `HOST=`，解析端同步。全树扫自有 PS
  输出标签：无 `SESSION=`/`CIMSESSION=`/`COMPUTERNAME=` 等与远程
  参数全名碰撞的标签。
- guard 收紧不削弱：远程目标参数（computername/cimsession/session/
  connectionuri/filepath/vmname/containerid）带 `-` 前缀缩写照旧拦；
  裸 splatting 键须与参数名全等（PS splatting 键本须全名），
  `COMPUTER=` 类标签前缀不再误判，真 splatting
  `ComputerName='evil'` 仍拦。
- ctx 失败诊断带类别（central-guard/timeout/truncated/parse-or-exec，
  取 r.err）；失败结果进程内缓存，scan/fix/复扫不重复撞（速度）。
- 回归：COMPUTER=/HOST= 标签 + Get-CimInstance 放行、EncodedCommand
  形态放行、-ComputerName 远程拦、splatting 全名（首键/非首键）拦、
  Invoke-Command 远程拦、secedit USER_RIGHTS configure 放行；
  源码锁 HOST= 标签与失败缓存。

## 门禁

见 CURRENT_STATUS 同日条目。
