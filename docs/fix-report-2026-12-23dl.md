# fix-report 2026-12-23dl OpenVPN/模板unit/autostart/sshd Match

Linux 审查 P1 其余四项：
3. sshd Match 条件块基线放宽 scan 判 FAIL（scoped
   WARN），旧整体忽略假 PASS。
5. OpenVPN 无 proto 默认 UDP（旧判 TCP 封死自定义
   端口）；枚举 server/client conf 目录。
6. 模板实例 unit 查模板文件与 wants 链接；包名映射
   剥实例后缀（openvpn@server 不再当 apt 包名）。
7. autostart 解释器间接执行（sh -c /tmp、python3
   /home、env /tmp）分级 2，旧只看首 token 假 PASS。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
