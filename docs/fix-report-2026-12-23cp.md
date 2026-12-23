# fix-report 2026-12-23cp ssh.socket 端口入关键集

审查 P1-3：ssh.socket drop-in ListenStream=2222 未纳入
防火墙关键端口，UFW enable 切断 SSH。fw_sshd_ports
增读 /etc,/run,/usr/lib ssh.socket.d ListenStream。
make gcc 0 警告。
