# fix-report 2026-12-23cf LightDM remote-login 主文件收敛

审查 P3-2：main_sets_remote 缺失，主文件
greeter-show-remote-login=true 时 drop-in false 被主文件
压过永不收敛。补 main_sets_remote，主文件原地改 false
+ 双节 drop-in（同其他键）。make gcc 0 警告。
