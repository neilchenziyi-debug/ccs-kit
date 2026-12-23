# fix-report 2026-12-23di wrapper 选项建模

审查 P1-2 定向修：
- 长选项无歧义缩写：skip_wrapper_opts 与 sudo/env
  剥离按已知带值表唯一前缀匹配（nice --adj 5 reboot、
  env --uns FOO reboot 不再藏命令）。
- 表错误修正：chronic -e、fakeroot -l 是 flag 非带值；
  runcon 仅无上下文选项时跳位置参数；xargs 补 -I/-E；
  prlimit 补资源名带值选项；flock 补 -c/--command/
  --timeout，--command 载荷查；start-stop-daemon
  --exec/-x/--startas 目标查 reboot/DM。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
残余：未知长选项保守处理、systemctl 缩写、名单语法
统一、collector scenario 对齐下批。
