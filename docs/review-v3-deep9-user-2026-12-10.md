ccs-kit-v3           深度审查总结
审查对象：ccs-kit-v3_tar.gz（源码 HEAD 79307e4，约 6.4 万行 C）｜审查日期：2026-12-11
｜环境：Linux x86_64 沙箱，root 与 nobody 两种身份
1.   结论
上一轮审查（deep8）里我抽查的修复确实落地，源码与交付物可追溯、内存安全层面干净。主
要风险不在单个 bug，而在三处：Windows 目标没有可用产物、自检依赖宿主有 systemd、
fix/auto 的跨平台 --only 静默空跑。检查项本身对 CP 镜像的判分正确性，本轮没有覆盖，需
要真机镜像验证。
2.   已确认通过
 项目                  验证方式                 结果
 A1 undo --dry-run   动态运行                 报用法错误，退出 2，不再真实还原
 A6 scan   跨平台 --    动态运行                 输出带 ID 的“本平台不适用”，退出 2
 only

 A8 forensics   不存在 动态运行                  报“起点不可访问”，退出 1
 的起点
 A9 diff-scan   畸形   6   种变体         数组/对象尾逗号、非法转义、截断、尾
 JSON                                随垃圾均退出 2；正常差异退出 1；相同
                                     退出 0
 源码可追溯               重算摘要、拉取 bundle  源码树 SHA-256 与 manifest 一致；
                                     bundle HEAD 与解压源码逐文件一致

 随包 Debian APE       沙箱运行            --version、show-config 正常，内嵌 6
                                     条条目与 manifest 一致
 dry-run   无副作用      md5 比对          fix --dry-run --yes --all 未改动
                                     /etc/passwd、shadow、sshd_config

 ASan + UBSan        全量自检            无任何 sanitizer 诊断
 fuzz                项目自带 4 个入口，每个语料 0 崩溃、0 超时
                     加 500 轮变异


                                                                      1/4
 项目                验证方式                      结果
 非 root 自检（B5）     nobody 运行                 主组与画像信任组的原 15 个失败已消
                                             失，主组 FAIL 0
 命令注入面             源码检索                      全项目仅两处走 shell 字符串：受门控的
                                             custom cmd_empty，以及生产无调用
                                             方的静态命令串

3.   发现的问题
3.1   高（交付层面）
     目标没有可用产物。 ccs-audit-cp-win11.com 的 manifest 写明
Windows
                   为 none，是纯 POSIX 的 APE，在 Windows 上会明确拒绝运行。
windows_runtime_engine
目标平台含 Windows Server 2022，目前没有任何可运行的 Windows 构建；MinGW 编译也
从未验证，只有桩头语法检查。项目自己也承认这一点。
3.2   中
 1. 自检依赖宿主有运行中的 systemd。 root 沙箱下 make selftest 共 30 个 FAIL（manifest
    声称 0）：
        28 个来自 m2_shared 与 m3s_roles。平台探测要求 /run/systemd/system 存在，沙
        箱没有，伪造的 systemctl 桩就不被采用。
        2 个来自 shardd 的 unshare -rm 加 mount --bind 用例。测试只在没有 unshare 命令
        时跳过，有命令但 mount 被拒时直接 FAIL。
        性质是夹具缺陷而非业务逻辑错误，但会让无 systemd 的容器和 CI 误报。推断
        Containerfile 中的 RUN make gcc && make selftest 在这类环境会失败（未验证）        。
 2. fix/auto 的跨平台 --only 静默空跑。 例如 fix --dry-run --only win_defender_status 输出
    “没有需要修复的项”，退出 0。修复报告已列为残余，我确认仍在。


3.3   低到中
 3.   隔离区还原绕过 manifest 校验（仅代码阅读）。 普通文件还原会校验 manifest、哈希和属
      主；但 undo_walk_quarantine 会把隔离目录下每个文件直接 rename 回解码出的原路径，
      只做路径规范与 denylist 检查，并会 mkdir_p 补建父目录、静默覆盖已存在目标。备份目
      录本身要求属主为当前用户且非组/他人可写，实际威胁面有限，但与帮助文本“manifest 无
      记录的镜像默认不还原”不一致。

                                                                                2/4
3.4   低
 4. 非 root 下 A4 回归断言无效。 test_a4_unreadable_subdir 的 CHECK(fexists(qsec)) 在
    非 root 下恒不成立：测试把目录设为 0000 后，非 root 的测试进程自己也 stat 不到里面的
    文件。该回归测试在非 root 下没有验证到它声称验证的行为。
 5. pack_parent_0770 测试依赖账户私有组。 nobody 的 nogroup 被 sync、_apt 共用，代
    码按设计正确拒绝，是测试对账号环境有假设。
 6. TMPDIR=/tmp 时警告自相矛盾。 main.c 在 TMPDIR 为 /tmp（1777）时打印“不可信，已
    忽略，临时文件改用 /tmp”，回落目标就是 /tmp，行为没变，但这个设置很常见，每次运
    行都会出一条误导性警告。
 7. 编译警告。 在 sanitizer 标志（-O1 -Wall -Wextra）下，forensics.c 约 3448、3905、4119
    行有 3 处 -Wformat-truncation。默认 -O2 构建是否零警告，我没有确认。
 8. 自检残留。 自检后 /tmp/ccs-selftest-* 下有残留文件，会被 orphan_files 检查扫出。是否
    仅在失败时残留未查清。
 9. pack 清理遗漏。 mkdtemp 失败时直接 return 1，未删除已创建的临时输出文件；临时目
    录固定用 /tmp/ccs-pack-XXXXXX，不理会 TMPDIR。
10. 加固建议。 静态 shell 命令入队接口（txn_queue_run_static 等）生产无调用方，却编进
    发布二进制，可考虑从发布构建去掉。
4.   修复建议顺序
 1. 决定 Windows 路线：做原生 MinGW 构建并在 Windows VM 真机验证，或明确把
    Windows 排除出交付范围并写进文档。
 2. 修测试夹具：探测不到 systemd 时用 SKIP 而不是 FAIL；unshare 用例改为先试 mount 是
    否可行；A4 用例让非 root 路径也能核实隔离区文件；0770 用例先检查组是否私有，否则
    跳过。
 3. 给 fix/auto 补上与 scan 一致的跨平台 --only 报错。
 4. 隔离区还原也走 manifest 校验，或把差异写入帮助文本。
 5. 清理项：TMPDIR 警告措辞、forensics.c 的 3 处警告、自检残留、pack 失败路径清理。


5.   审查边界（未覆盖）
      没有读：checks_debian.c、checks_mint.c、checks_v1.c、forensics.c、guesser.c、
      config.c 的逻辑正确性，以及 11 万字的设计文档。这些正是 CP 判分最相关的部分。
      没有动态复现：A2、A3、A5、A7、A10 与 B1–B4、B6，只读了修复报告的说法。
      没有读完 fix --dry-run 的计划输出（380 行只看了前 90 行）。

                                                                             3/4
     没有镜像，无法判断实际得分能力；真机验收（CP19 TR2 镜像）仍是发布阻塞项。
     没有从 cosmocc 重建 APE，只验证了产物与 manifest、源码树的一致性。
6.   建议的下一步
优先审 checks_debian.c：在构造的 fake root 上复现 A2（停用安全源仍报 PASS）与 A3（修
复禁用合法第三方仓库）的修复，并核对整个修复队列与源文件字节。




                                                                4/4
