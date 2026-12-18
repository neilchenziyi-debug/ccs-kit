# CI windows CLI 冒烟 exit 1 修复（run #31，2026-12-18bo）

## 现象
b6ffc78 推送后 run #31 windows job：原生构建 success、selftest
success（34 FAIL 已清），CLI 冒烟步（bash tests/cli-smoke.sh
./ccs-audit，MSYS2）exit 1，后续 list-checks/production/exe
冒烟/artifact 步未跑。

## 本地复现（MinGW13 + Wine 9）
当前树 MinGW 全量构建 rc=0 后以 Wine 跑同一冒烟脚本，48 项中
恰 2 项 FAIL，其余全 ok：
- `--opt=value`（scan --only=root_lock --quiet）：rc=1，期望 0；
- `子目录显式 profile`（scan --profile cp-debian --only
  root_lock --quiet）：rc=1，期望 0。
Wine 下 rc=1 含一层伪影：cwd 经 Z: 映射，中间分量 /home/hatch
为符号链接，ensure_out_dir 按设计拒绝输出目录。绕开该层
（--json 路径只警告不硬拒）实测 root_lock 条目为
`{"id":"root_lock","sev":"FAIL","msg":"本平台不适用：linux
检查项，当前平台 Windows，未执行"}`，scan rc=2。真 Windows
（CI D:\a\... 无中间链接）输出目录可建，rc 即 2，仍不等于
脚本写死的期望 0——两项必 FAIL，脚本 fail=1 exit 1，与 CI
现象吻合。

## 根因
产品口径无误：显式 --only 选了本平台不存在的检查项时合成
FAIL「本平台不适用」（main.c），不是静默跳过。冒烟脚本两处
root_lock 用例期望值按 Linux 写死 0，未考虑 windows job
（D4-P2-41 把 cli-smoke 加进 windows job 时注释只预判了符号
链接用例，未预判检查项适用性）。

## 修复（同类全扫）
tests/cli-smoke.sh：
- 平台感知：uname 为 MINGW*/MSYS*/CYGWIN* 时 ROOT_LOCK_RC=2，
  否则 0；CCS_SMOKE_WINDOWS=1 供 Wine 复现手动声明。
- 两处 root_lock 用例改 expect_root_lock_scan：除退出码外断言
  --json 输出含 root_lock 条目，防 Windows 上 --opt=value
  解析失败（rc 同为 2）被期望值掩盖。
- 其余用例逐项核 Windows 退出码：sysctl 的 fix/auto dry-run
  期望 2 与「不适用 FAIL 被跳过」口径一致（Wine 实测 ok）；
  并集 JSON 含合成条目 ok；输出目录符号链接用例期望 rc 非
  0/2，Windows 重解析点/非目录拒绝 rc=1 ok；其余参数契约与
  平台无关。无其他写死 Linux 检查结果的期望。
- 失败名单注解：bad() 收集 FAIL 名，GITHUB_ACTIONS=true 时
  末尾输出 ::error title=cli-smoke::FAIL:...（同 selftest
  探针口径，CI 日志正文公开不可读）。tests/ci-list-checks.sh
  （windows job 下一步）同加 ::error 注解；该脚本 Wine 实测
  PASS（linux 121/windows 79/bsd 10，无重复、关键 id 全在）。
selftest 探针 ::error 注解保留不动。

## 回归与门禁
- Wine 冒烟（CCS_SMOKE_WINDOWS=1）：rc=0，48 项全 ok
  （含两处 root_lock rc=2）；ci-list-checks Wine PASS。
- Linux 构建 CI 同款 CFLAGS -Werror rc=0；Linux 冒烟与
  ci-list-checks 见提交门禁记录。
- 脚本改动不触产品代码，selftest 不受影响。

## 残余
真 Windows 上 list-checks/production 构建/exe 独立冒烟/
artifact 上传步仍未跑到过，以推送后 CI 为准；若再红，
cli-smoke/ci-list-checks 的 ::error 注解与 selftest 探针
注解可直接读失败名单。Windows 真机自动修复未验证不变。
