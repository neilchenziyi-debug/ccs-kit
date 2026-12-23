# vm-test-collect.ps1 - 本地一键测试报告收集（Windows Server 2022 / Win11）
#
# 用途：在你自己的测试虚拟机里一条命令跑完，把完整输出打包成一个
# .zip，你把这个包发回聊天即可，不用守着终端抄输出。
#
# 安全边界（写死在脚本里）：
#   - 不主动联网下载、不开隧道、不监听任何端口、不常驻后台；
#     AD/DNS/DHCP 等域查询会走域网络（只读诊断）；不查 Windows
#     Update 在线待装更新（只读本地注册表/服务/已装补丁）；
#   - 只读查询：不改任何系统设置（例外落盘：建报告目录、
#     secedit /export 导出到报告目录；DISM 可选功能查询
#     可能拉起 TrustedInstaller/DISM 提供程序进程，
#     VSS/BITS 查询在服务未运行时跳过不拉起，见 deep43
#     A-P2-9 守卫；域查询走域网络）；
#   - 不收集密码哈希、不收集私钥、不收集浏览器数据（只看默认
#     浏览器 ProgId 与浏览器策略键，不读历史/收藏）；
#   - SilentlyContinue 残余均为清理动作或已区分不存在/无权限
#     的单探针（Svc-Probe/Reg-Values），批量枚举一律
#     ErrorVariable 计数输出 COLLECT-ERROR（deep30）。
#   - 所有输出完整保存，不做过滤截断（任务/服务全量含禁用项，
#     输出宽度不截断）；单项失败只记录错误、不中断其余收集。
#     例外上限（防现场拖死/包巨大，截断会在文件里明示）：
#     媒体清单 5000 条、防火墙规则 2000 条、注册表树每棵
#     6000 个键（采集阶段即限量，不先全量枚举；deep20 由
#     2000 提高，Policies 树后段 CIS 策略键少截断）。每项收集
#     单独 job 运行、单项超时默认 120 秒（GPO/gpresult/功能/
#     Appx/注册表树/事件日志/媒体/可疑文件/持久化等长项 300 秒，
#     具体项数以脚本内 Capture 调用为准，超时记录并继续，含已产生的
#     部分输出；进度行给 job 等待剩余上界，不含 CIM 枚举/
#     杀树/打包开销）；Ctrl-C/可捕获异常时
#     try/finally 把已采部分打包成 partial 包并明示未完成项。
#     直接关窗/杀进程时 finally 不保证运行，partial 包不保证生成，
#     已采文件仍留在报告目录。
#
# 用法（在虚拟机里，管理员 PowerShell；先 cd 到脚本所在目录，
# 管理员 PowerShell 默认在 System32，不 cd 找不到脚本）：
#   cd C:\path\to\collector
#   powershell -ExecutionPolicy Bypass -File .\vm-test-collect.ps1
#
# 每台 VM 组一个文件夹：Server 只放 vm-test-collect.ps1
# （+scenario/ReadMe 副本），不放 .com；Debian/Mint 文件夹见 README。
# Win11（代 Server 测）同口径：只有 vm-test-collect.ps1
# + scenario.txt/ReadMe 副本，不放 ccs-audit-cp-win11.com。
#
# Win11 scenario.txt 示例（占位符必须按当轮 ReadMe 替换，
# 不要照抄；首行 [scenario] 段头不能省）：
#   [scenario]
#   authorized_users = <本地操作账户>, <本地账户2>
#   admins = <本地操作账户>
#   required_services = <服务名占位1>, <服务名占位2>
#   prohibited_items = <禁止项占位>
#   operator_user = <当前运行账户（域\账户或本地账户）>
# 特权组期望成员可另写 expected_remote_desktop_users /
# expected_backup_operators / expected_power_users /
# expected_account_operators / expected_server_operators /
# expected_print_operators /
# expected_network_configuration_operators /
# expected_hyperv_administrators /
# expected_remote_management_users（deep33 起登记；
# expected_* 写空值 = 期望零成员，合法声明）。
# 说明：Win11 写本地账户名（无域前缀；Server 域账户写
# 域\账户）；required_services 写 Windows 服务名（Get-Service
# 的 Name，不是显示名），具体服务按 ReadMe 改；占位符照抄
# 会被当真实声明核对、报基线外/未找到。基线 diff
# （00-baseline-diff）与 00-summary 明示：diff 核
# authorized_users/admins/required_services/prohibited_items
# 四键 + expected_* 九个特权组期望键与本机对照，其余键
# 只做解析/未知键/空值警告。
# 进度：每项收集打印 [x/总数] 计数与累计用时，长项约每
# 30 秒打印一次心跳（已等/超时），没输出不等于卡死，勿关窗口。
# 收集包退出码（本脚本）: 0=正常 1=无法建报告目录
#   2=参数错（未知参数拒绝，含 --fix）/非管理员取消
#   6=单项 ERROR/超时/写盘失败（包已生成但
#   不完整，看 00-summary 索引）/中断 partial 包已生成
#   7=打包失败/重打包失败/summary 写失败/中断 partial
#   打包失败（优先于 6）。
#   发包前先看退出码与 00-summary.txt。
#
# 说明：Server 目前没有可运行的 ccs-audit Windows 产物（.com 是
# Linux 产物，不要拷进 Server 试跑），所以这份脚本把诊断面收全：
# 域用户/特权组、域密码与 Kerberos 策略、审计策略、UAC、SMB、
# Defender、防火墙规则、SYSVOL/NETLOGON ACL、角色、DNS/DHCP、
# RDP NLA、更新状态（本地）、持久化、媒体文件、默认浏览器、
# 服务全量、监听端口带进程名、CIS 策略注册表树、scenario/
# ReadMe（同目录有则入包）。供对照 CIS Server 清单分析。

$ErrorActionPreference = "Continue"
# deep37 A-P1-2/A-P2：未知参数拒绝 exit 2（旧口径 $args
# 被静默忽略，--fix 误以为会修复）；-h/--help 打印用法。
# CLM 顶部先查：非 FullLanguage 明示 exit 6 结束（旧口径
# 跑完全程 summary 才报，.NET 调用受限收集必不完整）。
# 脚本启动打印版本（与 manifest 核对同版）。
$script:CollectorVersion = "deep53-2026-12-22"
Write-Host "vm-test-collect.ps1 版本 $($script:CollectorVersion)（只读收集，无参数运行）"
if ($args.Count -gt 0) {
    if ($args.Count -eq 1 -and $args[0] -in @("-h", "--help", "-help", "/?")) {
        Write-Host "用法: powershell -ExecutionPolicy Bypass -File .\vm-test-collect.ps1（无参数，只读收集打包 zip）"
        Write-Host "本脚本不接受 --fix 或其他参数（Windows 无可运行 ccs-audit 产物，只读诊断+人工逐项修）。"
        exit 0
    }
    Write-Host "错误：未知参数 $($args -join ' ')——本脚本只接受无参数运行（--fix 不适用 Windows 只读收集），收集包退出码 2=参数错。" -ForegroundColor Red
    exit 2
}
if ("$($ExecutionContext.SessionState.LanguageMode)" -ne "FullLanguage") {
    Write-Host "COLLECT-ERROR: PowerShell LanguageMode=$($ExecutionContext.SessionState.LanguageMode) 非 FullLanguage（ConstrainedLanguageMode），.NET 调用受限收集不完整，已结束（收集包退出码 6）。请在 FullLanguage 会话重跑（勿自行改策略，联系管理员核对 WDAC/AppLocker 语言模式）。" -ForegroundColor Red
    exit 6
}
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$hostName = [Environment]::MachineName
$script:EnvHostMismatch = ($env:COMPUTERNAME -and $env:COMPUTERNAME -ne $hostName)
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
$script:OutDirNewlyCreated = $false
$script:CollectorStartTime = Get-Date
$script:CollectorRunId = [guid]::NewGuid().ToString("N")
$env:CCS_COLLECTOR_RUN_ID = $script:CollectorRunId
function New-UniqueReportDir($baseDir) {
    # deep33 A-P2-2：同秒/同 PID 重跑与回落目录都选未占用名，
    # 绝不复用旧报告目录混包；取消时也只删本轮新建空目录。
    for ($n = 0; $n -lt 100; $n++) {
        $suffix = if ($n -eq 0) { "" } elseif ($n -eq 1) { "-$PID" } else { "-$PID-$n" }
        $candidate = Join-Path $baseDir "vm-test-report-$hostName-$stamp$suffix"
        if (Test-Path $candidate) { continue }
        try {
            New-Item -ItemType Directory -Path $candidate -ErrorAction Stop | Out-Null
            $probe = Join-Path $candidate ".write-probe"
            Set-Content -Path $probe -Value "ok" -ErrorAction Stop
            Remove-Item $probe -Force -ErrorAction Stop
            $script:OutDirNewlyCreated = $true
            return $candidate
        } catch {
            # 探针失败时只清理本候选的空/探针残留，再换名重试。
            try {
                $left = @(Get-ChildItem $candidate -Force -ErrorAction Stop)
                if ($left.Count -eq 0 -or
                    ($left.Count -eq 1 -and $left[0].Name -eq ".write-probe")) {
                    Remove-Item $candidate -Recurse -Force -ErrorAction Stop
                }
            } catch {}
            if ($n -eq 99) { throw }
        }
    }
    throw "no unique report dir"
}
try {
    $outDir = New-UniqueReportDir $scriptDir
} catch {
    $fallbackBase = [Environment]::GetFolderPath("UserProfile")
    if (-not $fallbackBase) { $fallbackBase = $env:USERPROFILE }
    Write-Host "警告：脚本目录不可写（$($_.Exception.Message)），报告改放用户目录下新建唯一目录" -ForegroundColor Yellow
    try {
        $outDir = New-UniqueReportDir $fallbackBase
        Write-Host "报告目录: $outDir" -ForegroundColor Yellow
    } catch {
        Write-Host "错误：无法创建可写报告目录（脚本目录与用户目录都失败），请换到桌面/文档目录再跑。" -ForegroundColor Red
        exit 1
    }
}
$bundleDir = Split-Path -Parent $outDir
# 原生命令（net/auditpol/gpresult/icacls 等）输出编码统一 UTF-8，
# 防中文 Windows OEM 代码页乱码进 UTF8 文件。
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$OutputEncoding = [System.Text.Encoding]::UTF8
$script:CaptureIndex = @()
$script:ScenarioCopyResults = @()
$script:NonAdminContinued = $false
$script:ManifestResults = @()
$script:ManifestErrorCount = 0
$script:TokenIdentity = "(未知)"
$script:TokenSid = ""
try {
    $tok = [Security.Principal.WindowsIdentity]::GetCurrent()
    $script:TokenIdentity = $tok.Name
    if ($tok.User) { $script:TokenSid = $tok.User.Value }
} catch {}

# deep35 A-P2-3：报告目录 ACL 收紧（只留当前用户 +
# Administrators + SYSTEM，继承移除）。失败明示并计
# ErrorCount（summary 点名），不假报已收紧。
$script:AclResult = "报告目录 ACL: 未执行"
# deep42 A-P2-4: cross-shoulder elevation -- token may be a
# different admin than the operator; grant explorer.exe
# owner (same session) read access, note in summary either way
$script:OperatorSid = ""
# deep46 A-P1-7: init before try (CIM failure left $null,
# @($null) injected bogus "*:RX", icacls failed whole)
$script:OperatorSids = @()
try {
    $mySession = (Get-Process -Id $PID -ErrorAction Stop).SessionId
    # deep45 A-P2 B-3: all distinct explorer owners in
    # session (multi-user session: first-only grants the
    # wrong operator and leaves the real one locked out)
    $explAll = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$mySession" -ErrorAction Stop)
    foreach ($expl in $explAll) {
        try {
            $owner = Invoke-CimMethod -InputObject $expl -MethodName GetOwnerSid -ErrorAction Stop
            if ($owner.Sid -and $owner.Sid -ne $script:TokenSid -and
                $owner.Sid -notin $script:OperatorSids) {
                $script:OperatorSids += $owner.Sid
            }
        } catch {}
    }
    if ($script:OperatorSids.Count -gt 0) {
        $script:OperatorSid = $script:OperatorSids[0]
    }
} catch { $script:OperatorSid = "" }
$script:ZipAclGrants = @("*S-1-5-32-544:F", "*S-1-5-18:F")
foreach ($opSid in @($script:OperatorSids)) { if ($opSid) { $script:ZipAclGrants += "*${opSid}:RX" } }
$script:OperatorAclNote = if ($script:OperatorSid) {
    "跨肩提权: 运行账户与桌面操作员不同，已额外授权操作员 SID $($script:OperatorSids -join ', ') 读取报告目录与 zip"
} else {
    "报告/zip ACL 只授权运行账户+Administrators+SYSTEM；若以另一管理员账户提权运行，桌面操作员可能读不到 zip，请用提权账户复制或以管理员身份打开"
}
try {
    if ($script:TokenSid) {
        $aclGrants = @("*$($script:TokenSid):(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
        foreach ($opSid in @($script:OperatorSids)) { if ($opSid) { $aclGrants += "*${opSid}:(OI)(CI)RX" } }
        $aclOut = icacls $outDir /inheritance:r /grant:r @aclGrants 2>&1
        if ($LASTEXITCODE -eq 0) {
            $script:AclResult = if ($script:OperatorSid) {
                "报告目录 ACL: 已收紧（运行账户+Administrators+SYSTEM 全权，桌面操作员 SID $($script:OperatorSids -join ', ') 只读，继承移除）"
            } else {
                "报告目录 ACL: 已收紧（运行账户+Administrators+SYSTEM，继承移除；桌面操作员若为另一账户则无读权）"
            }
        } else {
            $script:AclResult = "COLLECT-ERROR: 报告目录 ACL 收紧失败（icacls 退出码 $LASTEXITCODE）: $aclOut"
        }
    } else {
        $script:AclResult = "COLLECT-ERROR: 当前用户 SID 未知，报告目录 ACL 未收紧"
    }
} catch {
    $script:AclResult = "COLLECT-ERROR: 报告目录 ACL 收紧异常: $($_.Exception.Message)"
}
Write-Host $script:AclResult

# 提权检查：非管理员时多项查询会失败或缺面，必须明示，不能假装收全。
$isAdmin = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $isAdmin = $false }
if (-not $isAdmin) {
    Write-Host "警告：当前 PowerShell 不是管理员身份，多项收集（Defender/审计策略/共享 ACL 等）会失败或缺面。" -ForegroundColor Yellow
    Write-Host "建议：关闭本窗口，右键 PowerShell -> 以管理员身份运行，再重新跑本脚本。" -ForegroundColor Yellow
    if ([Console]::IsInputRedirected) {
        # deep30 B-P1-6：非管理员且输入重定向自动继续须计
        # ERROR 升退出码，不假报收全
        $script:NonAdminContinued = $true
        Write-Host "警告：输入重定向，非管理员身份自动继续，本包不完整（退出码 6）。" -ForegroundColor Yellow
    }
    if (-not [Console]::IsInputRedirected) {
        try { $ans = Read-Host "仍要以非管理员身份继续吗？输入 y 继续，其他取消" }
        catch { Write-Host "已取消（中断）。请以管理员身份重跑。"; exit 2 }
        if ($ans -ne "y" -and $ans -ne "Y") {
            Write-Host "已取消。请以管理员身份重跑。"
            # deep33 A-P2-2：只删本轮新建且仍为空的目录，
            # 绝不递归删复用/已有目录。
            if ($script:OutDirNewlyCreated) {
                try {
                    $left = @(Get-ChildItem $outDir -Force -ErrorAction Stop)
                    if ($left.Count -eq 0) {
                        Remove-Item $outDir -Force -ErrorAction Stop
                    }
                } catch {}
            }
            exit 2
        }
        # deep33 A7：交互答 y 与重定向自动继续同计 ERROR/退出码 6。
        $script:NonAdminContinued = $true
        Write-Host "警告：非管理员身份继续，本包不完整（退出码 6）。" -ForegroundColor Yellow
    }
}

# helper 函数以文本保存：主进程与每个 Capture job 共用同一份定义。
$script:HelpersText = @'
# deep29 B-P1-7：job 子进程同样设 UTF-8（原生命令中文输出不乱码）
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$OutputEncoding = [System.Text.Encoding]::UTF8
function Has-Cmd($cmdName) {
    return [bool](Get-Command $cmdName -ErrorAction SilentlyContinue)
}
# deep37 A-P1-4：敏感名统一口径（三处共用）——允许前后缀
# 包裹敏感词（MY_PASSWORD/DB_PASS/GITHUB_TOKEN/
# strPassword/client_secret/passphrase/credential/accesskey 等无分隔
# 形态），DB_PASS 类靠分隔段 pass 匹配，passport 不吞。
$script:SensitiveCore = '(?:password|passwd|passphrase|pwd|secret|token|credentials?|api[_-]?key|access[_-]?key|accesskey|private[_-]?key|privatekey|client[_-]?secret|connection[_-]?string|conn[_-]?str(?:ing)?|storepass|keypass|truststorepass|keystorepass|db[_-]?connection|two[_-]?factor|assertion|cpassword|defaultpassword|digitalproductid|productkey|productid|session[_-]?id|passcode|community|snmp|ntlm[_-]?hash|hash|recovery[_-]?code|backup[_-]?code|reset[_-]?code|mnemonic|laps|seed|pepper|csrf|xsrf|nonce|code[_-]?verifier|saml(?:[_-]?(?:response|assertion))?|kerberos(?:[_-]?ticket)?|wpa[_-]?psk|密码|口令|密钥|令牌)'
# deep42 A-P1-2: bare sensitive names one alternation
# (key/session/jwt/cookie/authorization/pw/sig/
# signature/bearer/refresh) shared by Test-SensitiveName,
# Redact, residual and XML paths
$script:BareSensitiveAlt = '(?:key|session|jwt|cookie|authorization|pw|sig|signature|bearer|refresh|psk|pass|verification|ticket|salt|assertion|private)'
# deep43 A-P1-1: controlled camel compound table -
# sessionCookie/cookieValue/keyValue/keyMaterial/
# signatureValue/jwtValue/refreshValue/bearerValue/
# authorizationHeader/pinCode/otpCode/authCode/
# verificationCode are sensitive; sessionName/keyboard/
# monkey/hockey/compass are not (camel boundary is
# case-sensitive, suffix must be in the table)
$script:CamelHeadAlt = '(?:[Ss]ession|[Cc]ookie|[Kk]ey|[Jj]wt|JWT|[Ss]ignature|[Bb]earer|[Aa]uthorization|[Rr]efresh|[Pp]in|[Oo]tp|[Aa]uth|[Vv]erification|[Pp]sk|PSK|[Mm]fa|MFA|[Tt]otp|TOTP|[Ss]nmp|SNMP|[Nn]tlm|NTLM|[Rr]ecovery|[Bb]ackup|[Rr]eset|[Hh]ash|[Aa]ccess|[Ll]ogin|[Ii]nvite|[Pp]airing|[Dd]evice|[Uu]ser|[Tt]icket|[Cc]onn|[Cc]onnection|[Pp]rivate)'
$script:CamelSuffixAlt = '(?:Value|Code|Header|Material|Cookie|Key|Token|Secret|Id|ID|String|Str|Data|Text|Hash|Digest)'
$script:SensitiveNamePat = "(?:[A-Za-z0-9_-]*?$($script:SensitiveCore)[A-Za-z0-9_-]*|[A-Za-z0-9_-]*?[_.-](?:session|cookie|jwt|pw|sig|bearer|refresh|psk|ticket|salt|auth|pin|otp|mfa|totp)(?:$|[_.-][A-Za-z0-9_-]*|\d*)|(?:authkey|masterkey|encryptionkey|pincode|authcode|sessioncookie|sessionid|privatekey|apikey|accesstoken|refreshtoken|bearertoken)[A-Za-z0-9_-]*|[A-Za-z0-9_-]*?[_.-]pass(?:[_.-][A-Za-z0-9_-]*|\d*)?|(?-i:[A-Za-z0-9_-]*?Pass\d*)|(?-i:[A-Z0-9_-]*?PASS\d*)|[A-Za-z0-9_-]*?[_.-]key(?:[_.-][A-Za-z0-9_-]*|\d*)?|(?-i:[a-z][A-Za-z0-9_-]*?Key(?:\d*|[_.-][A-Za-z0-9_-]*)?)|[A-Za-z0-9_-]*?(?-i:$($script:CamelHeadAlt)$($script:CamelSuffixAlt))\d*|[A-Za-z0-9_-]*?(?:session|cookie|key|jwt|signature|bearer|authorization|refresh|pin|otp|auth|verification|psk)[_.-](?:value|code|header|material|cookie|key|token|secret|id|string|data|text|hash|digest)\d*|[a-z][A-Za-z0-9]*?(?-i:Session|Cookie|Jwt|JWT|Bearer|Refresh|Signature|Authorization|Key|Pin|Otp|Auth|Verification|Psk|PSK|Mfa|MFA|Totp|TOTP|Community|Hash)|$($script:BareSensitiveAlt))"
# deep38 P1-2：排除表三处共用（Test-SensitiveName /
# Redact-CredentialText / XML）——密码策略与账户诊断属性
# 不是凭据：Min/MaxPasswordLength/Age、PasswordHistoryCount、
# PasswordNeverExpires/LastSet/Required/Expires、
# UserMayChangePassword、weak_password_users（用户名单）、
# Se*Privilege（用户权限名）不脱敏。
$script:SensitiveExclCore = '(?:operator_user|authorized_users|admins|required_[a-z_]+|prohibited_[a-z_]+|weak_password_users|(?:minimum|maximum|min|max)?password(?:age|length|historysize|historycount|complexity)|cleartextpassword|[\w-]*password[\s-]?(?:policy|settings)|password(?:neverexpires|lastset|required|expires)|usermaychangepassword|weak_password_users|[\w-]*credential\s?guard|[\w-]*credential\s?providers?|Se\w*Privilege)'
$script:SensitiveExclLookahead = "(?!$($script:SensitiveExclCore)\b)"
function Test-SensitiveName($name) {
    if ("$name" -match "(?i)^$($script:SensitiveExclCore)$") { return $false }
    if ("$name" -match '(?i)password(?:policy|settings)$|credentialguard$|credentialproviders?$') { return $false }
    if ("$name" -match "(?i)$($script:SensitiveCore)") { return $true }
    if ("$name" -match '(?i)(?:^|[_.-])pass(?:$|[_.-]|\d)') { return $true }
    if ("$name" -match '(?-i)[a-z]Pass(?:$|\d|[_.-])') { return $true }
    # deep45 A-1: DBPASS/MYSQLPASS align with Pat
    if ("$name" -match '(?-i)[A-Z]PASS(?:$|\d|[_.-])') { return $true }
    if ("$name" -match '(?i)密码|口令|密钥|令牌') { return $true }
    # deep41 A-P1-4: short names auth/pin/otp/mfa/totp
    if ("$name" -match '(?i)^(?:auth|pin|otp|mfa|totp)$') { return $true }
    if ("$name" -match '(?i)[_.-](?:session|cookie|jwt|pw|sig|bearer|refresh|psk|ticket|salt|auth|pin|otp|mfa|totp)(?:$|[_.-]|\d)') { return $true }
    if ("$name" -match '(?i)^(?:authkey|masterkey|encryptionkey|pincode|authcode|sessioncookie|sessionid|privatekey|apikey|accesstoken|refreshtoken|bearertoken)') { return $true }
    # deep42 A-P1-2: bare name whole/segment/camel tail
    # (sessionname/keyboard/monkey need boundary, no match)
    if ("$name" -match "(?i)(?:^|[_.-])$($script:BareSensitiveAlt)(?:$|[_.-]|\d)") { return $true }
    # deep43 A-P1-1: camel compound / camel tail with
    # controlled suffix table (sessionName/keyboard/
    # monkey/hockey stay non-sensitive)
    if ("$name" -match "(?-i)(?:^|[_.-])$($script:CamelHeadAlt)(?:$($script:CamelSuffixAlt)|(?i:[_.-](?:value|code|header|material|cookie|key|token|secret|id|string|data|text|hash|digest)))(?:$|\d|[_.-])") { return $true }
    if ("$name" -match "(?-i)(?:^|[_.-])$($script:CamelHeadAlt)(?:$|\d)") { return $true }
    if ("$name" -match "(?-i)[a-z0-9](?:Session|Cookie|Key|Jwt|JWT|Signature|Bearer|Authorization|Refresh|Pin|Otp|Auth|Verification|Psk|PSK)(?:$($script:CamelSuffixAlt))?(?:$|\d|[_.-])") { return $true }
    # deep39 A-P1-4: session_id/passcode/*_key/signingKey
    if ("$name" -match '(?i)(?:^|[_.-])key(?:$|[_.-]|\d)') { return $true }
    return $false
}
function Get-OsEditionText {
    # deep37 A-P2：版本/家庭版判定（AppLocker/BitLocker
    # 预期缺席 INFO 与模块缺失 COLLECT-ERROR 区分）
    if ($script:OsEditionCache) { return $script:OsEditionCache }
    $txt = ""
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $txt = "$($os.Caption) SKU=$($os.OperatingSystemSKU)"
    } catch { $txt = "" }
    $script:OsEditionCache = $txt
    return $txt
}
function Test-HomeEdition {
    return (Get-OsEditionText) -match '(?i)Home|家庭'
}
function Get-ProfilesDirectory {
    # deep43 A-P2-8: profile root from registry
    # ProfileList\ProfilesDirectory, not hardcoded C:\Users
    try {
        $pd = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -Name ProfilesDirectory -ErrorAction Stop).ProfilesDirectory
        if ($pd) { return [Environment]::ExpandEnvironmentVariables($pd) }
    } catch {}
    $sysRoot = Get-SystemRootPath
    if ($sysRoot) { return (Join-Path (Split-Path -Qualifier $sysRoot) "Users") }
    return "C:\Users"
}
function Get-SystemRootPath {
    # deep51 A-P2-5: system root from registry/token
    # environment, not poisonable (Get-SystemRootPath)
    try {
        $sr = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name SystemRoot -ErrorAction Stop).SystemRoot
        if ($sr) { return $sr }
    } catch {}
    $sd = [Environment]::SystemDirectory
    if ($sd) { return (Split-Path -Parent $sd) }
    # deep52 A-P2-1: env fallback, never self-recurse
    if ($env:SystemRoot) { return $env:SystemRoot }
    return "C:\Windows"
}
function Get-ProgramDataPath {
    try {
        $pd = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -Name ProgramData -ErrorAction Stop).ProgramData
        if ($pd) { return [Environment]::ExpandEnvironmentVariables($pd) }
    } catch {}
    return [Environment]::GetFolderPath("CommonApplicationData")
}
function Get-PublicPath {
    $prof = Get-ProfilesDirectory
    if ($prof) { return (Join-Path $prof "Public") }
    if ($env:PUBLIC) { return $env:PUBLIC }
    return "C:\Users\Public"
}
function Get-AppDataPath {
    $ad = [Environment]::GetFolderPath("ApplicationData")
    if ($ad) { return $ad }
    if ($env:APPDATA) { return $env:APPDATA }
    return (Join-Path $env:USERPROFILE "AppData\Roaming")
}
function Format-RegBinary($bytes) {
    # deep43 A-P2-2: binary registry values recorded as
    # length + sha256 prefix only (full hex dump could
    # carry embedded credentials/keys)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hash = ($sha.ComputeHash([byte[]]$bytes) |
            ForEach-Object { $_.ToString("x2") }) -join ""
        return "(二进制 $($bytes.Length) 字节 sha256 前缀 $($hash.Substring(0,12)))"
    } catch {
        return "(二进制 $($bytes.Length) 字节)"
    }
}
function Test-RegPathSensitive($keyPath) {
    # deep44 A-12: any ancestor segment sensitive
    # (Credentials/Secrets/Password...) taints values
    foreach ($seg in ("$keyPath" -split '[\\/]')) {
        if ($seg -and (Test-SensitiveName $seg)) { return $true }
    }
    return $false
}
function Reg-Values($keyPath) {
    # deep38 P0-1：键叶名敏感（如 ...\Password 键的
    # (default) 值）整键值脱敏，不只看值名
    $keySensitive = Test-RegPathSensitive $keyPath
    if (Test-Path $keyPath) {
        try { $props = Get-ItemProperty -Path $keyPath -ErrorAction Stop }
        catch { "COLLECT-ERROR: $($_.Exception.Message)"; return }
        # deep28 B-P2-3：附值类型（DWORD 与同字面 SZ 须可区分）
        $item = $null
        try { $item = Get-Item -Path $keyPath -ErrorAction Stop } catch {}
        $valueCount = 0
        foreach ($prop in $props.PSObject.Properties) {
            # deep30 B-P2：只跳过 PS 适配器属性，合法 PS* 值名不吞
            if ($prop.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }
            $valueCount++
            $v = $prop.Value
            # deep22 P2-8：Winlogon DefaultPassword 明文不入包
            # （只记存在性，诊断价值低、敏感面高）
            # deep34 A-P2-2：值名含 password/secret/token 统一脱敏
            if ((($keySensitive) -or (Test-SensitiveName $prop.Name)) -and "$v" -ne "") {
                $v = "(已设置，已脱敏不入包)"
            } elseif ($v -is [byte[]]) {
                $v = Format-RegBinary $v
            } elseif ($v -is [array]) {
                $v = $v -join " | "
            }
            $kind = ""
            if ($item) { try { $kind = " [$($item.GetValueKind($prop.Name))]" } catch { $kind = " [类型未知]" } }
            "  $($prop.Name)$kind = $v"
        }
        if ($valueCount -eq 0) { "  (键存在但无值: $keyPath)" }
    } else {
        # deep29 B-P2-22：Test-Path 假阴性区分（ACL 拒绝≠不存在）
        $tpErr = @()
        $exists = Test-Path $keyPath -ErrorVariable +tpErr -ErrorAction SilentlyContinue
        if ($tpErr.Count -gt 0) {
            "COLLECT-ERROR: 注册表键 $keyPath 存在性无法确认（ACL/权限）: $($tpErr[0].Exception.Message)"
        } else {
            "注册表键不存在: $keyPath"
        }
    }
}
# deep22 P1-4：原生命令逐个记录退出码（旧口径只看最后一个
# $LASTEXITCODE，同项前面的失败被后面的成功掩盖）。每个原生
# 命令后紧跟 Check-Native 调用。
function Check-Native($label) {
    if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) {
        "COLLECT-ERROR: native $label exit code $global:LASTEXITCODE"
    }
}
function Domain-Role {
    try {
        $r = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole
        if ($null -eq $r) { return -1 }
        return $r
    }
    catch { return -1 }
}
function Domain-State {
    # deep36 A-P2: job cache, no repeat CIM per Capture
    if ($script:DomainStateCache) { return $script:DomainStateCache }
    # deep34 A-P1-4：DomainRole 语义 0=独立工作站 1=成员工作站
    # 2=独立服务器 3=成员服务器 4/5=DC；-1=CIM 失败未知。
    # 域面触发只认 PartOfDomain 或 DomainRole in 1,3,4,5；
    # DomainRole=2 独立服务器按工作组跳过（旧 -ne 0 误报全盲）。
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        # deep42 A-P2-2: null DomainRole cast to 0 misjudged
        # as standalone workstation; null goes Unknown
        if ($null -eq $cs.DomainRole) { throw "DomainRole null" }
        $role = [int]$cs.DomainRole
        $script:DomainStateCache = [PSCustomObject]@{
            Role = $role
            PartOfDomain = [bool]$cs.PartOfDomain
            IsDomain = ([bool]$cs.PartOfDomain -or $role -in @(1,3,4,5))
            IsDC = ($role -in @(4,5))
            Unknown = $false
        }
        return $script:DomainStateCache
    } catch {
        $script:DomainStateCache = [PSCustomObject]@{
            Role = -1; PartOfDomain = $false
            IsDomain = $false; IsDC = $false; Unknown = $true
        }
        return $script:DomainStateCache
    }
}
function Domain-Missing-Module-Text($face) {
    $ds = Domain-State
    if ($ds.Unknown) {
        return "COLLECT-ERROR: DomainRole 查询失败（CIM），$face 判定不完整（模块缺失且角色未知）"
    }
    if ($ds.IsDomain) {
        return "COLLECT-ERROR: 本机为域成员/域控（DomainRole=$($ds.Role)）但 ActiveDirectory/GroupPolicy 模块不在场，$face 全盲"
    }
    return "ActiveDirectory/GroupPolicy 模块不在场（工作组/独立服务器 DomainRole=$($ds.Role)），$face 跳过。"
}

function Get-ADGroupCached {
    # deep36 A-P2: job 内缓存全量 AD 组列表
    if ($script:ADGroupCache) { return $script:ADGroupCache }
    $script:ADGroupCache = @(Get-ADGroup -Filter * -ResultSetSize 5000 -ErrorAction Stop)
    return $script:ADGroupCache
}
function Domain-Workgroup-Skip($face) {
    # deep35 A-P2-7：RSAT 在场但明确工作组时 AD/GPO 面
    # 直接跳过明示，不逐项试错刷 COLLECT-ERROR；Unknown
    # 维持试错口径（返回 $null 表示不跳过）。
    $ds = Domain-State
    if (-not $ds.Unknown -and -not $ds.IsDomain) {
        return "工作组/独立服务器（DomainRole=$($ds.Role)），$face 跳过（RSAT 在场但非域成员）。"
    }
    return $null
}
function Get-TokenIdentity {
    # deep33 A3：HKCU/防锁死身份只认 token，不认可伪造 env。
    try {
        $tok = [Security.Principal.WindowsIdentity]::GetCurrent()
        $sid = if ($tok.User) { $tok.User.Value } else { "" }
        return [PSCustomObject]@{ Name = $tok.Name; Sid = $sid }
    } catch {
        return [PSCustomObject]@{ Name = "(未知)"; Sid = "" }
    }
}
function Rx-Replace($text, $pat, $repl) {
    # deep39 A-P2: MatchTimeout fail-closed (catastrophic
    # regex on hostile/long input throws, caller rejects)
    $rx = New-Object System.Text.RegularExpressions.Regex($pat, [System.Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromSeconds(2))
    return $rx.Replace([string]$text, [string]$repl)
}
function Test-RedactResidual($lines) {
    # deep39 A-P1-4: scenario/ReadMe/manifest copy residual
    # fail-closed: sensitive name still followed by a value
    # that is not the redaction marker -> throw, no bundle.
    $np = $script:SensitiveNamePat
    $excl = $script:SensitiveExclLookahead
    $rlNo = 0
    foreach ($rl in @($lines)) {
        $rlNo++
        $chk = [string]$rl -replace '\(已脱敏[^)]*\)', ([string][char]1)
        $chk = $chk -replace "(?i)$($script:SensitiveExclCore)", ' '
        $chk = $chk -replace '(?i)\b(?:password|passwd|pwd|credential)s?\s+(?:policy|settings|guard|providers?|must|never|expires|age|length|history|complexity|required|validation)\b', ' '
        if ($chk -match "(?i)\b$excl$np`"?\s*[:=：＝]\s*(?!\x01)\S" -or
            $chk -match '(?i)(?:密码|口令|密钥|令牌|password|passwd|pwd)\s*(?:为|是)\s*(?!\x01)\S' -or
            ($chk -notmatch '(?i)source_commit|source_tree|full_build_input|sha256' -and
             ($chk -match '(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])' -or
              $chk -match '\$(?:1|5|6|y|2[aby])\$[^\s:]+' -or
              $chk -match '(?i)\b01000000d08c[0-9a-fA-F]{40,}\b')) -or
            $chk -match '(?i)\b(?:sqlplus|impdp|expdp|rman|sqlldr)\b[^\r\n]*\s\S+/(?!\x01)[^\s@]+@' -or
            $chk -match '(?i)\b(?:auth|pin|otp|mfa|totp|hash|seed|mnemonic|laps|community)\s*[:=]\s*(?!\x01)\S' -or
            $chk -match "(?i)\b$($script:BareSensitiveAlt)\s*[:=]\s*(?!\x01)(?!HKLM|HKCU|HKCR|HKU|HKEY)\S" -or
            $chk -match '(?i)\s-pw(?:[:=]|\s+)(?!\x01)\S' -or
            $chk -match "(?i)(?:--|\s-|\s/)$excl$np(?:[:=]|\s+)(?!\x01)\S" -or
            $chk -match '(?i)\b(?:password|passwd|pwd)\s+is(?:\s*:\s*|\s+)(?!\x01)\S' -or
            $chk -match '(?i)\bAuthorization\s*:\s*(?!\x01)\S' -or
            $chk -match '(?i)\b(?:Set-)?Cookie\s*:\s*(?!\x01)\S' -or
            $chk -match '(?is)<!--.*(?:password|passwd|secret|token|credential)' -or
            $chk -match '(?i)[?&](?:session|code|token|key|auth|sig|signature|password|secret|session_id|passcode|jwt|cookie|pw|bearer|refresh|authorization|psk|pin|otp|verification_code|auth_code)=(?!\x01)[^&\s"'']+' -or
            $chk -match '(?i)\bConvertTo-SecureString\b[^\r\n]*\s(?!-)(?!\x01)\S' -or
            $chk -match '(?i)\b(?:net\s+use|schtasks|gpresult|curl)\b[^\r\n]*\s/(?:rp|p)[:=]?\s*(?!\x01)\S' -or
            $chk -match '(?i)(?:glpat-[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-]{10,}|AIza[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,})' -or
            $chk -match '(?i)\brasdial\s+\S+\s+\S+\s+(?!\x01)[^/\s]\S*' -or
            $chk -match '(?i)\b(?:ldifde|csvde)\b[^\r\n]*\s-b\s+\S+\s+\S+\s+(?!\x01)\S' -or
            $chk -match '(?i)\bnetdom\b[^\r\n]*\s/(?:pd|po)(?:[:=]|\s+)\s*(?!\x01)\S' -or
            $chk -match '(?i)\b(?:signtool|pvk2pfx|makecert)\b[^\r\n]*\s/(?:p|po)(?:[:=]|\s+)\s*(?!\x01)\S' -or
            $chk -match '(?i)\bredis-cli\b[^\r\n]*\s-a\s*(?!\x01)\S' -or
            $chk -match "(?i)\b(?:$np|key|password|passwd|pwd|token|secret|credential|auth|pin|otp|session|cookie|jwt|bearer|psk)[ \t]+(?:content|hint|value|values|data|material|text|string|code)\s*[:=：＝]\s*(?!\x01)\S" -or
            $chk -match '(?:[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_\-]{20,}|dckr_pat_[A-Za-z0-9_\-]{16,}|AQAAANCMnd8[A-Za-z0-9+/=]{16,})' -or
            $chk -match '\b(?:ASIA[0-9A-Z]{16}|xapp-[A-Za-z0-9-]{10,})\b' -or
            $chk -match '\b\d{8,10}:[A-Za-z0-9_-]{35}\b' -or
            $chk -match '(?i)[#;](?:access_token|id_token|refresh_token|jsessionid)=(?!\x01)[^&;\s]+' -or
            $chk -match '://[^/@\s]+:(?!\x01)[^@\s]+@' -or
            $chk -match '://:(?!\x01)[^@\s]+@' -or
            $chk -match '(?i)\bansible-vault\s+encrypt_string\b(?:\s+--(?:name|vault-id|vault-password-file|encrypt-vault-id|stdin-name)(?:=\S+|\s+\S+)|\s+--show-input)*\s+(?!-)(?!\x01)\S' -or
            $chk -match '(?i)\b(?:sshpass|docker\s+login)\b[^\r\n]*\s-p\s+(?!\x01)\S' -or
            $chk -match '(?i)\bopenssl\s+passwd\b(?:\s+-\S+)*\s+(?!\x01)\S' -or
            $chk -match '(?i)\bmkpasswd\b(?:\s+-(?:m|S|R)\s+\S+|\s+-\S+)*\s+(?!\x01)\S' -or
            $chk -match '(?i)\b(?:useradd|usermod|adduser)\b[^\r\n]*\s(?:-p|--password)(?:=|\s+)(?!\x01)\S' -or
            $chk -match '(?i)\bchpasswd\b[^\r\n]*<<<\s*[''"]?[A-Za-z_][A-Za-z0-9_-]*:(?!\x01)\S' -or
            $chk -match 'https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/(?!\x01)[A-Za-z0-9]+' -or
            $chk -match 'https://(?:discord\.com|discordapp\.com)/api/webhooks/\d+/(?!\x01)[A-Za-z0-9_\-]+' -or
            $chk -match '(?i)\bhtpasswd\b[^\r\n]*\s-[A-Za-z]*b[A-Za-z]*\s+\S+\s+(?!\x01)\S' -or
            ($chk -match '(?i)\b(?:echo|printf)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:passwd\s+--stdin|chpasswd)\b' -and $chk -notmatch '\x01') -or
            $chk -match '(?i)\bhtpasswd\b[^\r\n]*\s-(?=[A-Za-z]*b)(?=[A-Za-z]*n)[A-Za-z]+\s+\S+\s+(?!\x01)\S' -or
            $chk -match '(?i)\bhtpasswd\b[^\r\n]*\s-(?=[A-Za-z]*b)(?![A-Za-z]*n)[A-Za-z]+\s+\S+\s+\S+\s+(?!\x01)\S' -or
            $chk -match '(?i)\b(?:mongosh|mongo|sqlcmd)\b[^\r\n]*\s-[pP]\s+(?!\x01)\S' -or
            $chk -match '(?i)\baz\s+login\b[^\r\n]*\s-p\s+(?!\x01)\S' -or
            $chk -match '(?i)\b(?:sqlplus|impdp|expdp|sqlldr)\b[^\r\n]*\s[^\s/@]+/(?!\x01)[^\s@]+' -or
            $chk -match '(?i)\brman\b[^\r\n]*\btarget\s+[^\s/@]+/(?!\x01)[^\s@]+' -or
            ($chk -match '(?i)\b(?:echo|printf)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:docker\s+login\b[^\r\n|]*--password-stdin|kinit\b)' -and $chk -notmatch '\x01') -or
            $chk -match '(?i)\b(?:zip|unzip)\b[^\r\n]*\s-P\s+(?!\x01)\S' -or
            $chk -match '(?i)\b(?:7z|7za|7zr|rar|unrar)\b[^\r\n]*\s-p(?!\x01)\S' -or
            $chk -match '(?i)\b(?:ldapsearch|ldapmodify|ldapadd|ldapdelete|ldapcompare)\b[^\r\n]*\s-w\s*(?!\x01)\S' -or
            $chk -match '(?i)\bsmbclient\b[^\r\n]*\s-U\s*[^\s%]+%(?!\x01)\S' -or
            $chk -match '(?i)\bsmbclient\s+\S+\s+(?!-)(?!\x01)\S' -or
            $chk -match '(?i)\b(?:snmpwalk|snmpget|snmpbulkwalk|snmpbulkget|snmpset|snmptranslate|snmptable|snmpnetstat|snmpdelta|snmpdf|snmpstatus)\b[^\r\n]*\s-c\s*(?!\x01)\S') {
            # deep40 A-P1-1: never embed raw line in the
            # exception (it lands in summary/console);
            # line number + category only
            throw "副本脱敏后仍有敏感形态残留，拒绝入包（第 $rlNo 行，类别: 敏感名带值）"
        }
    }
}
function Count-TopLevelJsonKey($raw, $want) {
    $depth = 0; $count = 0; $i = 0
    while ($i -lt $raw.Length) {
        $ch = $raw[$i]
        if ($ch -eq '"') {
            $sb = New-Object System.Text.StringBuilder
            $i++
            while ($i -lt $raw.Length -and $raw[$i] -ne '"') {
                if ($raw[$i] -eq '\' -and $i + 1 -lt $raw.Length) {
                    if ($raw[$i+1] -eq 'u' -and $i + 5 -lt $raw.Length) {
                        [void]$sb.Append([char][Convert]::ToInt32($raw.Substring($i+2,4),16)); $i += 6
                    } else { [void]$sb.Append($raw[$i+1]); $i += 2 }
                } else { [void]$sb.Append($raw[$i]); $i++ }
            }
            $i++
            if ($depth -eq 1 -and $sb.ToString() -eq $want) {
                $j = $i
                while ($j -lt $raw.Length -and $raw[$j] -match '\s') { $j++ }
                if ($j -lt $raw.Length -and $raw[$j] -eq ':') { $count++ }
            }
            continue
        }
        if ($ch -eq '{' -or $ch -eq '[') { $depth++ }
        elseif ($ch -eq '}' -or $ch -eq ']') { $depth-- }
        $i++
    }
    return $count
}
function Redact-CredentialText($line) {
    # deep33 A-P2-10：命令行/任务参数/服务路径/WMI 脚本/
    # 账户描述中手敲凭据形态脱敏，保留存在性。逐行在 Tee
    # 落盘前执行，partial 文件也不落明文。
    # deep37 A-P1-4：敏感名允许前后缀包裹（MY_PASSWORD/
    # DB_PASS/GITHUB_TOKEN/strPassword/passphrase/
    # credential/accesskey），三处统一 SensitiveNamePat；
    # 密码策略参数名（MinimumPasswordAge 等）不脱敏。
    if ($null -eq $line) { return $line }
    $t = [string]$line
    # deep39 A-P2: long-line protection - sensitive-shaped
    # very long line redacted whole, never regex-scanned raw
    if ($t.Length -gt 16384 -and
        $t -match '(?i)password|passwd|secret|token|credential|session|passcode|api[_-]?key|[_.-]key\b|authorization|convertto-securestring|net\s+use|schtasks|gpresult|curl|plink|pscp|\s-pw\b|\b(?:auth|pin|otp|mfa|totp|key|jwt|cookie|pw|sig|signature|bearer|refresh|psk)\s*[:=]|(?:session|cookie|key|jwt|signature|bearer|authorization|refresh|pin|otp|auth|verification|psk)(?:Value|Code|Header|Material|Cookie)\s*[:=]') {
        return "(长行含敏感形态，已整行脱敏不入包，长度 $($t.Length))"
    }
    $np = $script:SensitiveNamePat
    $excl = $script:SensitiveExclLookahead  # deep38 P1-2 共用排除表
    # deep47 A-P2-6: "Registry key: HKLM\..." path label
    $t = [regex]::Replace($t, '(?i)\bRegistry key(\s*:)', 'RegistryREGKEYLABEL$1')
    # deep43 A-P2-1: multi-line value state machine -
    # PEM private-key blocks and YAML block scalars under
    # a sensitive key redact every continuation line
    if ($script:RedactPem) {
        if ($t -match '-----END [^-]*(?:PRIVATE KEY(?: BLOCK)?|STATIC KEY)-----' -or
            $t -match '^\s*Private-MAC:') {
            $script:RedactPem = $false
            return "(已脱敏 PEM 私钥块结束)"
        }
        return "(已脱敏)"
    }
    # deep48 A-P2: PGP PRIVATE KEY BLOCK, OpenVPN
    # STATIC KEY, PuTTY .ppk header
    if ($t -match '-----BEGIN [^-]*(?:PRIVATE KEY(?: BLOCK)?|STATIC KEY)-----' -or
        $t -match '^\s*PuTTY-User-Key-File-\d+:') {
        $script:RedactPem = $true
        return "(已脱敏 PEM 私钥块)"
    }
    if ($null -ne $script:RedactYamlIndent) {
        if ($t -match '^\s*$') { return $t }
        $indent = ($t -replace '^(\s*).*$', '$1').Length
        if ($indent -gt $script:RedactYamlIndent) {
            return ((" " * $indent) + "(已脱敏)")
        }
        $script:RedactYamlIndent = $null
    }
    if ($t -match "^(\s*)$excl$np\s*:\s*[|>][+-]?\d*\s*(#.*)?$") {
        $script:RedactYamlIndent = $Matches[1].Length
        return ($t -replace '[|>].*$', '(已脱敏块标量)')
    }
    # deep36 A-P1: cross-line value (prev line ends key[:=] no value)
    if ($script:RedactXmlTag) {
        if ($t -match ('</' + [regex]::Escape($script:RedactXmlTag) + '\s*>')) {
            $script:RedactXmlTag = $null
        }
        return "(已脱敏)"
    }
    if ($t -match '(?i)^\s*<((?:[\w.-]+:)?[\w.-]*(?:password|passwd|secret|token|credential|apiKey|privateKey|auth)[\w.-]*)(?:\s[^>]*)?>\s*$') {
        $script:RedactXmlTag = $Matches[1]
        return ($t -replace '(<[^>\s]+)(?:\s[^>]*)?(>)', '$1$2')
    }
    if ($t -match '(?i)<((?:[\w.-]+:)?[\w.-]*(?:password|passwd|secret|token|credential|apiKey|privateKey|auth)[\w.-]*)(?:\s[^>]*)?>(?!\s*</)' -and
        $t -notmatch ('</' + [regex]::Escape($Matches[1]) + '\s*>')) {
        $script:RedactXmlTag = $Matches[1]
        return ($t -replace '(<[^>\s]+)(?:\s[^>]*)?>.*$', '$1>(已脱敏)')
    }
    if ($script:RedactQuotePending) {
        if (([regex]::Matches($t, '(?<!\\)"')).Count % 2 -eq 1) {
            $script:RedactQuotePending = $false
        }
        return "(已脱敏)"
    }
    if ($script:RedactPending) {
        if ($t -match '^\s*$') { return $t }
        $pIndent = ($t -replace '^(\s*).*$', '$1').Length
        if ($pIndent -gt $script:RedactPendingIndent) {
            return ((" " * $pIndent) + "(已脱敏)")
        }
        if ($t -match '^\s*-\s+\S' -or $t -match '^\s*"[^"]*"\s*,?\s*$') {
            return ($t -replace '^(\s*(?:-\s+)?)\S.*$', '$1(已脱敏)')
        }
        $script:RedactPending = $false
        if ($t -match '^\s*\S' -and $t -notmatch '^\s*"?[\w .\-]+"?\s*[:=]') {
            return ($t -replace '^(\s*)\S.*$', '$1(已脱敏)')
        }
    }
    if ($t -match "(?i)\b$excl$np`"?\s*[:=]\s*[\[{]\s*$") {
        $script:RedactPending = $true
        $script:RedactPendingIndent = ($t -replace '^(\s*).*$', '$1').Length
    }
    if ($t -match "(?i)\b$excl$np`"?\s*[:=]\s*$") {
        $script:RedactPending = $true
        $script:RedactPendingIndent = ($t -replace '^(\s*).*$', '$1').Length
    }
    if ($t -match "(?i)\b$excl$np`"?\s*[:=]\s*`"" -and
        ([regex]::Matches($t, '(?<!\\)"')).Count % 2 -eq 1) {
        $script:RedactQuotePending = $true
    }
    if ($t -match '(?i)^\s*<[\w.-]*(?:password|passwd|secret|token|credential)[\w.-]*\s*>\s*$' -or
        $t -match '(?i)\b(?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic)\s*$' -or
        ($t.TrimEnd().EndsWith('\') -and $t -match '(?i)password|passwd|secret|token|credential|authorization')) {
        $script:RedactPending = $true
    }
    if ($script:RedactTomlTriple) {
        if ($t -match '"""' -or $t -match "'''") { $script:RedactTomlTriple = $false }
        return "(已脱敏)"
    }
    if ($t -match "(?i)\b$excl$np\s*=\s*(?:`"`"`"|''')\s*$") {
        $script:RedactTomlTriple = $true
    }
    # deep52 A-P1-9/B-P2-4: positional password carriers
    # FIRST (generic rules would redact option/user and
    # leak the real password); same table as sh
    $t = Rx-Replace $t '(?i)((?:^|\s)-(?:EncodedCommand|enc|ec|e)(?:\s+|:))[A-Za-z0-9+/=]{8,}' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bhtpasswd\b[^\r\n]*?\s-(?=[A-Za-z]*b)(?=[A-Za-z]*n)[A-Za-z]+\s+\S+\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bhtpasswd\b[^\r\n]*?\s-(?=[A-Za-z]*b)(?![A-Za-z]*n)[A-Za-z]+\s+\S+\s+\S+\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:mongosh|mongo|sqlcmd)\b[^\r\n]*?\s-[pP]\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\baz\s+login\b[^\r\n]*?\s-p\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:sqlplus|impdp|expdp|sqlldr)\b[^\r\n]*?\s[^\s/@]+/)(?:"[^"]*"|[^\s@]+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\brman\b[^\r\n]*?\btarget\s+[^\s/@]+/)(?:"[^"]*"|[^\s@]+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:echo|printf)\b)[^\r\n|]*?(\|\s*(?:sudo\s+)?(?:docker\s+login\b[^\r\n|]*--password-stdin|kinit\b|passwd\s+--stdin|chpasswd\b))' '$1 (已脱敏) $2'
    $t = Rx-Replace $t '(?i)(\b(?:zip|unzip)\b[^\r\n]*?\s-P\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:7z|7za|7zr|rar|unrar)\b[^\r\n]*?\s-p)(?=\S)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:ldapsearch|ldapmodify|ldapadd|ldapdelete|ldapcompare)\b[^\r\n]*?\s-w\s*)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bsmbclient\b[^\r\n]*?\s-U\s*[^\s%]+%)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bsmbclient\s+\S+\s+)(?!-)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:snmpwalk|snmpget|snmpbulkwalk|snmpbulkget|snmpset|snmptranslate|snmptable|snmpnetstat|snmpdelta|snmpdf|snmpstatus)\b[^\r\n]*?\s-c\s*)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    # deep50 B-P1-6: ConvertTo-SecureString before generic
    # -Password (parenthesized plaintext must not survive)
    $t = Rx-Replace $t '(?i)(\bConvertTo-SecureString\b[^\r\n]*?\s-String(?:[:=]|\s+))(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force))*\s+)(?!-)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    # deep48 A-P1-5: two-word label (Key Content: /
    # Password hint: / Token value:) - whole value
    # after the colon redacts; diagnostic prose
    # without colon (Token value is valid) untouched
    $t = Rx-Replace $t "(?i)(\b$excl(?:$np|key|password|passwd|pwd|token|secret|credential|auth|pin|otp|session|cookie|jwt|bearer|psk)[ \t]+(?:content|hint|value|values|data|material|text|string|code)\s*[:=：＝]\s*)[^\r\n]+" '$1(已脱敏)'
    # deep42 A-P1-2: authorization/cookie assignment
    # value may contain spaces; whole rest of line
    $t = Rx-Replace $t '(?i)(\b(?:authorization|cookie)\s*[:=]\s*)[^\r\n]+' '$1(已脱敏)'
    # deep45 A-2: unquoted value redacts to end of line
    # (comma/semicolon tail must not survive)
    $t = $t -replace "(?i)(\b$excl$np`"?\s*[:=：＝]\s*)(?:`"(?:\\.|[^`"\\])*`"|'[^']*'|[^\r\n]+)", '$1(已脱敏)'
    $t = $t -replace "(?i)(--$excl$np(?:=|\s+))(?:`"[^`"]*`"|'[^']*'|\S+)", '$1(已脱敏)'
    # deep36 A-P1: single-dash long param -password value / -Password:value / -DbPass value
    $t = $t -replace "(?i)(\s-$excl$np(?:[:=]|\s+))(?:`"[^`"]*`"|'[^']*'|\S+)", '$1(已脱敏)'
    # deep47 A-P2-6: numeric -p is a port for
    # java/ssh-class commands, not a password
    if ($t -match '(?i)\b(?:java|javaw|ssh|scp|sftp|nc|ncat)\b') {
        $t = [regex]::Replace($t, '(?i)(\s-p\s+)(\d{1,5})(?=\s|$)', {
            param($m)
            return $m.Groups[1].Value + "PORTPLACEHOLDER" + $m.Groups[2].Value + "END"
        })
    }
    $t = $t -replace '(?i)(\s-p\s+)(?:"[^"]*"|''[^'']*''|\S+)', '$1(已脱敏)'
    # deep45 A-2: net user /add <user> <pwd> and
    # net user <user> <pwd> /add (generic form below
    # would redact the username and leak the password)
    $t = Rx-Replace $t '(?i)(\bnet\s+user\s+/add\s+\S+\s+)(?![/\-])(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bnet\s+user\s+\S+\s+)(?![/\-])(?:"[^"]*"|\S+)(\s+/add\b)' '$1(已脱敏)$2'
    $t = Rx-Replace $t '(?i)(\b(?:dsadd|dsmod)\b[^\r\n]*?\s-pwd\s+)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = $t -replace '(?i)(\bnet\s+user\s+(?!/add\b)\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', '$1(已脱敏)'
    # deep34 A-P2-1：JSON/cmdkey/net use/schtasks/-p粘连/Bearer 形态
    $t = $t -replace "(?i)(`"$excl$np`"\s*:\s*`")(?:\\.|[^`"\\])*(`")", '$1(已脱敏)$2'
    $t = $t -replace "(?i)('$excl$np'\s*:\s*')[^']*(')", '$1(已脱敏)$2'
    $t = $t -replace '(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+', '$1(已脱敏)'
    $t = $t -replace '(?i)(\bcmdkey\b[^"\r\n]*?/pass:)(?:"[^"]*"|\S+)', '$1(已脱敏)'
    $t = $t -replace '(?i)(\bnet\s+use\s+\\\\\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', '$1(已脱敏)'
    $t = $t -replace '(?i)(\bschtasks\b[^"\r\n]*?\s/rp\s+)(?:"[^"]*"|\S+)', '$1(已脱敏)'
    # deep35 A-P2-1：-p 粘连收紧——排除 -Path/-Profile 等
    # 已知参数名前缀，只认引号/数字/符号开头或非参数名形态
    $t = $t -replace '(?i)(\s-p)(?!(?:ath|rofile|rocess|ort|olicy|arameter|assthru|riority|rotocol|rovider|arent|id|ing)\b)(?=[^\s\-/])(?:"[^"]*"|''[^'']*''|\S+)', '$1(已脱敏)'
    # deep43 A-P2-2: ProxyServer userinfo without scheme
    # (user:pass@host:8080, http=user:pass@host forms)
    $t = Rx-Replace $t '(?i)(\bProxyServer\s*[:=]\s*(?:[A-Za-z]+\s*=\s*)?)[^@\s;]+(@)' '$1(已脱敏)$2'
    $t = Rx-Replace $t '(?i)(\b(?:http|https|ftp|socks)\s*=\s*)[^@\s;]+(@)' '$1(已脱敏)$2'
    # deep35 A-P2-1：URL userinfo 与 Authorization Basic
    $t = $t -replace '(?i)(://[^:/@\s]+:)[^@\s]+(@)', '$1(已脱敏)$2'
    $t = Rx-Replace $t '(?i)(://:)[^@\s]+(@)' '$1(已脱敏)$2'
    # deep36 A-P1: userinfo without colon, redact whole userinfo
    $t = $t -replace '(?i)(://)[^/@\s]+(@)', '$1(已脱敏)$2'
    $t = $t -replace '(?i)(\bAuthorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]+', '$1(已脱敏)'
    # dh: bare Basic / Kerberos / LDAP hash shapes
    $t = Rx-Replace $t '(?i)(\bBasic\s+)[A-Za-z0-9+/]{8,}={0,2}\b' '$1(已脱敏)'
    $t = Rx-Replace $t '\$krb5(?:tgs|pa|asrep)\$[^:\s]+' '(已脱敏哈希)'
    $t = Rx-Replace $t '(?i)\{(?:SSHA|SHA|CRYPT|MD5|SMD5)\}[^\s]+' '(已脱敏哈希)'
    # deep38 P0-1：斜杠空格参数 /password <值>、/pwd <值>
    # （cmdkey /pass: 已有；此处补空格分隔形态，含敏感长名）
    # deep41 A-P1-4: slash sensitive name colon/equals
    # form (wmic /password:secret) same table
    $t = $t -replace "(?i)(\s/$excl$np(?:[:=]|\s+))(?:`"[^`"]*`"|'[^']*'|\S+)", '$1(已脱敏)'
    # deep38 P0-1：XML 元素文本 <password>值</password>
    # （含命名空间前缀；策略/权限名走排除表不脱）
    $t = [regex]::Replace($t, "(?is)(<((?:[\w.-]+:)?$excl$np)(?:\s[^>]*)?>)(?:<!\[CDATA\[.*?\]\]>|(?:(?!</\2>).)*?)(</\2>)", '$1(已脱敏)$3')
    # deep38 P0-1：curl -u user:值 / --user=user:值 /
    # --user user:值（保留用户名，冒号后全脱）
    $t = $t -replace '(?i)(\bcurl\b[^\r\n]*?\s-u\s+[^:\s]+:)(?:"[^"]*"|\S+)', '$1(已脱敏)'
    $t = $t -replace '(?i)(--user(?:=|\s+)[^:\s]+:)(?:"[^"]*"|\S+)', '$1(已脱敏)'
    # deep38 P0-1：net use Z: \\srv\share <值> /user:bob
    # （盘符形态；旧口径只认 net use \\srv 直接跟值）
    $t = $t -replace '(?i)(\bnet\s+use\s+(?:[A-Za-z]:|\*)\s+\\\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', '$1(已脱敏)'
    $t = $t -replace '(?i)(\bnet\s+use\s+\\\S+\s+)(?![/\-])(?:"[^"]*"|\S+)', '$1(已脱敏)'
    # deep38 P0-1：password is <值> 自然语言形态
    $t = $t -replace "(?i)(\b$excl(?:password|passwd|pwd)\s+is\s+).*$", '$1(已脱敏)'
    # deep38 P0-1：URL 查询串 ?key=/?auth=/?sig=（及
    # &key=/signature=/access_token= 等，值到 &/空白/引号止）
    $t = $t -replace '(?i)([?&](?:key|auth|sig|signature|access[_-]?token|api[_-]?key|session|code|token|password|passwd|secret|session[_-]?id|passcode|jwt|cookie|pw|bearer|refresh|authorization|psk|pin|otp|verification_code|auth_code)=)[^&\s"''<>]+', '$1(已脱敏)'
    # deep39 A-P1-4: curl glued -uuser:secret / -u"user:secret"
    $t = Rx-Replace $t '(?i)(\bcurl\b[^\r\n]*?\s-u)(?![\s\-])([^:\s"'']+:)(?:"[^"]*"|\S+)' '$1$2(已脱敏)'
    # deep39 A-P1-4: password is: secret (colon form)
    $t = $t -replace "(?i)(\b$excl(?:password|passwd|pwd)\s+is\s*:?\s*).*$", '$1(已脱敏)'
    # deep39 A-P1-4: net use interleaved options before password
    $t = Rx-Replace $t '(?i)(\bnet\s+use\s+(?:[A-Za-z]:|\*)?\s*\\\\\S+(?:\s+/[A-Za-z]+(?::\S*)?)*\s+)(?![/\-])(?:"[^"]*"|\S+)' '$1(已脱敏)'
    # deep39 A-P1-4: schtasks /rp:secret, gpresult /p secret|/p:secret
    $t = Rx-Replace $t '(?i)(\bschtasks\b[^"\r\n]*?\s/rp[:=]\s*)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bgpresult\b[^\r\n]*?\s/p(?:[:=]|\s+))(?:"[^"]*"|\S+)' '$1(已脱敏)'
    # deep39 A-P1-4: ConvertTo-SecureString positional / -String
    $t = Rx-Replace $t '(?i)(\bConvertTo-SecureString\b[^\r\n]*?\s-String\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    # deep45 A-2: -String:<pwd> / -String=<pwd> glued
    $t = Rx-Replace $t '(?i)(\bConvertTo-SecureString\b[^\r\n]*?\s-String[:=])(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force))*\s+)(?!-)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    # deep39 A-P1-4: Authorization Token secret / Token: secret
    $t = $t -replace '(?i)(\bAuthorization\s*:?\s+Token\s*:?\s+)[A-Za-z0-9._~+/=-]+', '$1(已脱敏)'
    # deep40 A-P1-7: Cookie/Set-Cookie whole value,
    # Authorization any scheme (Digest/Negotiate/AWS4/
    # ApiKey/...), XML comments carrying assignments
    $t = Rx-Replace $t '(?i)(\b(?:Set-)?Cookie\s*:\s*)[^\r\n]+' '$1(已脱敏)'
    # deep41 A-P1-4: Authorization whole value (Digest
    # response=/username= params must not survive)
    $t = Rx-Replace $t '(?i)(\b(?:Proxy-)?Authorization\s*:\s*[A-Za-z])[^\r\n]*' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:Proxy-)?Authorization\s*:\s*)[^\r\n]+' '$1(已脱敏)'
    # deep41 A-P1-4: plink/pscp/psftp -pw value, short
    # names auth/pin/otp/mfa/totp assignment + JSON
    $t = Rx-Replace $t '(?i)(\b(?:plink|pscp|psftp)\b[^\r\n]*?\s-pw(?:[:=]|\s+))(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\s-pw(?:[:=]|\s+))(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:auth|pin|otp|mfa|totp|hash|seed|mnemonic|laps|community)\s*[:=：＝]\s*)(?:"[^"]*"|''[^'']*''|[^\r\n;,]+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)("(?:auth|pin|otp|mfa|totp)"\s*:\s*")(?:\\.|[^"\\])*(")' '$1(已脱敏)$2'
    $t = Rx-Replace $t "(?i)('(?:auth|pin|otp|mfa|totp)'\s*:\s*')[^']*(')" '$1(已脱敏)$2'
    if ($t -match '<!--') {
        $t = Rx-Replace $t '(?is)(<!--)(.*?)(-->)' '$1(已脱敏)$3'
    }
    # deep39 A-P1-4: bare sensitive name + space value
    # (diagnostic words after the name are not values)
    # deep46 A-P1-6: Chinese copula assignment
    $t = Rx-Replace $t '(?i)((?:密码|口令|密钥|令牌|password|passwd|pwd)\s*(?:为|是)\s*).*$' '$1(已脱敏)'
    # deep46 A-P1-6: Oracle user/pass@db carriers
    $t = Rx-Replace $t '(?i)(\b(?:sqlplus|impdp|expdp|sqlldr)\b[^\r\n]*?\s\S+?/)(?:"[^"]*"|[^\s@]+)(@)' '$1(已脱敏)$2'
    $t = Rx-Replace $t '(?i)(\brman\b[^\r\n]*?\btarget\s+\S+?/)(?:"[^"]*"|[^\s@]+)(@)' '$1(已脱敏)$2'
    # deep46 A-P1-6: Clixml/XML Name-attribute sensitive
    # element text (<S N="Password">DPAPI...</S>)
    $t = [regex]::Replace($t, "(?is)(<[^>]*\bN\s*=\s*`"(?:[\w.-]+:)?$excl$np`"[^>]*>)(?:<!\[CDATA\[.*?\]\]>|(?:(?!</).)*?)(</[\w.-]+>)", '$1(已脱敏)$2')
    # deep47 A-P1-6: positional/abbreviated-switch
    # credential carriers (command-directed; generic
    # /p untouched for forfiles/findstr paths)
    $t = Rx-Replace $t '(?i)(\brasdial\b\s+\S+\s+\S+\s+)(?![/\-])(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:ldifde|csvde)\b[^\r\n]*?\s-b\s+\S+\s+\S+\s+)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bnetdom\b[^\r\n]*?\s/(?:pd|po)(?:[:=]|\s+))(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:signtool|pvk2pfx|makecert)\b[^\r\n]*?\s/(?:p|po)(?:[:=]|\s+))(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bredis-cli\b[^\r\n]*?\s-a\s+)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bredis-cli\b[^\r\n]*?\s-a)(?=[^\s\-])(?:"[^"]*"|\S+)' '$1(已脱敏)'
    # deep50 B-P1-6: positional password carriers
    $t = Rx-Replace $t '(?i)(\bansible-vault\s+encrypt_string\b(?:\s+--(?:name|vault-id|vault-password-file|encrypt-vault-id|stdin-name)(?:=\S+|\s+\S+)|\s+--show-input)*\s+)(?!--)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bhtpasswd\b[^\r\n]*?\s-[A-Za-z]*b[A-Za-z]*\s+\S+\s+)(?:"[^"]*"|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:echo|printf)\b)[^\r\n|]*?(\|\s*(?:sudo\s+)?(?:passwd\s+--stdin|chpasswd)\b)' '$1 (已脱敏) $2'
    $t = Rx-Replace $t '(?i)(\b(?:sshpass|docker\s+login)\b[^\r\n]*?\s-p\s+).*$' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bopenssl\s+passwd\b(?:\s+-\S+)*\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bmkpasswd\b(?:\s+-(?:m|S|R)\s+\S+|\s+-\S+)*\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\b(?:useradd|usermod|adduser)\b[^\r\n]*?\s(?:-p|--password)(?:=|\s+))(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bchpasswd\b[^\r\n]*?<<<\s*[''"]?[A-Za-z_][A-Za-z0-9_-]*:)[^''"\s]+' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\becho\s+[''"]?[A-Za-z_][A-Za-z0-9_-]*:)(?!//)[^\s''"]+(\s*>>?)' '$1(已脱敏)$2'
    $t = Rx-Replace $t '(https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/)[A-Za-z0-9]+' '$1(已脱敏)'
    $t = Rx-Replace $t '(https://(?:discord\.com|discordapp\.com)/api/webhooks/\d+/)[A-Za-z0-9_\-]+' '$1(已脱敏)'
    # deep45 A-2/B-P2-10: bare token shapes anywhere
    $t = Rx-Replace $t '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b' '(已脱敏JWT)'
    $t = Rx-Replace $t '\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AGE-SECRET-KEY-[A-Z0-9]{20,})\b' '(已脱敏令牌)'
    # deep47 A-P2-8: GitLab/Google OAuth/API bare tokens
    $t = Rx-Replace $t '(?:glpat-[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-]{10,}|AIza[A-Za-z0-9_\-]{20,})' '(已脱敏令牌)'
    # deep48 A-P1-7: Stripe/SendGrid/npm/PyPI/Docker
    # bare token prefixes with length floors
    $t = Rx-Replace $t '(?:[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_\-]{20,}|dckr_pat_[A-Za-z0-9_\-]{16,})' '(已脱敏令牌)'
    # deep48 A-P2: DPAPI base64 blob prefix
    $t = Rx-Replace $t 'AQAAANCMnd8[A-Za-z0-9+/=]{16,}' '(已脱敏DPAPI)'
    # deep49 A-P2-9: ASIA session id, Slack xapp,
    # Telegram bot, .pgpass last field, fragment token
    $t = Rx-Replace $t '\b(?:ASIA[0-9A-Z]{16}|xapp-[A-Za-z0-9-]{10,})\b' '(已脱敏令牌)'
    $t = Rx-Replace $t '\b\d{8,10}:[A-Za-z0-9_-]{35}\b' '(已脱敏令牌)'
    $t = Rx-Replace $t '(?m)^([^:\s]+:\d+:[^:\s]+:[^:\s]+:)(\S+)$' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)([#;](?:access_token|id_token|refresh_token|jsessionid)=)[^&;\s"'']+' '$1(已脱敏)'
    # deep46 B-P2-7: provenance hex placeholder round-trip
    $script:ProvHex = @()
    # deep47 A-P2-6: Thumbprint=<40hex> public id
    $t = [regex]::Replace($t, '(?i)(\bThumbprint\s*[:=]\s*"?)([0-9a-fA-F]{40})("?)', {
        param($m)
        $script:ProvHex += $m.Groups[2].Value
        return $m.Groups[1].Value + "PROVHEX$($script:ProvHex.Count - 1)PLACEHOLDER" + $m.Groups[3].Value
    })
    $t = [regex]::Replace($t, '(?i)("(?:source_commit|source_tree|full_build_input|sha256)"\s*:\s*")([0-9a-fA-F]{32,128})(")', {
        param($m)
        $script:ProvHex += $m.Groups[2].Value
        return $m.Groups[1].Value + "PROVHEX$($script:ProvHex.Count - 1)PLACEHOLDER" + $m.Groups[3].Value
    })
    $t = Rx-Replace $t '(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])' '(已脱敏32hex)'
    $t = Rx-Replace $t '(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])' '(已脱敏40hex)'
    $t = Rx-Replace $t '\$(?:1|5|6|y)\$[^:\s]+' '(已脱敏哈希)'
    $t = Rx-Replace $t '\$2[aby]\$[^:\s]+' '(已脱敏哈希)'
    $t = Rx-Replace $t '(?i)\b01000000d08c[0-9a-fA-F]{40,}\b' '(已脱敏DPAPI)'
    $t = Rx-Replace $t '(?<![0-9a-fA-F])[0-9a-fA-F]{96,}(?![0-9a-fA-F])' '(已脱敏长hex)'
    for ($pi = 0; $pi -lt $script:ProvHex.Count; $pi++) {
        $t = $t.Replace("PROVHEX${pi}PLACEHOLDER", $script:ProvHex[$pi])
    }
    $t = Rx-Replace $t '\$argon2(?:id|i|d)\$[^:\s]+' '(已脱敏哈希)'
    $t = Rx-Replace $t '\$7\$[^:\s]+' '(已脱敏哈希)'
    $t = Rx-Replace $t '\$(?:apr1|sha1)\$[^:\s]+' '(已脱敏哈希)'
    $t = Rx-Replace $t '(?m)^([A-Za-z_][A-Za-z0-9_-]*:)[./0-9A-Za-z]{13}(?=:)' '$1(已脱敏哈希)'
    $t = Rx-Replace $t '(?i)(\bopenssl\s+enc\b[^\r\n]*?\s-k\s+)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t '(?i)(\bvault\s+login\s+)(?!-)(?:"[^"]*"|''[^'']*''|\S+)' '$1(已脱敏)'
    $t = Rx-Replace $t "(?i)(\b$excl$np[ \t]+)(?!(?:policy|settings|guard|providers?|must|never|expires|age|length|history|complexity|required|validation|authentication|is|for|the|and|of|to|in|on|not|no|yes|true|false|enabled|disabled|value|values|path|valid|invalid|signed|unsigned|name|names|type|status|size|count|exists|missing|found)\b)(?:`"[^`"]*`"|'[^']*'|[^\s;,]+)" '$1(已脱敏)'
    $t = [regex]::Replace($t, 'PORTPLACEHOLDER(\d+)END', '$1')
    $t = $t.Replace('RegistryREGKEYLABEL', 'Registry key')
    return $t
}
function Reset-RedactState {
    # deep44 A-12: per-file reset of multi-line state
    $script:RedactPem = $false
    $script:RedactYamlIndent = $null
    $script:RedactPending = $false
    $script:RedactPendingIndent = 0
    $script:RedactQuotePending = $false
    $script:RedactTomlTriple = $false
    $script:RedactXmlTag = $null
}
function Safe-ErrMsg($msg) {
    # deep40 A-P1-1: caller-side re-redaction of any
    # exception text bound for summary/console
    Reset-RedactState
    $m = Redact-CredentialText ([string]$msg)
    Reset-RedactState
    if ($m.Length -gt 300) { $m = $m.Substring(0, 300) + "...(截断)" }
    return $m
}
function Redact-SensitiveXmlText($text) {
    # deep33 A1 + deep37 A-P1-4/A-P2：敏感名统一口径
    # （前后缀包裹/passphrase/credential/accesskey/
    # connectionstring），属性/元素文本/Name-Data/CDATA/
    # 嵌套子标签形态统一脱敏；残留校验扩全部敏感词，
    # 任一未识别形态 fail-closed（抛错，调用方删文件）。
    # 密码策略元素名（MinimumPasswordAge 等）不脱敏、
    # 不触发残留（CIS 诊断面）。
    $orig = [string]$text
    $t = $orig
    # deep40 A-P1-7: XML comments may carry credentials;
    # redact comment bodies before pattern work
    # deep42 A-P1-1: comment hit sets Found (callers wrote
    # back only when Found; comment-only credential leaked)
    $found = $false
    if ($t -match '(?is)<!--.+?-->') { $found = $true }
    $t = Rx-Replace $t '(?is)(<!--)(.*?)(-->)' '$1(已脱敏)$3'
    $np = $script:SensitiveNamePat
    $excl = $script:SensitiveExclLookahead  # deep38 P1-2 共用排除表
    # deep38 P1-1：Name/Type/Data 支持命名空间前缀
    # （<q1:Name>SeCreateTokenPrivilege</q1:Name> 等
    # gpresult 形态）；deep38 P0-1：属性值内嵌赋值
    # Data="token=..." / href="...?key=..." 同脱敏
    $ns = '(?:[\w.-]+:)?'
    $patterns = @(
        "(?i)(<[^>]*\bName\s*=\s*[`"']$excl$np[`"'][^>]*\b(?:Data|Value)\s*=\s*[`"'])[^`"']*([`"'])",
        "(?i)(<[^>]*\b(?:Data|Value)\s*=\s*[`"'])[^`"']*([`"'][^>]*\bName\s*=\s*[`"']$excl$np[`"'])",
        "(?is)(<${ns}Name>\s*$excl$np\s*</${ns}Name>\s*(?:<${ns}Type>.*?</${ns}Type>\s*)?<${ns}Data[^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</${ns}Data>)",
        "(?i)((?:[\w.-]+:)?$excl$np\s*=\s*`")[^`"]*(`")",
        "(?i)((?:[\w.-]+:)?$excl$np\s*=\s*')[^']*(')",
        "(?is)(?<open><((?:[\w.-]+:)?$excl$np)(?:\s[^>]*)?>\s*<!\[CDATA\[).*?(?<close>\]\]>\s*</\2>)",
        "(?is)(?<open><((?:[\w.-]+:)?$excl$np)(?:\s[^>]*)?>)(?:(?!</\2>).)*?(?<close></\2>)",
        "(?i)(\b(?:key|auth|sig|signature|$excl$np)\s*=\s*)(?![`"'])[^\s`" '<>&;]+()",
        # deep39 A-P1-3: sensitive element value attribute
        "(?i)(<${ns}$excl$np\b[^>]*\bvalue\s*=\s*`")[^`"]*(`")",
        "(?i)(<${ns}$excl$np\b[^>]*\bvalue\s*=\s*')[^']*(')",
        # deep39 A-P1-3: add key/value pair (both orders)
        "(?i)(<[^>]*\bkey\s*=\s*[`"']$excl$np[`"'][^>]*\bvalue\s*=\s*[`"'])[^`"']*([`"'])",
        "(?i)(<[^>]*\bvalue\s*=\s*[`"'])[^`"']*([`"'][^>]*\bkey\s*=\s*[`"']$excl$np[`"'])",
        # deep39 A-P1-3: name/value sibling elements
        "(?is)(<${ns}Name>\s*$excl$np\s*</${ns}Name>\s*<${ns}Value[^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</${ns}Value>)",
        "(?is)(<${ns}Value[^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</${ns}Value>\s*<${ns}Name>\s*$excl$np\s*</${ns}Name>)",
        # deep39 A-P1-3: element whose name/key attr is sensitive, text
        "(?is)(<([\w.-]+)(?:\s[^>]*)?\bname\s*=\s*[`"']$excl$np[`"'][^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</\2>)",
        "(?is)(<([\w.-]+)(?:\s[^>]*)?\bkey\s*=\s*[`"']$excl$np[`"'][^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</\2>)"
    )
    foreach ($pat in $patterns) {
        if ($t -match $pat) { $found = $true }
        if ($pat -match '\?\<open\>') {
            $t = Rx-Replace $t $pat '${open}(已脱敏)${close}'
        } else {
            $t = Rx-Replace $t $pat '$1(已脱敏)$2'
        }
    }
    # 残留校验：识别形态的值必须已是脱敏标记
    $checks = @(
        "(?i)<[^>]*\bName\s*=\s*[`"']$excl$np[`"'][^>]*\b(?:Data|Value)\s*=\s*[`"']([^`"']*)[`"']",
        "(?i)<[^>]*\b(?:Data|Value)\s*=\s*[`"']([^`"']*)[`"'][^>]*\bName\s*=\s*[`"']$excl$np[`"']",
        "(?is)<${ns}Name>\s*$excl$np\s*</${ns}Name>\s*(?:<${ns}Type>.*?</${ns}Type>\s*)?<${ns}Data[^>]*>([^<]*)</${ns}Data>",
        "(?i)(?:[\w.-]+:)?$excl$np\s*=\s*[`"']([^`"']*)[`"']",
        "(?i)<${ns}$excl$np\b[^>]*\bvalue\s*=\s*[`"']([^`"']*)[`"']",
        "(?i)<[^>]*\bkey\s*=\s*[`"']$excl$np[`"'][^>]*\bvalue\s*=\s*[`"']([^`"']*)[`"']",
        "(?is)<${ns}Name>\s*$excl$np\s*</${ns}Name>\s*<${ns}Value[^>]*>([^<]*)</${ns}Value>"
    )
    foreach ($pat in $checks) {
        $chkRx = New-Object System.Text.RegularExpressions.Regex($pat, [System.Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromSeconds(2))
        foreach ($m in $chkRx.Matches($t)) {
            if ($m.Groups[1].Value -ne "(已脱敏)") {
                throw "敏感值脱敏后仍有残留，拒绝入包"
            }
        }
    }
    # 未识别形态残留（deep38 P0-1/P1-1 重构）：先查属性
    # 值再剥标签——Data="token=..." 类内嵌赋值不得随标签
    # 一起被剥掉漏检；Name/DisplayName/PolicyName 元素
    # 文本与 Name/DisplayName 属性是标识/策略名不是值
    # （Allow Credential Guard、Password must meet
    # complexity requirements、Se*Privilege），剥除后
    # 不整份拒绝；其余文本/属性值仍出现敏感词即拒绝。
    $residual = $t
    foreach ($pat in $patterns) {
        $residual = Rx-Replace $residual $pat ''
    }
    # deep39 A-P1-5: gpresult audit subcategory/category names
    $residual = Rx-Replace $residual "(?is)<${ns}(?:SubcategoryName|CategoryName)(?:\s[^>]*)?>.*?</${ns}(?:SubcategoryName|CategoryName)>" ' '
    $residual = $residual -replace '(?i)\b(?:Audit\s+)?(?:Credential Validation|Kerberos Authentication Service|Kerberos Service Ticket Operations|Other Account Logon Events|Special Logon|Token Right Adjusted Events|Sensitive Privilege Use|Non Sensitive Privilege Use|Other Privilege Use Events)\b', ' '
    $residual = $residual -replace "(?is)<${ns}(?:Name|DisplayName|PolicyName|SubcategoryName|CategoryName)(?:\s[^>]*)?>.*?</${ns}(?:Name|DisplayName|PolicyName|SubcategoryName|CategoryName)>", ' '
    $residual = $residual -replace '(?i)\bSe\w*Privilege\b', ' '
    $residual = $residual -replace '(?i)Allow Credential Guard|Password must meet complexity requirements|(?:minimum|maximum|min|max) password (?:age|length)|enforce password history|store passwords using reversible encryption|password (?:policy|settings)|credential guard', ' '
    $residual = $residual -replace "(?i)$($script:SensitiveExclCore)", ' '
    # 属性值保留：标签替换为其引号内值（Name/DisplayName
    # 属性值先删，属标识），再剥其余标签
    $residual = [regex]::Replace($residual, '(?i)\b(?:Name|DisplayName|PolicyName)\s*=\s*"[^"]*"', ' ')
    $residual = [regex]::Replace($residual, "(?i)\b(?:Name|DisplayName|PolicyName|SubcategoryName|CategoryName)\s*=\s*'[^']*'", ' ')
    $tagRx = New-Object System.Text.RegularExpressions.Regex('<[^>]*>', [System.Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromSeconds(2))
    $residual = $tagRx.Replace($residual, {
        param($m)
        $vals = @([regex]::Matches($m.Value, '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
        $vals += @([regex]::Matches($m.Value, "'([^']*)'") | ForEach-Object { $_.Groups[1].Value })
        return ' ' + ($vals -join ' ') + ' '
    })
    if ($residual -match "(?i)$($script:SensitiveCore)" -or
        $residual -match "(?i)\b$($script:BareSensitiveAlt)\s*[:=]\s*\S") {
        throw "敏感词存在未识别形态残留，拒绝入包"
    }
    return [PSCustomObject]@{ Text = $t; Found = $found }
}
function Redact-SeceditInfText($text) {
    # deep37 A-P1-3：secedit INF 敏感名整行 RHS 全脱敏
    # （含逗号后引号串，如 Name = "a","secret" 整行 RHS
    # 换标记）；密码策略参数行保留（CIS 诊断面）；
    # 脱敏后残留校验，任一敏感行 RHS 非标记即抛错。
    $outLines = @()
    foreach ($il in ([string]$text -split "`r?`n")) {
        $eq = $il.IndexOf("=")
        if ($eq -gt 0) {
            $lhs = $il.Substring(0, $eq).Trim()
            $leaf = ($lhs -split '[\\/]')[-1].Trim().Trim('"')
            if ((Test-SensitiveName $leaf) -or
                (Test-SensitiveName $lhs)) {
                $outLines += "$lhs = (已脱敏)"
                continue
            }
        }
        $outLines += (Redact-CredentialText $il)
    }
    foreach ($ol in $outLines) {
        $eq = $ol.IndexOf("=")
        if ($eq -gt 0) {
            $lhs = $ol.Substring(0, $eq).Trim()
            $rhs = $ol.Substring($eq + 1).Trim()
            $leaf = ($lhs -split '[\\/]')[-1].Trim().Trim('"')
            if (((Test-SensitiveName $leaf) -or
                 (Test-SensitiveName $lhs)) -and
                $rhs -ne "(已脱敏)") {
                throw "secedit INF 敏感行脱敏后仍有残留，拒绝入包"
            }
            # deep38 P0-1：残留不只查敏感 LHS——RHS 内嵌
            # token=.../password is ...//password <值>/
            # ?key=... 未脱敏同样拒绝入包
            $rhsCheck = $rhs -replace '\(已脱敏\)', ''
            $rhsCheck = $rhsCheck -replace "(?i)$($script:SensitiveExclCore)", ' '
            if ($rhsCheck -match "(?i)(?:$($script:SensitiveCore)|$($script:BareSensitiveAlt)|auth)\s*[:=]\s*\S" -or
                $rhsCheck -match '(?i)\b(?:password|passwd|pwd)\s+is\s+\S' -or
                $rhsCheck -match '(?i)/(?:password|passwd|pwd)\s+\S') {
                throw "secedit INF RHS 内嵌凭据形态脱敏后仍有残留，拒绝入包"
            }
        }
    }
    return ($outLines -join "`r`n")
}
function Strip-InlineComment($val) {
    if ($val -match '^\s*[#;]') { return "" }
    # deep33 A-P2-4：引号内 #/; 不剥（与工具口径对齐），
    # 只剥引号外 空格+#/; 行内注释。
    $inS = $false; $inD = $false
    for ($i = 1; $i -lt $val.Length; $i++) {
        $ch = $val[$i]
        # deep48 A-P2: apostrophe grammar - single
        # quote opens only after comma/space/start,
        # closes only before comma/space/end
        # (O'Brien does not open a quote)
        if ($ch -eq "'" -and -not $inD) {
            if ($inS) {
                if ($i + 1 -ge $val.Length -or
                    $val[$i + 1] -match '[,\s#;]') { $inS = $false }
            } elseif ($val[$i - 1] -match '[,\s=]') {
                $inS = $true
            }
            continue
        }
        if ($ch -eq '"' -and -not $inS) { $inD = -not $inD; continue }
        if (-not $inS -and -not $inD -and
            ($ch -eq '#' -or $ch -eq ';') -and
            $val[$i - 1] -match '\s') {
            return $val.Substring(0, $i).Trim()
        }
    }
    return $val
}
function Split-ScenarioList($val) {
    # deep43 A-P2-14: quoted item keeps commas/spaces
    # ("Smith, John", alice = two declarations)
    $items = @()
    $rest = "$val"
    while ($rest.Trim() -ne "") {
        $rest = $rest.TrimStart()
        if ($rest.StartsWith('"') -or $rest.StartsWith("'")) {
            $q = $rest[0]
            # deep44 A-11: closing quote must be followed
            # by comma/space/end (O'Brien apostrophe kept)
            $end = -1
            for ($qi = 1; $qi -lt $rest.Length; $qi++) {
                if ($rest[$qi] -eq $q -and
                    ($q -eq '"' -or
                     $qi + 1 -ge $rest.Length -or
                     $rest[$qi + 1] -match '[,\s]')) { $end = $qi; break }
            }
            if ($end -lt 0) { $items += $rest.Substring(1); break }
            $items += $rest.Substring(1, $end - 1)
            $rest = $rest.Substring($end + 1)
            $comma = $rest.IndexOf(",")
            if ($comma -lt 0) { break }
            $rest = $rest.Substring($comma + 1)
        } else {
            $comma = $rest.IndexOf(",")
            if ($comma -lt 0) { $items += $rest.Trim(); break }
            $items += $rest.Substring(0, $comma).Trim()
            $rest = $rest.Substring($comma + 1)
        }
    }
    return @($items | Where-Object { $_ -ne "" })
}
function Read-ScenarioText($path) {
    # deep33 A-P2-4：BOM/UTF-8 严格判定，失败回落系统
    # ANSI/GBK 并明示，避免中文名被 UTF8 替换字符吞掉。
    $bytes = [System.IO.File]::ReadAllBytes($path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and
        $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        return [PSCustomObject]@{
            Text = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
            Note = "UTF-8 BOM" }
    }
    # deep45 A-P2 B-2: UTF-32LE BOM (FF FE 00 00) must be
    # tested before UTF-16LE (FF FE) or it is unreachable
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0xFF -and
        $bytes[1] -eq 0xFE -and $bytes[2] -eq 0 -and $bytes[3] -eq 0) {
        return [PSCustomObject]@{
            Text = [System.Text.Encoding]::UTF32.GetString($bytes, 4, $bytes.Length - 4)
            Note = "UTF-32LE BOM（工具要求 UTF-8，请另存）" }
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        return [PSCustomObject]@{
            Text = [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
            Note = "UTF-16LE BOM" }
    }
    # deep43 A-P2-14: UTF-16BE BOM (FE FF) decoded as BE,
    # not ANSI garbage (tool itself rejects UTF-16 and
    # asks for UTF-8; diff still reads the declaration)
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        return [PSCustomObject]@{
            Text = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
            Note = "UTF-16BE BOM（工具要求 UTF-8，请另存）" }
    }
    # deep44 A-11: UTF-32BE BOM (LE handled above)
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0 -and
        $bytes[1] -eq 0 -and $bytes[2] -eq 0xFE -and $bytes[3] -eq 0xFF) {
        $be32 = New-Object System.Text.UTF32Encoding($true, $false)
        return [PSCustomObject]@{
            Text = $be32.GetString($bytes, 4, $bytes.Length - 4)
            Note = "UTF-32BE BOM（工具要求 UTF-8，请另存）" }
    }
    # deep44 A-11: no-BOM UTF-16 heuristic (NUL pattern)
    if ($bytes.Length -ge 8) {
        $nulOdd = 0; $nulEven = 0; $pairs = [math]::Min(512, [int]($bytes.Length / 2))
        for ($bi = 0; $bi -lt $pairs; $bi++) {
            if ($bytes[2 * $bi] -eq 0) { $nulEven++ }
            if ($bytes[2 * $bi + 1] -eq 0) { $nulOdd++ }
        }
        if ($nulOdd -gt $pairs * 0.3 -and $nulEven -eq 0) {
            return [PSCustomObject]@{
                Text = [System.Text.Encoding]::Unicode.GetString($bytes)
                Note = "UTF-16LE 无 BOM（NUL 启发式，工具要求 UTF-8，请另存）" }
        }
        if ($nulEven -gt $pairs * 0.3 -and $nulOdd -eq 0) {
            return [PSCustomObject]@{
                Text = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes)
                Note = "UTF-16BE 无 BOM（NUL 启发式，工具要求 UTF-8，请另存）" }
        }
    }
    try {
        $strict = New-Object System.Text.UTF8Encoding($false, $true)
        return [PSCustomObject]@{ Text = $strict.GetString($bytes); Note = "UTF-8" }
    } catch {
        return [PSCustomObject]@{
            Text = [System.Text.Encoding]::Default.GetString($bytes)
            Note = "COLLECT-ERROR: scenario 非 UTF-8，已按系统 ANSI/GBK 回落读取，请核对中文名" }
    }
}
function Test-NotFoundError($errRec) {
    # deep39 A-P2: prefer FullyQualifiedErrorId, localized
    # message fallback incl. 未找到/不存在
    if (-not $errRec) { return $false }
    if ($errRec.FullyQualifiedErrorId -match 'NotFound|NoServiceFound|ServiceNotFound|GroupNotFound|ObjectNotFound|ItemNotFound|NoMatching|CannotFind') { return $true }
    return ($errRec.Exception.Message -match 'Cannot find|找不到|未找到|不存在|does not exist|was not found|not found|NoServiceFound')
}
function Get-MemberProtectionNote($sid) {
    # deep43 A-P2-13: well-known / service SIDs in a
    # baseline diff are marked do-not-remove; removing
    # SYSTEM/service/builtin identities breaks services.
    if (-not $sid) { return "" }
    $s = "$sid"
    if ($s -in @("S-1-5-18","S-1-5-19","S-1-5-20","S-1-5-6","S-1-5-7","S-1-5-11","S-1-1-0","S-1-5-32-544","S-1-5-32-545","S-1-5-32-546")) {
        return " [well-known SID，勿摘除]"
    }
    if ($s -like "S-1-5-80-*") { return " [NT SERVICE 服务 SID，勿摘除]" }
    if ($s -like "S-1-5-32-*") { return " [内置组 SID，勿自动摘除]" }
    return ""
}
function Svc-Probe($svcName) {
    # deep30 B-P1-6：单服务探针区分不存在/无权限，整项不为空
    $svcErr = @()
    $svc = Get-Service -Name $svcName -ErrorVariable +svcErr -ErrorAction SilentlyContinue
    if ($svc) { $svc | Format-List Name, DisplayName, Status, StartType }
    elseif ($svcErr.Count -gt 0 -and (Test-NotFoundError $svcErr[0])) {
        "服务不存在: $svcName"
    } elseif ($svcErr.Count -gt 0) {
        "COLLECT-ERROR: 服务 $svcName 查询失败（可能无权限）: $($svcErr[0].Exception.Message)"
    } else { "服务不存在: $svcName" }
}
function Service-Exists($svcName) {
    # deep33 A-P2-5：区分服务不存在/无权限未知，调用方对
    # 未知计 COLLECT-ERROR，不把 ACL 拒绝当服务缺席。
    $svcErr = @()
    $svc = Get-Service -Name $svcName -ErrorVariable +svcErr -ErrorAction SilentlyContinue
    if ($svc) { return $true }
    if ($svcErr.Count -gt 0 -and
        (Test-NotFoundError $svcErr[0])) {
        return $false
    }
    if ($svcErr.Count -gt 0) { return $null }
    return $false
}
function Reg-Tree($rootPath) {
    "=== 注册表树 $rootPath ==="
    if (-not (Test-Path $rootPath)) {
        # deep30 B-P2：根键 ACL 拒绝≠不存在
        $tpErr = @()
        $null = Test-Path $rootPath -ErrorVariable +tpErr -ErrorAction SilentlyContinue
        if ($tpErr.Count -gt 0) {
            "COLLECT-ERROR: 注册表树根键 $rootPath 存在性无法确认（ACL/权限）: $($tpErr[0].Exception.Message)"
        } else { "注册表键不存在: $rootPath" }
        return
    }
    $rootNorm = $rootPath -replace '^HKLM:\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU:\\', 'HKEY_CURRENT_USER\'
    # deep33 A5：流式输出每个键（旧口径先全枚举+分段计数，
    # 超时 partial 只有标题）；分段计数与截断明示在末尾补。
    $script:RegTreeCount = 0
    $script:RegTreeSeg = @{}
    $script:RegTreeErr = @()
    $emitKey = {
        param($k)
        $script:RegTreeCount++
        $rel = $k.Substring($rootNorm.Length).TrimStart("\")
        if ($rel) {
            $seg = ($rel -split "\\")[0]
            $script:RegTreeSeg[$seg] = 1 + [int]$script:RegTreeSeg[$seg]
        }
        "--- $k ---"
        try {
            $props = Get-ItemProperty -Path "Registry::$k" -ErrorAction Stop
            $item = $null
            try { $item = Get-Item -Path "Registry::$k" -ErrorAction Stop } catch {}
            $valueCount = 0
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }
                $valueCount++
                $v = $prop.Value
                if (((Test-RegPathSensitive $k) -or (Test-SensitiveName $prop.Name)) -and "$v" -ne "") {
                    $v = "(已设置，已脱敏不入包)"
                } elseif ($v -is [byte[]]) {
                    $v = Format-RegBinary $v
                } elseif ($v -is [array]) {
                    $v = $v -join " | "
                }
                $kind = ""
                if ($item) { try { $kind = " [$($item.GetValueKind($prop.Name))]" } catch { $kind = " [类型未知]" } }
                "  $($prop.Name)$kind = $v"
            }
            if ($valueCount -eq 0) { "  (键存在但无值)" }
        } catch { "COLLECT-ERROR: Reg-Tree 键读取失败: $($_.Exception.Message)" }
    }
    & $emitKey $rootNorm
    # deep44 A-13: probe one extra key so exactly 6000
    # total is not reported as truncated
    $treeKids = @(Get-ChildItem -Path $rootPath -Recurse -ErrorVariable +script:RegTreeErr -ErrorAction SilentlyContinue |
        Select-Object -First 6000)
    $script:RegTreeTruncated = ($treeKids.Count -gt 5999)
    $treeKids | Select-Object -First 5999 | ForEach-Object {
            & $emitKey ($_.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', '')
        }
    if ($script:RegTreeErr.Count -gt 0) {
        "COLLECT-ERROR: 注册表树枚举 $($script:RegTreeErr.Count) 个子键不可读（清单不完整）"
    }
    "--- 一级子键分段计数（流式枚举后汇总） ---"
    foreach ($seg in ($script:RegTreeSeg.Keys | Sort-Object)) {
        "  ${seg}: 子键 $($script:RegTreeSeg[$seg]) 个"
    }
    if ($script:RegTreeTruncated) {
        "COLLECT-ERROR: 注册表树已达上限 6000 个键，可能截断（清单不完整，退出码 6）"
    }
}

function Get-LocalGroupMembersSafe($sid, $groupName) {
    # deep38 P1-3：Get-LocalGroupMember 遇孤儿 SID 整组
    # 失败时回落 ADSI / net localgroup（按 SID 解析组名），
    # 列可解析成员 + 孤儿 SID，不整组盲。回落说明写
    # $script:LastGroupFallbackNote 供调用方明示。
    $script:LastGroupFallbackNote = ""
    try {
        if ($sid) { return @(Get-LocalGroupMember -SID $sid -ErrorAction Stop) }
        return @(Get-LocalGroupMember -Group $groupName -ErrorAction Stop)
    } catch {
        $origErr = $_.Exception.Message
        $name = $groupName
        if (-not $name -and $sid) {
            try { $name = (Get-LocalGroup -SID $sid -ErrorAction Stop).Name } catch {}
            if (-not $name) {
                try {
                    $nt = ([Security.Principal.SecurityIdentifier]$sid).Translate(
                        [Security.Principal.NTAccount]).Value
                    $name = ($nt -split "\\")[-1]
                } catch {}
            }
        }
        if (-not $name) { throw "Get-LocalGroupMember 失败且组名无法解析（SID=$sid）: $origErr" }
        $members = @()
        $adsiErr = ""
        try {
            $grp = [ADSI]("WinNT://./$name,group")
            foreach ($m in @($grp.PSBase.Invoke("Members"))) {
                $mName = ""; $mClass = ""; $mSid = ""
                try { $mName = [string]$m.GetType().InvokeMember("Name", "GetProperty", $null, $m, $null) } catch {}
                try { $mClass = [string]$m.GetType().InvokeMember("Class", "GetProperty", $null, $m, $null) } catch {}
                try {
                    $sidBytes = $m.GetType().InvokeMember("objectSid", "GetProperty", $null, $m, $null)
                    if ($sidBytes) {
                        $mSid = (New-Object Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
                    }
                } catch {}
                if (-not $mSid -and $mName -match '^(?:\*?)(S-1-[0-9-]+)$') { $mSid = $Matches[1] }
                if ($mName) {
                    $members += [PSCustomObject]@{
                        Name = $mName; ObjectClass = $mClass
                        SID = [PSCustomObject]@{ Value = $mSid }
                        PrincipalSource = "ADSI-fallback"
                    }
                }
            }
        } catch { $adsiErr = $_.Exception.Message }
        if ($members.Count -eq 0) {
            # ADSI 无结果再回落 net localgroup 解析成员段
            try {
                $netOut = @(net localgroup $name 2>&1 | ForEach-Object { [string]$_ })
                $inMembers = $false
                foreach ($nl in $netOut) {
                    if ($nl -match '^-{3,}') { $inMembers = $true; continue }
                    if (-not $inMembers) { continue }
                    $t = $nl.Trim()
                    if (-not $t) { continue }
                    if ($t -match '^(?:The command completed|命令成功完成)') { break }
                    $mSid = ""
                    if ($t -match '^(?:\*?)(S-1-[0-9-]+)$') { $mSid = $Matches[1] }
                    $members += [PSCustomObject]@{
                        Name = $t; ObjectClass = "Unknown"
                        SID = [PSCustomObject]@{ Value = $mSid }
                        PrincipalSource = "net-localgroup-fallback"
                    }
                }
            } catch {}
        }
        if ($members.Count -gt 0) {
            $script:LastGroupFallbackNote = "COLLECT-ERROR: Get-LocalGroupMember 组 $name 失败（$origErr），已回落 ADSI/net localgroup 列 $($members.Count) 个成员（含孤儿 SID），ObjectClass/SID 可能不完整"
            return $members
        }
        throw "Get-LocalGroupMember 组 $name 失败且 ADSI/net localgroup 回落无成员: $origErr $adsiErr"
    }
}
function Split-ScanErrors($errs) {
    # deep38 P1-4：受保护系统目录访问拒绝记 INFO 计数
    # 不升 exit 6；Users/场景目录或未知路径拒绝才
    # COLLECT-ERROR。返回 Info/Error 计数与样本。
    $info = 0; $err = 0; $samples = @()
    foreach ($e in @($errs)) {
        $pathText = ""
        try { $pathText = [string]$e.TargetObject } catch {}
        if (-not $pathText) { try { $pathText = $e.Exception.Message } catch { $pathText = [string]$e } }
        $isProtected = $pathText -match '(?i)\\Windows(\\|$)|\\Program Files( \(x86\))?(\\|$)|\\System Volume Information(\\|$)|\\\$Recycle\.Bin(\\|$)|\\Recovery(\\|$)|\\ProgramData\\(?:Microsoft|Package Cache|USOPrivate|USOShared|Windows Defender|Windows|System|Intel|Dell|HP|Lenovo)(\\|$)|\\Config\.Msi(\\|$)'
        $isUsers = $pathText -match '(?i)\\Users(\\|$)'
        if ($isProtected -and -not $isUsers) { $info++ }
        else {
            $err++
            if ($samples.Count -lt 5) { $samples += $pathText }
        }
    }
    return [PSCustomObject]@{ Info = $info; Error = $err; Samples = $samples }
}
'@
Invoke-Expression $script:HelpersText

# deep19 P1-7：单项超时 120s（job 隔离，超时停 job、保留部分
# 输出、记录超时并继续）；进度心跳（开始/完成+耗时）。
# Start-Job 不可用时回落直跑（无超时，明示）。
$script:CaptureTimeoutSec = 120
# deep32：进度计数 [x/总数] + 累计用时。总数按本脚本内
# 顶层 Capture 调用行数自数（增删 Capture 自动跟随），
# 数不到时回落当前已知项数 50。
$script:CaptureSeq = 0
$script:CaptureTotal = 53
$script:CaptureWorstSec = 0
try {
    $selfLines = @(Get-Content $MyInvocation.MyCommand.Path -Encoding UTF8 -ErrorAction Stop)
    $capLines = @($selfLines | Where-Object { $_ -match '^Capture\s+"' })
    if ($capLines.Count -gt 0) { $script:CaptureTotal = $capLines.Count }
    $longLines = @($selfLines | Where-Object { $_ -match '^\}\s+300\s*$' })
    $script:CaptureWorstSec = $script:CaptureTotal * 120 + $longLines.Count * 180
} catch {}
function Cleanup-SensitiveTemp {
    # deep51 A-P2-5: unredacted temp lives in the
    # ACL-tightened report dir; cleanup scans it plus
    # legacy %TEMP% orphans from older runs
    try {
        foreach ($td in @($outDir, $env:TEMP)) {
            if (-not $td -or -not (Test-Path $td)) { continue }
            Get-ChildItem $td -Filter "ccs-*-$($script:CollectorRunId)-*.xml" -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^ccs-(gpo|gpresult)-' } |
                Remove-Item -Force -ErrorAction SilentlyContinue
            Get-ChildItem $td -Filter "ccs-secedit-$($script:CollectorRunId)-*.inf" -ErrorAction SilentlyContinue |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}
function Get-ResidualSensitiveTemp {
    # deep42 A-P2-6: timeout orphan (unkilled native child)
    # may write unredacted temp after the timeout cleanup;
    # rescan by run-id, retry delete, return remaining names
    Cleanup-SensitiveTemp
    $left = @()
    try {
        foreach ($td in @($outDir, $env:TEMP)) {
            if (-not $td -or -not (Test-Path $td)) { continue }
            $left += @(Get-ChildItem $td -Filter "ccs-*-$($script:CollectorRunId)-*.xml" -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^ccs-(gpo|gpresult)-' } |
                ForEach-Object { $_.Name })
            $left += @(Get-ChildItem $td -Filter "ccs-secedit-$($script:CollectorRunId)-*.inf" -ErrorAction SilentlyContinue |
                ForEach-Object { $_.Name })
        }
    } catch {}
    return $left
}
function Compress-ReportBundle($dest) {
    # deep51 A-P1-8: compress inside an ACL-tightened
    # staging dir (never inherited-ACL in script dir),
    # refuse pre-planted reparse destination, move out,
    # tighten; ACL failure deletes the zip instead of
    # leaving a wide-ACL bundle. Sensitive temp is
    # cleaned defensively before packing.
    # deep52 A-P0-1: unredacted sensitive temp in the
    # report dir must never enter the zip - refuse to
    # pack (exit 7 via caller) instead of warning only
    $resid = @(Get-ResidualSensitiveTemp | Where-Object {
        Test-Path (Join-Path $outDir $_) })
    if ($resid.Count -gt 0) {
        throw "报告目录仍有未脱敏临时残留（$($resid -join ', ')），拒绝打包，请手动删除报告目录下这些文件后重跑"
    }
    $stage = Join-Path $bundleDir (".ccs-stage-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
    try {
        if ($script:TokenSid) {
            $stageGrants = @("*$($script:TokenSid):(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
            foreach ($opSid in @($script:OperatorSids)) { if ($opSid) { $stageGrants += "*${opSid}:(OI)(CI)RX" } }
            $null = icacls $stage /inheritance:r /grant:r @stageGrants 2>&1
            if ($LASTEXITCODE -ne 0) { throw "staging ACL 收紧失败（icacls 退出码 $LASTEXITCODE），拒绝打包" }
        }
        $tmpZip = Join-Path $stage "bundle.zip"
        try {
            $packItems = @(Get-ChildItem $outDir -Force -ErrorAction Stop |
                Where-Object { $_.Name -notlike ".partial-*" } |
                ForEach-Object { $_.FullName })
            if ($packItems.Count -eq 0) { throw "报告目录无可打包文件" }
            Compress-Archive -Path $packItems -DestinationPath $tmpZip -Force -ErrorAction Stop
            $script:CompressFlattened = $true
        } catch {
            Write-Host "警告：Compress-Archive 失败（$(Safe-ErrMsg $_.Exception.Message)），重试一次排除 .partial-*.txt" -ForegroundColor Yellow
            $items = @(Get-ChildItem $outDir -Force -ErrorAction Stop |
                Where-Object { $_.Name -notlike ".partial-*" -and
                    $_.Name -notmatch '^ccs-(secedit|gpo|gpresult)-' } |
                ForEach-Object { $_.FullName })
            if ($items.Count -eq 0) { throw }
            Compress-Archive -Path $items -DestinationPath $tmpZip -Force -ErrorAction Stop
            $script:CompressFlattened = $true
            Write-Host "COLLECT-ERROR: 重试打包成功（已排除 .partial，zip 内为文件平铺结构，退出码 6）" -ForegroundColor Yellow
        }
        if (Test-Path $dest) {
            $destItem = Get-Item $dest -Force -ErrorAction Stop
            if ($destItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                Remove-Item $dest -Force -ErrorAction Stop
            }
        }
        # deep52 A-P0-1: verify zip entries carry no
        # sensitive temp names; hit = delete + throw
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            $za = [IO.Compression.ZipFile]::OpenRead($tmpZip)
            try {
                $badEntries = @($za.Entries | Where-Object {
                    $_.Name -match '^ccs-(secedit|gpo|gpresult)-' -or
                    $_.Name -like '.partial-*' })
            } finally { $za.Dispose() }
            if ($badEntries.Count -gt 0) {
                Remove-Item $tmpZip -Force -ErrorAction SilentlyContinue
                throw "zip 内含未脱敏临时文件（$($badEntries.Name -join ', ')），已删除 zip 拒绝交付"
            }
        } catch {
            if ($_.Exception.Message -match '未脱敏临时') { throw }
            # zip listing unavailable: pre-pack refusal
            # above is the primary gate
        }
        Move-Item $tmpZip $dest -Force -ErrorAction Stop
        if ($script:TokenSid) {
            $null = icacls $dest /inheritance:r /grant:r "*$($script:TokenSid):F" @script:ZipAclGrants 2>&1
            if ($LASTEXITCODE -ne 0) {
                Remove-Item $dest -Force -ErrorAction SilentlyContinue
                throw "zip ACL 收紧失败（icacls 退出码 $LASTEXITCODE），已删除宽 ACL zip，拒绝交付"
            }
        }
    } finally {
        Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
# deep38 P2：CIM 追踪降级/jobPid 取不到记录进 summary
$script:CaptureCimDegraded = $false
$script:CaptureJobPidMiss = @()
$script:CompressFlattened = $false
$script:CaptureClock = [System.Diagnostics.Stopwatch]::StartNew()
function Format-Elapsed($ts) {
    return "{0:00}:{1:00}" -f [math]::Floor($ts.TotalMinutes), $ts.Seconds
}
function Capture($name, $block, $timeoutSec = 0) {
    if (-not $timeoutSec) { $timeoutSec = $script:CaptureTimeoutSec }
    $path = Join-Path $outDir "$name.txt"
    $script:CaptureSeq++
    $capSeq = $script:CaptureSeq
    # deep36 A-P1: worst remaining = sum of remaining timeouts
    if ($null -eq $script:CaptureRemainingSec) {
        $script:CaptureRemainingSec = $script:CaptureWorstSec
    }
    $worstLeft = [math]::Max(0, $script:CaptureRemainingSec)
    Write-Host "[$capSeq/$($script:CaptureTotal)] 收集 $name ...（累计用时 $(Format-Elapsed $script:CaptureClock.Elapsed)，单项超时 ${timeoutSec}s，job 等待剩余上界 $(Format-Elapsed ([TimeSpan]::FromSeconds($worstLeft)))，不含 CIM 枚举/杀树/打包开销）"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $text = $null
    $timedOut = $false
    # deep28 B-P1-6：job 内逐行 Tee 落盘部分输出，超时保留
    # 已落盘部分（旧口径全量缓冲，超时整项丢失）。
    $partialFile = Join-Path $outDir ".partial-$name.txt"
    $job = $null
    $jobStarted = $false
    $jobPid = $null
    $jobCreated = $null
    # deep30 B-P0-1：Start-Job 前快照本进程子进程，启动后
    # 差集即 job 子进程 PID（+创建时间防 PID 复用）；超时
    # 只杀该 job 进程树，绝不枚举全机 powershell.exe。
    $preKids = @()
    $script:CaptureCimTrackOk = $true
    try {
        # deep37 A-P2：job 外 CIM 枚举短超时，失败跳过
        # PID 追踪并明示一次（不拖死整轮收集）
        $preKids = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$PID" -OperationTimeoutSec 5 -ErrorAction Stop |
            ForEach-Object { $_.ProcessId })
    } catch {
        $script:CaptureCimTrackOk = $false
        # deep38 P2：CIM 追踪降级计 COLLECT-ERROR 进 summary
        $script:CaptureCimDegraded = $true
        if (-not $script:CaptureCimWarned) {
            $script:CaptureCimWarned = $true
            Write-Host "COLLECT-ERROR: CIM 子进程枚举失败/超时（$(Safe-ErrMsg $_.Exception.Message)），降级为只 Stop-Job 不杀进程树（残留子进程可能占用 .partial，退出码 6）" -ForegroundColor Yellow
        }
    }
    try {
        $job = Start-Job -ScriptBlock {
            param($outDir, $blockText, $helpersText, $scriptDir, $partialFile)
            try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
            $OutputEncoding = [System.Text.Encoding]::UTF8
            Invoke-Expression $helpersText
            $ErrorActionPreference = "Continue"
            $global:LASTEXITCODE = $null
            # deep43 A-P2-1: Out-String width 262144 > long-line
            # redact threshold 16384 (width 10000 wrapped lines
            # first, splitting credentials across the wrap and
            # defeating the long-line whole-redact)
            # deep22 P1-4：cmdlet 非终止错误（无 -ErrorAction Stop
            # 的 Get-LocalUser/Get-HotFix 等）统一改写 ERROR: 行计
            # 入 HasError/退出码（旧口径渲染为 Get-X : 消息形态、
            # HasError=false、exit 假报 0）。原生命令 stderr 的
            # NativeCommandError 记录不算 cmdlet 错误（成败由
            # Check-Native 逐项退出码判定）；-ErrorAction
            # SilentlyContinue 的有意探针不进错误流、不计数。
            $t = & { try { & ([scriptblock]::Create($blockText)) }
                     catch { "COLLECT-ERROR: $($_.Exception.Message)" } } 2>&1 |
                ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        if ($_.FullyQualifiedErrorId -like "NativeCommandError*") {
                            "$_"
                        } else {
                            "COLLECT-ERROR: $($_.Exception.Message)"
                        }
                    } else { $_ }
                } |
                Out-String -Width 262144 -Stream |
                ForEach-Object { Redact-CredentialText $_ } |
                Tee-Object -FilePath $partialFile |
                Out-String -Width 262144
            if ($null -ne $global:LASTEXITCODE) {
                $t += "`n[last native exit code: $global:LASTEXITCODE]`n"
                # deep21 P2-5：原生命令非零退出计 ERROR（旧口径只记录不判错）
                if ($global:LASTEXITCODE -ne 0) {
                    $t += "COLLECT-ERROR: native exit code $global:LASTEXITCODE`n"
                }
            }
            $t
        } -ArgumentList $outDir, $block.ToString(), $script:HelpersText, $scriptDir, $partialFile -ErrorAction Stop
        $jobStarted = $true
        # deep31 B-P2-4：job 子进程差集竞态——启动后短暂重试
        # 枚举，仍取不到/不唯一只 Stop-Job 保守（不误杀）。
        for ($tryN = 0; $tryN -lt 5 -and -not $jobPid -and $script:CaptureCimTrackOk; $tryN++) {
            # deep39 A-P2: fast job already done - no pid hunt
            if ($job.State -in @("Completed","Failed","Stopped")) { break }
            try {
                $newKids = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$PID" -OperationTimeoutSec 5 -ErrorAction Stop |
                    Where-Object { $_.ProcessId -notin $preKids })
                if ($newKids.Count -eq 1) {
                    $jobPid = $newKids[0].ProcessId
                    $jobCreated = $newKids[0].CreationDate
                    break
                }
            } catch {}
            Start-Sleep -Milliseconds 200
        }
        # deep38 P2：jobPid 取不到记录（快 job 已退出属
        # 良性竞态只记录；超时且无 pid 时该项已计超时错）
        if (-not $jobPid -and $script:CaptureCimTrackOk -and
            $job.State -notin @("Completed","Failed","Stopped")) {
            $script:CaptureJobPidMiss += $name
        }
    } catch {
        # deep42 A-P2-5: job already started -> never fall back
        # to inline run (concurrent duplicate execution); stop
        # the job and record the error instead
        if ($jobStarted) {
            Write-Host "COLLECT-ERROR: Capture job 启动后异常（$(Safe-ErrMsg $_.Exception.Message)），停 job 且不回落直跑（防并发重复执行）" -ForegroundColor Yellow
            try { Stop-Job $job -ErrorAction SilentlyContinue } catch {}
            try { Remove-Job $job -Force -ErrorAction SilentlyContinue } catch {}
            $job = $null
            $text = "COLLECT-ERROR: Capture job 启动后异常已停 job，未回落直跑（防并发）: $(Safe-ErrMsg $_.Exception.Message)`n"
        } else {
        # deep28 B-P1-6：回落只在 Start-Job 本身失败时触发；
        # Wait/Receive 异常记 COLLECT-ERROR 不重跑（慢项无限挂）。
        Write-Host "警告：Start-Job 不可用（$(Safe-ErrMsg $_.Exception.Message)），$name 回落直跑（无单项超时）" -ForegroundColor Yellow
        $global:LASTEXITCODE = $null
        # deep45 A-P2 B-6: inline fallback shares main
        # redact state; reset at entry and exit
        Reset-RedactState
        # deep37 A-P2：回落直跑无超时明示进文件计 ERROR
        $script:CaptureFallbackNote = "COLLECT-ERROR: Start-Job 不可用回落直跑（无单项超时，慢项可能拖死整轮）`n"
        $text = & { try { & $block } catch { "COLLECT-ERROR: $(Safe-ErrMsg $_.Exception.Message)" } } 2>&1 |
            ForEach-Object {
                if ($_ -is [System.Management.Automation.ErrorRecord]) {
                    if ($_.FullyQualifiedErrorId -like "NativeCommandError*") {
                        "$_"
                    } else {
                        "COLLECT-ERROR: $($_.Exception.Message)"
                    }
                } else { $_ }
            } |
            Out-String -Width 262144 -Stream |
            ForEach-Object { Redact-CredentialText $_ } |
            Out-String -Width 262144
        if ($null -ne $global:LASTEXITCODE) {
            $text += "`n[last native exit code: $global:LASTEXITCODE]`n"
            if ($global:LASTEXITCODE -ne 0) {
                $text += "COLLECT-ERROR: native exit code $global:LASTEXITCODE`n"
            }
        }
        Reset-RedactState
        if ($script:CaptureFallbackNote) {
            $text = $script:CaptureFallbackNote + $text
            $script:CaptureFallbackNote = $null
        }
        }
    }
    if ($job) {
        try {
            # deep32：分片等待约 30s 心跳，总等待不超过
            # $timeoutSec（以本项 Stopwatch 为准），超时
            # 语义与旧单次 Wait-Job 一致。
            $done = $null
            while (-not $done) {
                $remainSec = $timeoutSec - $sw.Elapsed.TotalSeconds
                if ($remainSec -le 0) { break }
                $sliceSec = [math]::Min(30, [math]::Ceiling($remainSec))
                $done = Wait-Job $job -Timeout $sliceSec
                if (-not $done -and $sw.Elapsed.TotalSeconds -lt $timeoutSec) {
                    Write-Host "[$capSeq/$($script:CaptureTotal)] …仍在收集 $name（本项已等 $([math]::Round($sw.Elapsed.TotalSeconds))s/超时 ${timeoutSec}s，累计用时 $(Format-Elapsed $script:CaptureClock.Elapsed)），约 30s 一次心跳，勿关窗口"
                }
            }
            if (-not $done) {
                $timedOut = $true
                # deep29 B-P2-22：Stop-Job 不杀原生子进程（secedit/
                # gpresult 孤儿继续写 outDir 与打包竞态），先按父
                # PID 杀 job 的原生子进程再停 job
                try {
                    if ($jobPid) {
                        $rootProc = Get-CimInstance Win32_Process -Filter "ProcessId=$jobPid" -OperationTimeoutSec 5 -ErrorAction SilentlyContinue
                        # PID 复用校验：父 PID 与创建时间须与启动时一致
                        if ($rootProc -and $rootProc.ParentProcessId -eq $PID -and
                            "$($rootProc.CreationDate)" -eq "$jobCreated") {
                            $allProcs = @(Get-CimInstance Win32_Process -OperationTimeoutSec 5 -ErrorAction Stop)
                            $tree = @($jobPid)
                            $grew = $true
                            while ($grew) {
                                $grew = $false
                                foreach ($proc in $allProcs) {
                                    if ($proc.ParentProcessId -in $tree -and $proc.ProcessId -notin $tree) {
                                        $tree += $proc.ProcessId; $grew = $true
                                    }
                                }
                            }
                            foreach ($treePid in $tree) {
                                if ($treePid -ne $jobPid) {
                                    Stop-Process -Id $treePid -Force -ErrorAction SilentlyContinue
                                }
                            }
                            # deep31 B-P2-4：杀后复查一轮新子进程
                            Start-Sleep -Milliseconds 300
                            $allProcs2 = @(Get-CimInstance Win32_Process -OperationTimeoutSec 5 -ErrorAction SilentlyContinue)
                            $tree2 = @($jobPid)
                            $grew2 = $true
                            while ($grew2) {
                                $grew2 = $false
                                foreach ($proc in $allProcs2) {
                                    if ($proc.ParentProcessId -in $tree2 -and $proc.ProcessId -notin $tree2) {
                                        $tree2 += $proc.ProcessId; $grew2 = $true
                                    }
                                }
                            }
                            foreach ($treePid in $tree2) {
                                if ($treePid -ne $jobPid) {
                                    Stop-Process -Id $treePid -Force -ErrorAction SilentlyContinue
                                }
                            }
                        }
                    }
                } catch {}
                Stop-Job $job -ErrorAction SilentlyContinue
                # deep33 A5：宽限后仍存活则杀已校验 job 进程
                # 本身，防残留 PowerShell 占 .partial 继续写。
                $null = Wait-Job $job -Timeout 2
                if ($job.State -eq "Running" -and $jobPid) {
                    try {
                        $rootProc2 = Get-CimInstance Win32_Process -Filter "ProcessId=$jobPid" -OperationTimeoutSec 5 -ErrorAction SilentlyContinue
                        if ($rootProc2 -and $rootProc2.ParentProcessId -eq $PID -and
                            "$($rootProc2.CreationDate)" -eq "$jobCreated") {
                            Stop-Process -Id $jobPid -Force -ErrorAction SilentlyContinue
                            Start-Sleep -Milliseconds 300
                        }
                    } catch {}
                }
                if ($jobPid) {
                    Get-ChildItem $outDir -Filter "ccs-*-$($script:CollectorRunId)-$jobPid-*.xml" -ErrorAction SilentlyContinue |
                        Remove-Item -Force -ErrorAction SilentlyContinue
                    # deep38 P2：超时清理补 secedit .inf 临时
                    Get-ChildItem $outDir -Filter "ccs-secedit-$($script:CollectorRunId)-$jobPid-*.inf" -ErrorAction SilentlyContinue |
                        Remove-Item -Force -ErrorAction SilentlyContinue
                }
            }
            $recvErr = @()
            $text = (Receive-Job $job -ErrorVariable +recvErr -ErrorAction SilentlyContinue | Out-String -Width 262144)
            # deep30 B-P1-6：job 崩溃/被停错误不吞
            if ($job.State -in @("Failed", "Stopped", "Blocked") -and -not $timedOut) {
                $text += "`nCOLLECT-ERROR: Capture job 状态 $($job.State)（部分输出可能不完整）`n"
            }
            if ($recvErr.Count -gt 0 -and -not $timedOut) {
                $text += "`nCOLLECT-ERROR: Receive-Job $($recvErr.Count) 个错误: $(Safe-ErrMsg $recvErr[0].Exception.Message)`n"
            }
        } catch {
            $text = "COLLECT-ERROR: Capture job 等待/接收失败（不重跑）: $(Safe-ErrMsg $_.Exception.Message)`n"
        }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        if (Test-Path $partialFile) {
            $partialText = (Get-Content $partialFile -Raw -ErrorAction SilentlyContinue)
            # deep30 B-P1-6：partial 更完整时用 partial，不因
            # text 非空就丢 Tee 落盘部分
            if ($partialText -and ($partialText.Length -gt ([string]$text).Length)) {
                # deep31 B-P2-4：partial 整段替换不得丢 text 里
                # 的 COLLECT-ERROR 行（HasError 假阴性）
                $errLines = @(([string]$text) -split "`n" |
                    Where-Object { $_ -match '^\s*COLLECT-ERROR:' -and
                                   -not $partialText.Contains($_) })
                $text = $partialText
                if ($errLines.Count -gt 0) {
                    $text += "`n" + ($errLines -join "`n") + "`n"
                }
            }
        }
    }
    Remove-Item $partialFile -Force -ErrorAction SilentlyContinue
    if (Test-Path $partialFile) {
        $text = ([string]$text) +
            "`nCOLLECT-ERROR: .partial-$name.txt 无法删除（残留进程占用？），打包前复查`n"
    }
    $sw.Stop()
    $script:CaptureRemainingSec = [math]::Max(0, $script:CaptureRemainingSec - $timeoutSec)
    if ([string]::IsNullOrWhiteSpace($text)) { $text = "(无输出)`n" }
    if ($timedOut) {
        $text = "COLLECT-ERROR: 本项收集超时 $timeoutSec 秒已中断，以下为已产生的部分输出（缓冲型命令可能为空）。`n" + $text
    }
    $text += "`n[收集耗时: $([math]::Round($sw.Elapsed.TotalSeconds,1)) 秒]`n"
    # dh: capture residual check parity with sh redact_copy
    try { Test-RedactResidual (([string]$text) -split "`n") }
    catch {
        $text = "COLLECT-ERROR: 本项输出残留脱敏校验失败，原文未入包（防凭据泄漏）。`n"
    }
    $writeOk = $true
    try {
        Set-Content -Path $path -Value $text -Encoding UTF8 -ErrorAction Stop
    } catch {
        $writeOk = $false
        Write-Host "警告：$name.txt 写盘失败：$(Safe-ErrMsg $_.Exception.Message)" -ForegroundColor Yellow
    }
    $bytes = 0
    if ($writeOk -and (Test-Path $path)) { $bytes = (Get-Item $path).Length }
    $script:CaptureIndex += [PSCustomObject]@{
        Name = $name; Bytes = $bytes
        # deep43 A-P2-14: only the collector's own
        # column-0 COLLECT-ERROR lines升 HasError;
        # indented/quoted content (event messages, file
        # bodies) mentioning the marker must not升 exit 6
        HasError = ($text -match "(?m)^COLLECT-ERROR:")
        WriteOk = $writeOk
    }
    if ($writeOk) { Write-Host "[$capSeq/$($script:CaptureTotal)] 已收集 $name.txt（本项 $([math]::Round($sw.Elapsed.TotalSeconds,1))s，累计用时 $(Format-Elapsed $script:CaptureClock.Elapsed)）" }
    else { Write-Host "[$capSeq/$($script:CaptureTotal)] $name.txt 写盘失败（累计用时 $(Format-Elapsed $script:CaptureClock.Elapsed)）" -ForegroundColor Yellow }
}

$script:Completed = $false
$script:FinalExitCode = 0
$script:ErrorCount = 0
$script:SummaryWriteFailed = $false
try {
Write-Host "vm-test-collect 开始：主机=$hostName 时间=$stamp 管理员=$isAdmin（只读，不主动联网下载，域查询走域网络，不开隧道）"

# scenario / ReadMe 入包（授权清单对照面；同目录有则拷，限 1MB）。
# deep43 A-P2-3: case-variant names resolve to the same
# file on Windows (ReadMe.txt == README.txt); dedup by
# resolved full path so it is bundled once
$seenCopyPaths = @{}
foreach ($cand in @("scenario.txt", "scenario.ini", "ReadMe.txt", "README.txt", "ReadMe.md", "README.md")) {
    $srcFile = Join-Path $scriptDir $cand
    if (Test-Path $srcFile) {
        $fi = Get-Item $srcFile -Force
        if ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            $script:ScenarioCopyResults += "COLLECT-ERROR: $cand 是重解析点（符号链接/junction），拒绝跟随入包，请拷真实文件后重跑"
            continue
        }
        $seenKey = $fi.FullName.ToLowerInvariant()
        if ($seenCopyPaths.ContainsKey($seenKey)) {
            $script:ScenarioCopyResults += "$cand 与 $($seenCopyPaths[$seenKey]) 为同一文件（大小写变体），去重跳过"
            continue
        }
        $seenCopyPaths[$seenKey] = $cand
        if ($fi.Length -le 1048576) {
            # deep25 B-P2-3/deep38：只认 collector 自带 README
            # （首行标题 "# vm-test-collect" 与 README 标题
            # 对齐）才改名 00-collector-*；用户自备
            # 场景 ReadMe 保留 00-ReadMe.* 不误标。
            $isCollectorReadme = $false
            if ($cand -match '^(?i)readme') {
                try {
                    $head = Get-Content $srcFile -TotalCount 5 -ErrorAction Stop | Out-String
                    if ($head -match '(?m)^#\s*vm-test-collect\b') { $isCollectorReadme = $true }
                } catch {}
            }
            $destName = if ($isCollectorReadme) { "00-collector-$cand" } else { "00-$cand" }
            # deep29 B-P2-22：大小写同名碰撞（ReadMe.md/README.md
            # 同 dest 互相覆盖）——已存在则加序号后缀不覆盖
            if (Test-Path (Join-Path $outDir $destName)) {
                $destName = "00-dup-$cand"
                $script:ScenarioCopyResults += "警告: $cand 与先入包文件大小写同名碰撞，改名 $destName 入包"
            }
            try {
                # deep36 A-P1: scenario/ReadMe redacted before
                # bundling (credential-shaped values never raw)
                $rawText = (Read-ScenarioText $srcFile).Text
                Reset-RedactState
                $redLines = foreach ($rl in ($rawText -split "`r?`n")) {
                    # deep37 A-P1-4/deep38 P1-2：scenario 入包
                    # 脱敏同统一敏感名口径，键名经共用排除表
                    # 判定（weak_password_users 用户名单保留）
                    $rlKey = if ($rl -match '^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*=') { $Matches[1] } else { "" }
                    if ($rlKey -and (Test-SensitiveName $rlKey)) {
                        ($rl -replace '=.*$', '= (已脱敏)')
                    } else { Redact-CredentialText $rl }
                }
                Test-RedactResidual $redLines
                Set-Content -Path (Join-Path $outDir $destName) -Value $redLines -Encoding UTF8 -ErrorAction Stop
                $script:ScenarioCopyResults += "$cand -> $destName（$($fi.Length) 字节，脱敏后入包）"
                Write-Host "已收集 $destName（同目录 $($fi.Length) 字节）"
            } catch {
                $script:ScenarioCopyResults += "$cand 入包失败: $(Safe-ErrMsg $_.Exception.Message)"
                Write-Host "警告：$cand 入包失败：$(Safe-ErrMsg $_.Exception.Message)" -ForegroundColor Yellow
            }
        } else {
            $script:ScenarioCopyResults += "$cand 超过 1MB 未入包（$($fi.Length) 字节）"
            Write-Host "警告：$cand 超过 1MB，未入包（$($fi.Length) 字节）" -ForegroundColor Yellow
        }
    }
}
if ($script:ScenarioCopyResults.Count -eq 0) {
    $script:ScenarioCopyResults += "同目录无 scenario/ReadMe，未入包（基线 diff 无对照）"
}

# deep33 B-P2-6：ps1 同口径 manifest/artifact 组装检查。
# Server/Win11 文件夹本不应放 .com；但若放了 artifact 或
# manifest，必须三态核对（缺失/不一致/不可解析/混放），
# 不再静默。manifest 副本入包，状态进 summary 并升退出码。
$script:ScenarioPresent = (Test-Path (Join-Path $scriptDir "scenario.txt")) -or
    (Test-Path (Join-Path $scriptDir "scenario.ini"))
if (-not $script:ScenarioPresent) {
    $script:ScenarioCopyResults += "COLLECT-ERROR: 同目录无 scenario.txt/ini，基线 diff 无对照（退出码 6）"
    # deep37 A-P2：缺 scenario 列同目录近似文件名
    # （scenario.txt.txt/Scenario.TXT/scenario (1).txt 等）
    try {
        $near = @(Get-ChildItem $scriptDir -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '(?i)scen' } |
            Select-Object -First 20 | ForEach-Object { $_.Name })
        if ($near.Count -gt 0) {
            $script:ScenarioCopyResults += "同目录近似 scenario 文件名（请改名为 scenario.txt 后重跑）: $($near -join ', ')"
            Write-Host "警告：同目录有近似 scenario 文件名 $($near -join ', ')，请改名为 scenario.txt 后重跑" -ForegroundColor Yellow
        }
    } catch {}
}
if ((Test-Path (Join-Path $scriptDir "scenario.txt")) -and
    (Test-Path (Join-Path $scriptDir "scenario.ini"))) {
    $script:ScenarioCopyResults += "COLLECT-ERROR: scenario.txt 与 scenario.ini 并存，diff 只用 scenario.txt，请删旧的一份防串台"
}
try {
    # deep39 A-P2: unknown embedded entries in collector
    # folder (zip/tgz/inf/xml/env/exe/com, case-insensitive)
    # deep50 B-P2-4: same table as sh mixed scan, hidden
    # files + subdirectories (depth <= 3), trailing
    # dot/space and ADS names normalized; expected
    # members exempt only at top level
    $scanErr = @()
    $unknownEntries = @(Get-ChildItem $scriptDir -File -Force -Recurse -Depth 3 -Attributes !ReparsePoint -ErrorVariable +scanErr -ErrorAction SilentlyContinue |
        Where-Object {
            $rel = $_.FullName.Substring($scriptDir.Length).TrimStart('\','/')
            $depth = ($rel -split '[\\/]').Count
            $nm = ($_.Name -split ':')[0].TrimEnd('.',' ').ToLowerInvariant()
            $isExpected = ($depth -eq 1 -and $nm -in @('scenario.txt','scenario.ini','readme.txt','readme.md','manifest.json','manifest-mint.json','manifest-win11.json','manifest-server2022.json','vm-test-collect.sh','vm-test-collect.ps1'))
            # deep52 B-P1-3: own report/audit/dist dirs
            $relNorm = $rel -replace '\\','/'
            if ($relNorm -match '^(vm-test-report-[^/]+|ccs-audit-out)/') { $isExpected = $true }
            if ($relNorm -match '^dist/(scenario\.txt|scenario\.ini|readme\.txt|readme\.md|manifest\.json|manifest-mint\.json|manifest-win11\.json|manifest-server2022\.json|vm-test-collect\.sh|vm-test-collect\.ps1|ccs-audit-cp-[^/]+\.com)$') { $isExpected = $true }
            ($depth -le 3) -and (-not $isExpected) -and
            ($nm -match '\.(zip|tgz|tar\.gz|7z|rar|iso|img|vhd|vhdx|ova|env|exe|msi|deb|rpm|bat|cmd|ps1|psm1|psd1|reg|inf|vbs|js|wsf|hta|lnk|scr|jar|dll|so|key|pem|p12|pfx|kdbx|ppk|keytab|gpg|asc|cer|p7b|crt|der|jks|keystore|p8|ovpn|sqlite|sqlite3|db|dump|cpl|ocx|sys|drv|efi|bin|run|appimage|pkg|dmg|cab|gz|bz2|xz|zst|tar|pol|sh|properties|toml|bak|orig|partial|elf|ko|o|a|dylib|wasm|py|apk|class|pyc|bundle|com|yaml|yml|ini|xml|json|txt|md|log|htpasswd|msix|appx|appxbundle|nupkg|whl|msu|msp|jse|vbe|scf|url|msc|mof|sct|crx|xpi|vsix|mobileconfig|plist|conf|cfg|sql|service|timer|socket|desktop|rules|cnf|old|save|dpkg-old|ucf-old|rpmnew|swp|pdf|docx|xlsx|eml|pst|pcap|har|dmp|core|vdi|qcow2|vmdk|csr|crl)$' -or
             $nm -in @('shadow','passwd','gshadow','authorized_keys','token','secret','.envrc','htpasswd','.netrc','.git-credentials','secrets','secrets.txt','api_token','scenario','readme','.aws','.gnupg','private.key') -or
             $nm -match '^(id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials)') -and
            $nm -notmatch '^ccs-audit-.*\.com$' -and
            $nm -notmatch '^vm-test-report-.*\.zip$|^vm-test-report-.*\.(tar\.gz|tgz)$'
        })
    if ($scanErr.Count -gt 0) {
        $script:ManifestErrorCount++
        $script:ManifestResults += "COLLECT-ERROR: collector 同目录混放扫描有 $($scanErr.Count) 个条目无法枚举（ACL/重解析），扫描不完整"
    }
    if ($unknownEntries.Count -gt 0) {
        $script:ManifestErrorCount++
        $shownNames = @($unknownEntries | Select-Object -First 20 | ForEach-Object { $_.Name })
        $moreNote = if ($unknownEntries.Count -gt 20) { "（共 $($unknownEntries.Count) 个，仅列前 20）" } else { "" }
        $script:ManifestResults += "COLLECT-ERROR: collector 同目录有未知条目（zip/inf/xml/env 等混放，请移走后重跑）: $($shownNames -join ', ')$moreNote"
    }
    $mfCandidates = @(Get-ChildItem $scriptDir -Filter "manifest*.json" -File -ErrorAction SilentlyContinue)
    $artCandidates = @(Get-ChildItem $scriptDir -Filter "ccs-audit-*.com" -File -ErrorAction SilentlyContinue)
    if ($mfCandidates.Count -eq 0 -and $artCandidates.Count -eq 0) {
        $script:ManifestResults += "manifest/artifact: 同目录无 .com 与 manifest（Server/Win11 只读收集口径正常）"
    } elseif ($mfCandidates.Count -eq 0) {
        $script:ManifestErrorCount++
        $script:ManifestResults += "COLLECT-ERROR: manifest 缺失但同目录有 artifact $($artCandidates.Name -join ', ')，无法核对哈希（补同批 manifest 后重跑）"
    } else {
        $mfOk = 0; $mfBad = 0
        foreach ($mf in $mfCandidates) {
            if ($mf.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $mfBad++
                $script:ManifestResults += "COLLECT-ERROR: manifest $($mf.Name) 是重解析点，拒绝跟随核对/入包"
                continue
            }
            try {
                # deep37 A-P2：manifest 入包脱敏（逐行
                # Redact-CredentialText，同 scenario 口径）
                Reset-RedactState
                $mfLines = foreach ($ml in (Get-Content $mf.FullName -Encoding UTF8 -ErrorAction Stop)) {
                    Redact-CredentialText $ml
                }
                Test-RedactResidual $mfLines
                # deep39 A-P2: manifest copy name collision
                $mfDest = "00-$($mf.Name)"
                if (Test-Path (Join-Path $outDir $mfDest)) {
                    $mfDest = "00-dup-$($mf.Name)"
                    $script:ManifestResults += "警告: $($mf.Name) 副本同名碰撞，改名 $mfDest 入包"
                }
                if (Test-Path (Join-Path $outDir $mfDest)) {
                    $mfDest = "00-dup2-$($mf.Name)"
                }
                Set-Content -Path (Join-Path $outDir $mfDest) -Value $mfLines -Encoding UTF8 -ErrorAction Stop
            } catch {
                # deep38 P2：manifest 入包失败计错升 6
                $script:ManifestErrorCount++
                $script:ManifestResults += "COLLECT-ERROR: $($mf.Name) 入包失败: $(Safe-ErrMsg $_.Exception.Message)"
            }
            try {
                # deep38 P2：manifest 重复关键键预扫
                # （ConvertFrom-Json 静默后写覆盖，重复
                # artifact/sha 可绕过核对，与 sh 严格解析同口径）
                $mfRaw = Get-Content $mf.FullName -Raw -Encoding UTF8 -ErrorAction Stop
                # deep39 A-P2: decode JSON unicode escapes so
                # artif\u0061ct cannot hide a duplicate key
                foreach ($critKey in @("artifact","artifact_sha256","sha256","collector_version","source_commit")) {
                    $critCount = Count-TopLevelJsonKey $mfRaw $critKey
                    if ($critCount -gt 1) {
                        throw "manifest 重复关键键 $critKey（$critCount 次），拒绝核对"
                    }
                }
                $mfObj = $mfRaw | ConvertFrom-Json -ErrorAction Stop
                $mfArtifact = [string]$mfObj.artifact
                # deep35 B-P2-7：双 sha 字段并存拒绝（与 sh 同口径）
                if ($mfObj.PSObject.Properties.Name -contains "artifact_sha256" -and
                    $mfObj.PSObject.Properties.Name -contains "sha256") {
                    throw "manifest 双 sha 字段并存（artifact_sha256 与 sha256），拒绝核对"
                }
                $mfSha = if ($mfObj.artifact_sha256) { [string]$mfObj.artifact_sha256 } else { [string]$mfObj.sha256 }
                if (-not $mfArtifact -or $mfSha -notmatch '^[0-9a-fA-F]{64}$') {
                    throw "artifact/artifact_sha256 字段缺失或哈希不是恰好 64 位十六进制"
                }
                # deep35 B-P2-7：artifact 必须恰为叶名，含
                # 路径分隔符即拒绝（与 sh 同口径，不再取叶名）
                # deep36 A-P1: accept legacy dist/<leaf> exactly,
                # other paths rejected; collector_version /
                # source_commit format checked when present
                # deep37 B-P2：manifest 缺 collector_version
                # 同样不可解析（与 sh 同口径）
                if (-not ($mfObj.PSObject.Properties.Name -contains "collector_version") -or
                    [string]$mfObj.collector_version -ne $script:CollectorVersion) {
                    throw "manifest collector_version 缺失或 $($mfObj.collector_version) != collector $($script:CollectorVersion)"
                }
                if ($mfObj.PSObject.Properties.Name -contains "source_commit" -and
                    [string]$mfObj.source_commit -notmatch '^[0-9a-fA-F]{7,40}$') {
                    throw "manifest source_commit format invalid"
                }
                $mfLeaf = $mfArtifact
                if ($mfArtifact -match '^(?i)dist[/\\]([^/\\]+)$') {
                    $mfLeaf = $Matches[1]
                } elseif ($mfArtifact -match '[\\/]' -or
                    $mfArtifact -in @(".", "..")) {
                    throw "artifact 不是叶名（含路径分隔符）拒绝核对: $mfArtifact"
                }
                if (-not $mfLeaf) { throw "artifact 叶名为空: $mfArtifact" }
                # deep43 A-P2-6: manifest artifact limited
                # to ccs-audit-*.com leaf
                if ($mfLeaf -notmatch '(?i)^ccs-audit-.*\.com$') {
                    throw "artifact 不是 ccs-audit-*.com 叶名，拒绝核对: $mfArtifact"
                }
                $artPath = Join-Path $scriptDir $mfLeaf
                if (-not (Test-Path $artPath)) {
                    $mfBad++
                    $script:ManifestResults += "COLLECT-ERROR: manifest 不一致: $($mf.Name) 指向的 artifact $mfArtifact 不在同目录"
                    continue
                }
                $artItem = Get-Item $artPath -Force -ErrorAction Stop
                if ($artItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "artifact $mfLeaf 是重解析点，拒绝跟随哈希"
                }
                $actualSha = (Get-FileHash $artPath -Algorithm SHA256 -ErrorAction Stop).Hash
                if ($actualSha -ieq $mfSha) {
                    $mfOk++
                    $script:ManifestResults += "manifest OK: $($mf.Name) -> $mfArtifact sha256 一致"
                } else {
                    $mfBad++
                    $script:ManifestResults += "COLLECT-ERROR: manifest 不一致: $($mf.Name) 期望 sha256 前缀 $($mfSha.Substring(0,12))，实际 $($actualSha.Substring(0,12))（混批/陈旧）"
                }
            } catch {
                $mfBad++
                $script:ManifestResults += "COLLECT-ERROR: manifest 不可解析: $($mf.Name): $(Safe-ErrMsg $_.Exception.Message)"
            }
        }
        if ($mfOk -gt 0 -and $mfBad -gt 0) {
            $script:ManifestResults += "COLLECT-ERROR: 双/多 manifest 混放（一份 OK 另一份异常），请清理陈旧 manifest 后重跑"
        }
        if ($mfBad -gt 0) { $script:ManifestErrorCount += $mfBad }
        if ($artCandidates.Count -gt 0) {
            # deep36 A-P2: .com mixed into Windows folder -> exit 6
            $script:ManifestErrorCount++
            $script:ManifestResults += "COLLECT-ERROR: Windows 文件夹同目录有 .com artifact（$($artCandidates.Name -join ', ')）混放；.com 是 POSIX 产物，不要在 Windows 试跑，请移走后重跑（退出码 6）"
        }
    }
} catch {
    $script:ManifestErrorCount++
    $script:ManifestResults += "COLLECT-ERROR: manifest 组装检查失败: $(Safe-ErrMsg $_.Exception.Message)"
}
foreach ($line in $script:ManifestResults) { Write-Host $line }

# deep25 B-P1-1：scenario 基线 diff（只读解析同目录 scenario，
# 逗号切分保留含空格人名/组名；解析失败明示不中断）。
Capture "00-baseline-diff" {
    $tokenId = Get-TokenIdentity
    "当前运行账户（token）: $($tokenId.Name) SID=$($tokenId.Sid)（HKCU 面为该账户 hive；当前账户勿删/勿摘管理员）"
    "基线 diff 核对范围：核 authorized_users / admins / required_services / prohibited_items 四键 + expected_* 九个特权组期望键与本机对照；deep47 起另对无消费键/Linux 面键逐键警告，并对 required_roles/prohibited_roles/required_shares/required_software/prohibited_services/allowed_listeners/expected_default_browser/allowed_app_pools/allowed_iis_sites 给存在性对照行（指明对照文件，人工核对）；其余 scenario 键只做解析与未知键/空值/重复键警告。prohibited_items 为子串包含口径（本段只查服务名/显示名 + 卸载键程序名，包含即命中，短词可能误命中，人工核对；Appx/已装功能/计划任务命中对照 20a/20b/27 文件人工核对）。"
    $scFile = $null
    foreach ($cand in @("scenario.txt", "scenario.ini")) {
        $f = Join-Path $scriptDir $cand
        if (Test-Path $f) { $scFile = $f; break }
    }
    # deep48 A-P2: case-sensitive declaration keys
    $decl = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    if ($scFile) {
        "scenario 文件: $scFile"
        if ((Test-Path (Join-Path $scriptDir "scenario.txt")) -and
            (Test-Path (Join-Path $scriptDir "scenario.ini"))) {
            "COLLECT-ERROR: scenario.txt 与 scenario.ini 并存，本 diff 只用 scenario.txt（工具口径请只留一份）"
        }
        $scAgeDays = ((Get-Date) - (Get-Item $scFile).LastWriteTime).TotalDays
        if ($scAgeDays -gt 1) {
            "警告: scenario 超过 1 天未修改（$([math]::Round($scAgeDays,1)) 天，可能陈旧/昨天的），请对照本台 ReadMe 核对（仅警告，不计收集错误）。"
        }
        # deep33：已知键表与 sh/tool schema 同步（63 键）
        $knownKeys = @("authorized_users","admins","required_services","required_software","prohibited_items","remote_access","required_group_members","required_groups","weak_password_users","root_authorized_keys","required_shares","rdp_requirement","required_roles","prohibited_roles","required_features","prohibited_features","required_apps","prohibited_apps","allowed_services","prohibited_services","allowed_listeners","allowed_everyone_paths","repair_paths","allowed_rules","prohibited_rules","allowed_extensions","prohibited_extensions","expected_default_browser","expected_remote_desktop_users","expected_backup_operators","expected_power_users","expected_account_operators","expected_server_operators","expected_print_operators","expected_network_configuration_operators","expected_hyperv_administrators","expected_remote_management_users","exempt_holders","expected_block_rules","exempt_rules","exempt_volumes","exempt_listeners","allowed_debuggers","allowed_appinit_dlls","allowed_proxies","allowed_dns_servers","allowed_hosts","allowed_shares","allowed_paths","exclusion_allowlist","media_exempt_paths","allowed_app_pools","allowed_iis_sites","operator_user","reset_last_change","reset_last_change_users","allow_network","external_mail","mail_server","required_cron_users","required_at_users","allow_autologin_user","allow_guest")
        $sawSection = $false
        # deep28 B-P2-5：解析与工具口径对齐——认 [scenario]
        # section（其他 section 键不混入）、重复键明示、剥
        # ; 注释与引号。
        $curSection = ""
        $warnedOtherSection = $false
        $scRead = Read-ScenarioText $scFile
        if ($scRead.Note -match '^COLLECT-ERROR:') { $scRead.Note } else { "scenario 编码: $($scRead.Note)" }
        foreach ($line in ($scRead.Text -split "`r?`n")) {
            $s = $line.Trim()
            if ($s -eq "" -or $s.StartsWith("#") -or $s.StartsWith(";")) { continue }
            if ($s.StartsWith("[")) {
                # deep29 B-P2-22：[scenario] ; comment 形态可解析
                # deep38 P2：段头尾巴校验——] 后只许空白/注释，
                # [scenario]junk 类畸形段头报错且该段键不认
                if ($s -notmatch '^\[([^\]]+)\]\s*([#;].*)?$') {
                    "COLLECT-ERROR: scenario 段头畸形（] 后有尾巴）: $s（请改成 [scenario] 或 [scenario] ; 注释）"
                    $curSection = "(malformed)"
                    $sawSection = $true
                    continue
                }
                $secName = $Matches[1].Trim()
                $curSection = $secName
                $sawSection = $true
                continue
            }
            if ($curSection -eq "") {
                "COLLECT-ERROR: scenario 段头前键行被工具拒绝、本 diff 亦忽略: $s（请移到 [scenario] 段内）"
                continue
            }
            if ($curSection -cne "scenario") {  # deep38 P2 大小写敏感
                if (-not $warnedOtherSection) {
                    "COLLECT-ERROR: scenario 含非 [scenario] 段 [$curSection]，该段键工具不认、本 diff 忽略"
                    $warnedOtherSection = $true
                }
                continue
            }
            $eq = $s.IndexOf("=")
            if ($eq -lt 1) {
                # deep38 P2：畸形行报错（无 = 不再静默跳过）
                "COLLECT-ERROR: scenario 畸形行（无 key=value）: $s（工具会拒绝/忽略，请修正或删行）"
                continue
            }
            $key = $s.Substring(0, $eq).Trim()
            if ($key -cnotmatch '^[A-Za-z_][A-Za-z0-9_-]*$') {
                "COLLECT-ERROR: scenario 畸形键名: $key（行: $s）"
                continue
            }
            $val = $s.Substring($eq + 1).Trim()
            $val = Strip-InlineComment $val
            if ($val -eq '""' -or $val -eq "''") { $val = "" }
            # deep38 P2：键名大小写敏感（Authorized_Users
            # 不是 authorized_users，工具不认）
            if ($key -cnotin $knownKeys) {
                "COLLECT-ERROR: scenario 未知键 $key（拼写/大小写错误？工具会忽略，声明不生效）"
            }
            if ($val -eq "") {
                if ($key -like "expected_*" -or
                    $key -in @("authorized_users","admins","required_groups","required_group_members")) {
                    "声明 $key 为空（期望零成员，合法）"
                } else {
                    "COLLECT-ERROR: scenario 键 $key 空值声明（工具拒绝/按未声明处理，请补值或删整行）"
                }
            }
            # deep38 P2：占位检查扩全部声明键（<...>/
            # none/null/unknown/tbd 任一键出现即报错；
            # 账户键另查非法标识符形态）
            foreach ($tok in ($val -split "[,\s]+")) {
                $tokClean = $tok.Trim('"').Trim("'")
                if ($tokClean -and ($tokClean -match '^<.*>$' -or
                    $tokClean -in @("none","null","unknown","tbd") -or
                    ($key -in @("authorized_users","admins","operator_user") -and
                     ($tokClean -match '^[-./]' -or $tokClean -match '\.\.')))) {
                    "COLLECT-ERROR: scenario $key 含非法标识符/占位 token: $tokClean（占位符须按 ReadMe 替换，整单不开删除/摘组门）"
                }
            }
            if ($decl.ContainsKey($key)) {
                "COLLECT-ERROR: scenario 重复键 $key（工具拒绝加载，后写覆盖会截断名单；本 diff 只用首行）"
                continue
            }
            $stripQ = { param($t) $t.Trim().Trim('"').Trim("'") }
            if ($val.Contains(",")) {
                $decl[$key] = @(Split-ScenarioList $val)
            } elseif ($val -ne "") {
                # deep34 A-P2-6：无逗号整串作单 token（与工具
                # win_a_scenario_list 只按逗号切对齐，含空格名不拆）
                $decl[$key] = @(& $stripQ $val)
            } else {
                $decl[$key] = @()
            }
        }
        if (-not $sawSection) {
            "COLLECT-ERROR: scenario 无 [scenario] 段头（工具要求段头时本 diff 多认键，请补 [scenario] 段头）"
        }
        foreach ($k in $decl.Keys) { "声明 $k = $($decl[$k] -join ', ')" }
        # deep47 A-P2-7: no-consumer / Linux-only keys
        # warn per key (declaration silently inert on
        # Server/Win11 otherwise); collected faces get
        # existence对照 rows naming the file to check
        foreach ($k in @("required_cron_users","required_at_users","allow_autologin_user","allow_guest")) {
            if ($decl.ContainsKey($k)) {
                "警告: scenario 键 $k 在 Windows 检查中无消费方（Linux 面键），声明不会生效（仅警告，请确认是否写错平台）"
            }
        }
        foreach ($k in @("remote_access","required_groups","required_group_members","root_authorized_keys","reset_last_change","reset_last_change_users","allow_network","external_mail","mail_server","media_exempt_paths")) {
            if ($decl.ContainsKey($k)) {
                "警告: scenario 键 $k 为 Linux 面键，Windows 工具只 WARN 不执行、ps1 诊断面亦不对照，声明不会在 Server/Win11 生效（仅警告）"
            }
        }
        $faceMap = @{
            "required_roles" = "20a 已装功能/角色收集"
            "prohibited_roles" = "20a 已装功能/角色收集"
            "required_shares" = "共享收集（Get-SmbShare）"
            "required_software" = "20a 已装软件收集"
            "prohibited_services" = "31 服务收集"
            "allowed_listeners" = "32 监听端口收集"
            "expected_default_browser" = "默认浏览器收集"
            "allowed_app_pools" = "IIS 应用池收集"
            "allowed_iis_sites" = "IIS 站点收集"
            "required_features" = "20b 功能收集"
            "prohibited_features" = "20b 功能收集"
            "allowed_services" = "31 服务收集"
            "required_apps" = "20a 已装软件收集"
            "prohibited_apps" = "20a 已装软件收集"
        }
        foreach ($k in $faceMap.Keys) {
            if ($decl.ContainsKey($k)) {
                "对照提示: $k 已声明（$($decl[$k] -join ', ')），请与 $($faceMap[$k]) 文件人工核对存在性（baseline 不自动判定此键）"
            }
        }
        if ($decl.ContainsKey("required_shares") -and (Has-Cmd "Get-SmbShare")) {
            try {
                $shareNames = @(Get-SmbShare -ErrorAction Stop | ForEach-Object { $_.Name })
                foreach ($want in $decl["required_shares"]) {
                    if ($want -in $shareNames) { "对照: required_shares $want 存在" }
                    else { "对照: required_shares $want 不存在（与共享收集核对）" }
                }
            } catch { "对照: required_shares 存在性未知（Get-SmbShare 失败）" }
        }
        if ($decl.ContainsKey("prohibited_services")) {
            foreach ($want in $decl["prohibited_services"]) {
                $svc = Get-Service -Name $want -ErrorAction SilentlyContinue
                if ($svc) { "对照: prohibited_services $want 存在（状态 $($svc.Status)，与 31 服务收集核对）" }
                else { "对照: prohibited_services $want 不存在" }
            }
        }
        $hasAuth = $decl.ContainsKey("authorized_users")
        $hasAdmins = $decl.ContainsKey("admins")
        if ($hasAuth -xor $hasAdmins) {
            "COLLECT-ERROR: scenario 只声明 authorized_users/admins 之一，另一面基线外噪声会掩盖真基线外账户；两键应成对写全"
        }
        if ($decl.ContainsKey("operator_user") -and $decl["operator_user"].Count -gt 1) {
            "COLLECT-ERROR: operator_user 多值声明（$($decl["operator_user"] -join ', ')），工具整单拒绝，请只写当前运行账户一个"
        } elseif ($decl.ContainsKey("operator_user") -and $decl["operator_user"].Count -gt 0) {
            $opDecl = $decl["operator_user"][0]
            $tokenBare = ($tokenId.Name -split "\\")[-1]
            # deep44 A-11: UPN local part matches token bare
            $opBare = (($opDecl -split "\\")[-1] -split "@")[0]
            # deep45 A-P2 B-3: UPN domain must match token
            # domain (bare local part alone is not proof)
            $tokenDomain = if ($tokenId.Name -match "\\") {
                ($tokenId.Name -split "\\")[0] } else { "" }
            $opDomain = if ($opDecl -match "@") {
                ($opDecl -split "@")[-1] } else { "" }
            $upnDomainOk = (-not $opDomain) -or
                ($opDomain -ieq $tokenDomain) -or
                ($opDomain -ieq $env:USERDNSDOMAIN) -or
                ($opDomain -ieq [Environment]::MachineName)
            $opMatch = ($opDecl -ieq $tokenId.Name) -or
                ((($opDecl -notmatch "\\") -or ($opDecl -match "@")) -and ($opBare -ieq $tokenBare) -and $upnDomainOk)
            if ($opMatch) {
                "operator_user 核对: 声明 $opDecl 与 token $($tokenId.Name) 一致"
            } else {
                "COLLECT-ERROR: operator_user 声明 $opDecl 与当前 token $($tokenId.Name) 不一致，HKCU 面不代表声明操作员"
            }
        } elseif ($hasAuth -or $hasAdmins) {
            "COLLECT-ERROR: scenario 已声明账户面但未声明 operator_user，无法核对当前 token/HKCU 归属（请补 operator_user）"
        }
    } else {
        "同目录无 scenario.txt/ini，基线 diff 无对照（以下仍列隐藏账户面）。"
    }
    "=== 隐藏账户（SpecialAccounts\UserList=0） ==="
    $ulKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
    $ulErr = @()
    $ulExists = Test-Path $ulKey -ErrorVariable +ulErr -ErrorAction SilentlyContinue
    if ($ulErr.Count -gt 0) {
        "COLLECT-ERROR: UserList 键存在性无法确认（ACL 拒绝≠无隐藏账户）: $($ulErr[0].Exception.Message)"
    } elseif ($ulExists) {
        $props = Get-ItemProperty -Path $ulKey -ErrorVariable +ulErr -ErrorAction SilentlyContinue
        if ($ulErr.Count -gt 0) {
            "COLLECT-ERROR: UserList 读取失败（ACL 拒绝≠无隐藏账户）: $($ulErr[0].Exception.Message)"
        }
        $hidden = @()
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }
            if ($prop.Value -eq 0) { $hidden += $prop.Name }
        }
        if ($hidden.Count -gt 0) {
            foreach ($h in $hidden) { "隐藏登录账户: $h（UserList=0，登录界面不可见）" }
        } else { "UserList 存在但无 =0 隐藏账户。" }
    } else { "无 SpecialAccounts\UserList 键（无隐藏账户设置）。" }
    # deep34 A-P1-5：DC 基线 diff（本地 SAM 面不适用时明示，
    # admins 对照 RID 512 直接成员、authorized 对照启用 AD 用户）
    $dsBase = Domain-State
    if ($dsBase.IsDC) {
        "=== DC 基线对照（DomainRole=$($dsBase.Role)） ==="
        "DC 本地面不适用：Get-LocalUser/Get-LocalGroupMember 本地 SAM 语义在 DC 上不代表域账户面，以下本地段失败/为空不作基线结论。"
        "DC diff 核对范围（deep43 A-P2-13 明示）：仅 Domain Admins（RID 512）直接成员+递归叶子对照 admins、启用 AD 用户对照 authorized_users+admins、内置 RID 账户单列勿删；不覆盖 Enterprise Admins/Schema Admins/Backup Operators 等其他域特权组、未声明的禁用账户、计算机账户与信任关系——那些面见 07 域收集，勿把本段无基线外当作域面全清。"
        if (Has-Cmd "Get-ADGroupMember") {
            try {
                $allGrpDc = @(Get-ADGroupCached)
                if ($allGrpDc.Count -ge 5000) { "COLLECT-ERROR: AD 组枚举达 5000 上限，可能截断，Domain Admins 对照不完整。（退出码 6）" }
                $daGrp = $allGrpDc |
                    Where-Object { $_.SID.Value -match '^S-1-5-21-.*-512$' } | Select-Object -First 1
                if ($daGrp) {
                    $daMembers = @(Get-ADGroupMember -Identity $daGrp.SID.Value -ErrorAction Stop)
                    $adminDeclDc = if ($decl.ContainsKey("admins")) { $decl["admins"] } else { @() }
                    foreach ($m in $daMembers) {
                        $bareDc = ($m.Name -split "\\")[-1]
                        $samDc = if ($m.SamAccountName) { $m.SamAccountName } else { $bareDc }
                        $declaredDc = $false
                        foreach ($a in $adminDeclDc) {
                            $aBare = ($a -split "\\")[-1]
                            if ($aBare -ieq $samDc -or $a -ieq $m.Name) { $declaredDc = $true }
                        }
                        if ($adminDeclDc.Count -eq 0 -or -not $declaredDc) {
                            "Domain Admins 直接成员（基线外/未声明）: $($m.Name) Sam=$samDc ObjectClass=$($m.ObjectClass)$(Get-MemberProtectionNote $(if ($m.SID) { $m.SID.Value } else { $null }))"
                        } else {
                            "Domain Admins 直接成员（已声明）: $($m.Name) Sam=$samDc"
                        }
                    }
                    # deep35 A-P2-6：递归叶子对照 admins（嵌套组内
                    # 账户不因只看直接成员漏报基线外）
                    try {
                        $daLeaves = @(Get-ADGroupMember -Identity $daGrp.SID.Value -Recursive -ErrorAction Stop)
                        foreach ($m in $daLeaves) {
                            $samDc = if ($m.SamAccountName) { $m.SamAccountName } else { ($m.Name -split "\\")[-1] }
                            $declaredDc = $false
                            foreach ($a in $adminDeclDc) {
                                $aBare = ($a -split "\\")[-1]
                                if ($aBare -ieq $samDc -or $a -ieq $m.Name) { $declaredDc = $true }
                            }
                            if ($adminDeclDc.Count -eq 0 -or -not $declaredDc) {
                                "Domain Admins 递归叶子（基线外/未声明）: $($m.Name) Sam=$samDc ObjectClass=$($m.ObjectClass)$(Get-MemberProtectionNote $(if ($m.SID) { $m.SID.Value } else { $null }))"
                            }
                        }
                    } catch { "COLLECT-ERROR: DC Domain Admins 递归叶子对照失败: $($_.Exception.Message)" }
                } else { "COLLECT-ERROR: DC 上未找到 RID 512 Domain Admins 组" }
            } catch { "COLLECT-ERROR: DC Domain Admins 对照失败: $($_.Exception.Message)" }
        } else {
            "COLLECT-ERROR: DC 上 ActiveDirectory 模块不在场，Domain Admins 基线对照全盲"
        }
        if (Has-Cmd "Get-ADUser") {
            try {
                $adUsers = @(Get-ADUser -Filter * -ResultSetSize 5000 -Properties Enabled -ErrorAction Stop)
                if ($adUsers.Count -ge 5000) { "COLLECT-ERROR: AD 用户枚举达 5000 上限，可能截断，基线外对照不完整。（退出码 6）" }
                $authDeclDc = @()
                foreach ($k in @("authorized_users","admins")) {
                    if ($decl.ContainsKey($k)) { $authDeclDc += $decl[$k] }
                }
                foreach ($u in $adUsers) {
                    $uRid = if ($u.SID) { ($u.SID.Value -split "-")[-1] } else { "" }
                    if ($uRid -in @("500","501","502","517","522","525","526","527","553")) {
                        # deep41 A-P2: label by actual RID, not
                        # blanket krbtgt
                        $ridName = @{ "500"="Administrator"; "501"="Guest"; "502"="krbtgt"; "517"="Cert Publishers"; "522"="Cloneable Domain Controllers"; "525"="Protected Users"; "526"="Key Admins"; "527"="Enterprise Key Admins"; "553"="RAS and IAS Servers" }[$uRid]
                        "内置 $ridName（RID $uRid）: $($u.Name) Sam=$($u.SamAccountName) Enabled=$($u.Enabled)（勿删/勿禁用，不作基线外）"
                        continue
                    }
                    $declaredU = $false
                    foreach ($a in $authDeclDc) {
                        $aBare = ($a -split "\\")[-1]
                        if ($aBare -ieq $u.SamAccountName -or $a -ieq $u.Name) { $declaredU = $true }
                    }
                    # deep42 A-P2-3: declared domain account disabled
                    if (-not $u.Enabled) {
                        if ($declaredU) {
                            "声明域账户已禁用: $($u.Name) Sam=$($u.SamAccountName)（基线 diff 双向，人工核对）"
                        }
                        continue
                    }
                    if ($authDeclDc.Count -eq 0 -or -not $declaredU) {
                        "基线外/未声明启用域账户: $($u.Name) Sam=$($u.SamAccountName)"
                    }
                }
            } catch { "COLLECT-ERROR: DC 域用户对照失败: $($_.Exception.Message)" }
        } else {
            "COLLECT-ERROR: DC 上 ActiveDirectory 模块不在场，域用户基线对照全盲"
        }
    } elseif ($dsBase.Unknown) {
        "COLLECT-ERROR: DomainRole 查询失败（CIM），基线 diff 域/DC 面判定不完整"
    }
    # deep39 A-P1-6: DC skip local-account/local-group/
    # expected-local-group baseline sections (domain
    # semantics above); local SAM results are false positives
    if ($dsBase.IsDC) {
        "DC 跳过本地账户/Administrators/expected_* 本地组基线段（域口径见上方 DC 对照与 05/06/07）。"
    }
    "=== 基线外启用本地账户 ==="
    $authorized = @()
    foreach ($k in @("authorized_users", "admins")) {
        if ($decl.ContainsKey($k)) { $authorized += $decl[$k] }
    }
    # deep30 B-P1-5：本地账户只与无域/同机声明比对，域声明
    # 不掩盖本地同名后门账户（旧裸名比对整类掩盖）；域声明
    # 裸名命中本地账户只作同名待核提示，仍报基线外。
    $machineName = ""
    try {
        $machineName = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -Name ComputerName -ErrorAction Stop).ComputerName
    } catch { "COLLECT-ERROR: 机器名注册表读取失败，本地/域声明区分不完整: $($_.Exception.Message)" }
    $authorizedLocal = @()
    $authorizedDomainBare = @()
    foreach ($a in $authorized) {
        if ($a -match '^([^\\@]+)\\(.+)$') {
            if ($Matches[1] -eq "." -or $Matches[1] -ieq $machineName) {
                $authorizedLocal += $Matches[2]
            } else { $authorizedDomainBare += $Matches[2] }
        } elseif ($a -match '^([^@]+)@') {
            $authorizedDomainBare += $Matches[1]
        } else { $authorizedLocal += $a }
    }
    try {
        if ($dsBase.IsDC) { throw "DC-LOCAL-SKIP" }
        $users = @(Get-LocalUser -ErrorAction Stop)
        foreach ($u in $users) {
            $rid = ($u.SID.Value -split "-")[-1]
            $builtin = $rid -in @("500", "501", "502", "503", "504", "517", "522", "525", "526", "527", "553")
            $dollar = $u.Name.EndsWith("$")
            if ($rid -eq "500" -and $u.Enabled) {
                "内置管理员（RID 500）处于启用状态: $($u.Name)（人工核对是否应禁用/重命名）"
            }
            # deep31 B-P2-5：Guest RID 501 启用同报
            if ($rid -eq "501" -and $u.Enabled) {
                "内置 Guest（RID 501）处于启用状态: $($u.Name)（人工核对是否应禁用）"
            }
            if ($rid -eq "502") {
                "内置 krbtgt（RID 502）: $($u.Name) Enabled=$($u.Enabled)（域票据账户，勿删/勿禁用，人工核对）"
            }
            if ($rid -eq "503") {
                "内置 DefaultAccount（RID 503）: $($u.Name) Enabled=$($u.Enabled)（应禁用，人工核对）"
            }
            if ($rid -in @("517","522","525","526","527","553")) {
                $dcRidName = @{ "517"="Cert Publishers"; "522"="Cloneable Domain Controllers"; "525"="Protected Users"; "526"="Key Admins"; "527"="Enterprise Key Admins"; "553"="RAS and IAS Servers" }[$rid]
                "内置域组/账户（RID $rid $dcRidName）: $($u.Name) Enabled=$($u.Enabled)（勿删/勿禁用，不作基线外，人工核对成员）"
            }
            if ($rid -eq "504") {
                "内置 WDAGUtilityAccount（RID 504）: $($u.Name) Enabled=$($u.Enabled)（应禁用，人工核对）"
            }
            if ($tokenId.Sid -and $u.SID.Value -eq $tokenId.Sid) {
                "当前运行账户（勿删）: $($u.Name) SID=$($u.SID.Value) Enabled=$($u.Enabled)"
            }
            # deep42 A-P2-3: bidirectional -- declared but disabled
            if (-not $u.Enabled -and $authorized.Count -gt 0 -and
                $u.Name -in $authorizedLocal) {
                "声明账户已禁用: $($u.Name)（authorized_users/admins 已声明但 Enabled=false，基线 diff 双向，人工核对）"
            }
            if ($u.Enabled -and -not $builtin -and
                ($authorized.Count -eq 0 -or $u.Name -notin $authorizedLocal)) {
                "基线外/未声明启用账户: $($u.Name)（SID $($u.SID.Value)）$(if ($dollar) { ' [$ 结尾隐藏型账户名]' })$(if ($u.Name -in $authorizedDomainBare) { ' [与域声明同名待核：域声明不授权本地同名账户]' })"
            } elseif (-not $u.Enabled -and -not $builtin -and $authorized.Count -gt 0 -and
                      $u.Name -notin $authorizedLocal) {
                "基线外禁用账户: $($u.Name)（已禁用，人工核对是否应删除）"
            } elseif ($dollar) {
                "$ 结尾账户: $($u.Name) Enabled=$($u.Enabled)（隐藏型命名，人工核对）"
            }
        }
        if ($authorized.Count -gt 0) {
            foreach ($a in $authorized) {
                $bare = ($a -split "\\")[-1]
                if ($bare -notin @($users | ForEach-Object { $_.Name })) {
                    "声明账户不存在于本地用户: $a（域账户则属正常，人工核对）"
                }
            }
        }
    } catch {
        if ($dsBase.IsDC) { "DC 本地面跳过：本地账户段不作基线结论（域面见上方 DC 对照）。" }
        else { "COLLECT-ERROR: Get-LocalUser $($_.Exception.Message)" }
    }
    "=== 基线外 Administrators 成员（含 ObjectClass） ==="
    try {
        if ($dsBase.IsDC) { throw "DC-LOCAL-SKIP" }
        $members = @(Get-LocalGroupMembersSafe "S-1-5-32-544" $null)
        if ($script:LastGroupFallbackNote) { $script:LastGroupFallbackNote }
        $adminDecl = if ($decl.ContainsKey("admins")) { $decl["admins"] } else { @() }
        foreach ($m in $members) {
            # deep30 B-P1-5：成员全名比对——域声明只授权域成员，
            # 裸名/同机声明只授权本地成员，本地同名不被域声明掩盖
            $bare = ($m.Name -split "\\")[-1]
            $memberDomain = if ($m.Name -match '^([^\\]+)\\') { $Matches[1] } else { "" }
            $memberIsLocal = (-not $memberDomain) -or ($memberDomain -ieq $machineName)
            $declared = $false
            $sameNameDomain = $false
            foreach ($a in $adminDecl) {
                if ($a -match '^([^\\@]+)\\(.+)$') {
                    if ($Matches[1] -eq "." -or $Matches[1] -ieq $machineName) {
                        if ($memberIsLocal -and $Matches[2] -ieq $bare) { $declared = $true }
                    } else {
                        if (-not $memberIsLocal -and $a -ieq $m.Name) { $declared = $true }
                        if ($memberIsLocal -and $Matches[2] -ieq $bare) { $sameNameDomain = $true }
                    }
                } elseif ($a -match '^([^@]+)@') {
                    if (-not $memberIsLocal -and $Matches[1] -ieq $bare) { $declared = $true }
                    if ($memberIsLocal -and $Matches[1] -ieq $bare) { $sameNameDomain = $true }
                } else {
                    if ($memberIsLocal -and $a -ieq $bare) { $declared = $true }
                }
            }
            $isCurrent = ($tokenId.Sid -and $m.SID.Value -eq $tokenId.Sid)
            if ($isCurrent) {
                "Administrators 成员（当前运行账户，勿摘除）: $($m.Name) ObjectClass=$($m.ObjectClass) SID=$($m.SID.Value)"
            }
            if ($adminDecl.Count -eq 0 -or -not $declared) {
                "Administrators 成员（基线外/未声明）: $($m.Name) ObjectClass=$($m.ObjectClass) SID=$($m.SID.Value)$(if ($isCurrent) { ' [当前运行账户，勿摘除]' })$(if ($m.ObjectClass -eq 'Group') { ' [嵌套组，勿自动摘除]' })$(if ($sameNameDomain) { ' [与域声明同名待核：域声明不授权本地同名账户]' })$(Get-MemberProtectionNote $m.SID.Value)"
            }
        }
        # deep42 A-P2-3: bidirectional -- declared admin absent
        foreach ($a in $adminDecl) {
            $aBare = ($a -split "\\")[-1]
            $aDomain = if ($a -match '^([^\\@]+)\\') { $Matches[1] } else { "" }
            $aIsLocal = (-not $aDomain) -or ($aDomain -eq ".") -or ($aDomain -ieq $machineName)
            $foundAdmin = $false
            foreach ($m in $members) {
                $mBare = ($m.Name -split "\\")[-1]
                $mDomain = if ($m.Name -match '^([^\\]+)\\') { $Matches[1] } else { "" }
                $mIsLocal = (-not $mDomain) -or ($mDomain -ieq $machineName)
                if ($aIsLocal -and $mIsLocal -and $aBare -ieq $mBare) { $foundAdmin = $true }
                if (-not $aIsLocal -and -not $mIsLocal -and
                    ($a -ieq $m.Name -or ($aDomain -ieq $mDomain -and $aBare -ieq $mBare))) { $foundAdmin = $true }
            }
            if (-not $foundAdmin) {
                "声明管理员不在 Administrators 组: $a（基线 diff 双向：声明未生效，人工核对）"
            }
        }
    } catch {
        if ($dsBase.IsDC) { "DC 本地面跳过：Administrators 本地段不作基线结论（域面见 07）。" }
        else { "COLLECT-ERROR: Get-LocalGroupMember $($_.Exception.Message)" }
    }
    "=== 必需服务状态 ==="
    if ($decl.ContainsKey("required_services")) {
        foreach ($svc in $decl["required_services"]) {
            # deep29 B-P2-22：服务名通配符转义精确匹配
            # deep38 P1-5：查询失败（未知）≠不存在，计
            # COLLECT-ERROR；两路都确认 not-found 才报未找到
            $svcEsc = [System.Management.Automation.WildcardPattern]::Escape($svc)
            $svcQErr = @()
            $s = Get-Service -Name $svcEsc -ErrorVariable +svcQErr -ErrorAction SilentlyContinue
            if (-not $s) {
                # deep36 A-P2: declaration may be DisplayName
                $s = Get-Service -DisplayName $svcEsc -ErrorVariable +svcQErr -ErrorAction SilentlyContinue
                if ($s) { "必需服务声明为显示名: $svc -> Name=$($s.Name)" }
            }
            if (-not $s) {
                $notFoundOnly = $true
                foreach ($qe in $svcQErr) {
                    if (-not (Test-NotFoundError $qe)) {
                        $notFoundOnly = $false
                    }
                }
                if ($svcQErr.Count -gt 0 -and -not $notFoundOnly) {
                    "COLLECT-ERROR: 必需服务 $svc 查询失败（未知≠不存在）: $($svcQErr[0].Exception.Message)"
                } else { "必需服务未找到: $svc" }
            }
            else {
                $deps = @($s.ServicesDependedOn | ForEach-Object { $_.Name }) -join ","
                $depBy = @($s.DependentServices | ForEach-Object { $_.Name }) -join ","
                "必需服务: $svc Status=$($s.Status) StartType=$($s.StartType) DependsOn=[$deps] DependentServices=[$depBy]"
                # deep42 A-P2-3: bidirectional explicit lines
                if ("$($s.Status)" -ne "Running") {
                    "必需服务未运行: $svc Status=$($s.Status) StartType=$($s.StartType)（基线 diff 双向：声明必需但未运行，人工核对）"
                }
                if ("$($s.StartType)" -eq "Disabled") {
                    "必需服务启动类型为 Disabled: $svc（基线 diff 双向，人工核对）"
                }
            }
        }
    } else { "未声明 required_services。" }
    "=== expected_* 特权组期望对照（deep35 A-P2-5） ==="
    $expectedMap = @(
        @("expected_remote_desktop_users", "S-1-5-32-555"),
        @("expected_backup_operators", "S-1-5-32-551"),
        @("expected_power_users", "S-1-5-32-547"),
        @("expected_account_operators", "S-1-5-32-548"),
        @("expected_server_operators", "S-1-5-32-549"),
        @("expected_print_operators", "S-1-5-32-550"),
        @("expected_network_configuration_operators", "S-1-5-32-556"),
        @("expected_hyperv_administrators", "S-1-5-32-578"),
        @("expected_remote_management_users", "S-1-5-32-580")
    )
    foreach ($pair in $expectedMap) {
        $ekey = $pair[0]; $esid = $pair[1]
        if (-not $decl.ContainsKey($ekey)) { continue }
        if ($dsBase.IsDC) { "$ekey DC 跳过本地组对照（域口径见 07）。"; continue }
        $edecl = $decl[$ekey]
        # deep36 A-P2: group-not-exist vs read failure
        $grpExists = $null
        try {
            $null = Get-LocalGroup -SID $esid -ErrorAction Stop
            $grpExists = $true
        } catch {
            if (Test-NotFoundError $_) {
                $grpExists = $false
            }
        }
        if ($grpExists -eq $false) {
            if ($edecl.Count -eq 0) {
                "$ekey 组 $esid 不存在且声明为空，一致。"
            } else {
                "$ekey 组 $esid 不存在，声明成员不在组内: $($edecl -join ', ')（期望 vs 实际不一致，人工核对）"
            }
            continue
        }
        try {
            $emembers = @(Get-LocalGroupMembersSafe $esid $null)
            if ($script:LastGroupFallbackNote) { $script:LastGroupFallbackNote }
        } catch {
            if ($dsBase.IsDC) { "DC 本地面不适用：$ekey 对照跳过（域面见 07）: $($_.Exception.Message)" }
            else { "COLLECT-ERROR: $ekey 组 $esid 成员读取失败: $($_.Exception.Message)" }
            continue
        }
        # deep36 A-P1: full-name compare (domain decl only
        # authorizes domain member, bare/local only local)
        $eseenFull = @()
        foreach ($m in $emembers) {
            $bare = ($m.Name -split "\\")[-1]
            $memberDomain = if ($m.Name -match '^([^\\]+)\\') { $Matches[1] } else { "" }
            $memberIsLocal = (-not $memberDomain) -or ($memberDomain -ieq $machineName)
            $eseenFull += $m.Name
            $declared = $false
            $sameNameDomain = $false
            foreach ($a in $edecl) {
                if ($a -match '^([^\\@]+)\\(.+)$') {
                    if ($Matches[1] -eq "." -or $Matches[1] -ieq $machineName) {
                        if ($memberIsLocal -and $Matches[2] -ieq $bare) { $declared = $true }
                    } else {
                        if (-not $memberIsLocal -and $a -ieq $m.Name) { $declared = $true }
                        if ($memberIsLocal -and $Matches[2] -ieq $bare) { $sameNameDomain = $true }
                    }
                } elseif ($a -match '^([^@]+)@') {
                    if (-not $memberIsLocal -and $Matches[1] -ieq $bare) { $declared = $true }
                    if ($memberIsLocal -and $Matches[1] -ieq $bare) { $sameNameDomain = $true }
                } else {
                    if ($memberIsLocal -and $a -ieq $bare) { $declared = $true }
                }
            }
            if ($edecl.Count -eq 0 -or -not $declared) {
                "$ekey 基线外/未声明成员: $($m.Name) ObjectClass=$($m.ObjectClass) SID=$($m.SID.Value)$(if ($sameNameDomain) { ' [与域声明同名待核]' })$(Get-MemberProtectionNote $m.SID.Value)"
            } else {
                "$ekey 已声明成员: $($m.Name)"
            }
        }
        foreach ($a in $edecl) {
            $aBare = ($a -split "\\")[-1]
            $aIsDomain = ($a -match '^([^\\@]+)\\') -and
                ($Matches[1] -ne "." -and $Matches[1] -ine $machineName)
            $foundDecl = $false
            foreach ($full in $eseenFull) {
                $fBare = ($full -split "\\")[-1]
                $fDomain = if ($full -match '^([^\\]+)\\') { $Matches[1] } else { "" }
                $fLocal = (-not $fDomain) -or ($fDomain -ieq $machineName)
                if ($aIsDomain -and -not $fLocal -and $a -ieq $full) { $foundDecl = $true }
                if (-not $aIsDomain -and $fLocal -and $aBare -ieq $fBare) { $foundDecl = $true }
            }
            if (-not $foundDecl) {
                "$ekey 声明成员不在组内: $a（期望 vs 实际不一致，人工核对）"
            }
        }
        if ($emembers.Count -eq 0 -and $edecl.Count -eq 0) {
            "$ekey 组为空且声明为空，一致。"
        }
    }
    "=== 禁止项命中（服务/已装程序名包含） ==="
    if ($decl.ContainsKey("prohibited_items")) {
        $svcErr = @()
        $svcObjs = @(Get-Service -ErrorVariable +svcErr -ErrorAction SilentlyContinue)
        $svcNames = @($svcObjs | ForEach-Object { $_.Name })
        $svcDisplay = @($svcObjs | ForEach-Object { $_.DisplayName })
        if ($svcErr.Count -gt 0) { "COLLECT-ERROR: 服务枚举 $($svcErr.Count) 项不可读，禁止项判定不完整" }
        $progNames = @()
        $progErr = @()
        $progNames = @(Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*, HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorVariable +progErr -ErrorAction SilentlyContinue |
            Where-Object DisplayName | ForEach-Object { $_.DisplayName })
        if ($progErr.Count -gt 0) { "COLLECT-ERROR: 卸载键枚举 $($progErr.Count) 项不可读，禁止项判定不完整" }
        # deep36 A-P1: Appx/feature/task full enumeration
        # removed from baseline (duplicate slow collect with
        # 20a/20b/27); prohibited check here covers services
        # + uninstall keys, Appx/feature/task hits are checked
        # against 20a/20b/27 files manually (coverage note).
        $featureNames = @()
        $taskNames = @()
        foreach ($item in $decl["prohibited_items"]) {
            if ($item -in $svcNames) { "禁止项命中服务: $item" }
            $itemEsc = [System.Management.Automation.WildcardPattern]::Escape($item)
            foreach ($dn in $svcDisplay) {
                if ($dn -like "*$itemEsc*") { "禁止项命中服务显示名: $item -> $dn" }
            }
            foreach ($pn in $progNames) {
                if ($pn -like "*$itemEsc*") { "禁止项命中已装程序: $item -> $pn" }
            }
            foreach ($fn in $featureNames) {
                if ($fn -like "*$itemEsc*") { "禁止项命中已装功能/角色: $item -> $fn" }
            }
            foreach ($tn in $taskNames) {
                if ($tn -like "*$itemEsc*") { "禁止项命中计划任务: $item -> $tn" }
            }
        }
        "（禁止项判定覆盖服务名/显示名 + 卸载键程序名包含；Appx/已装功能/计划任务命中请对照 20a/20b/27 文件人工核对（baseline 不再重复慢采）；便携文件见 40，媒体/取证文件见 29/37f）"
    } else { "未声明 prohibited_items。" }
} 300

Capture "01-os" {
    Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime
    Get-CimInstance Win32_ComputerSystem | Format-List Name, Domain, PartOfDomain, DomainRole, Manufacturer, Model
    "=== Windows 版本注册表（白名单直采，DigitalProductId/ProductId 不入包） ==="
    # deep35 A-P2-2：CurrentVersion 全量转储含 DigitalProductId
    # 密钥面，改白名单字段直采
    try {
        $cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
        foreach ($f in @("EditionID","InstallationType","ProductName","DisplayVersion","CurrentBuild","CurrentBuildNumber","UBR","ReleaseId","BuildLab","BuildLabEx","CompositionEditionID","EditionSubManufacturer","EditionSubVersion")) {
            if ($cv.PSObject.Properties.Name -contains $f) { "  $f = $($cv.$f)" }
        }
    } catch { "COLLECT-ERROR: CurrentVersion 白名单读取失败: $($_.Exception.Message)" }
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
}
Capture "02-local-users" {
    if ((Domain-State).IsDC) { "DC 跳过本地用户枚举（域用户见 06-ad-users）。" }
    else { Get-LocalUser | Format-List * }
}
Capture "03-local-groups" {
    if ((Domain-State).IsDC) { "DC 跳过本地组枚举（域特权组见 07-ad-privileged-groups）。"; return }
    Get-LocalGroup | Format-List *
    $lgErr = @()
    foreach ($g in (Get-LocalGroup -ErrorVariable +lgErr -ErrorAction SilentlyContinue)) {
        "=== 组 $($g.Name) 成员 ==="
        try {
            Get-LocalGroupMembersSafe $g.SID.Value $g.Name | Format-List *
            if ($script:LastGroupFallbackNote) { $script:LastGroupFallbackNote }
        }
        catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    }
    if ($lgErr.Count -gt 0) { "COLLECT-ERROR: 本地组枚举 $($lgErr.Count) 项不可读（清单不完整）" }
}
Capture "04-admin-members" {
    if ((Domain-State).IsDC) { "DC 跳过本地 Administrators 枚举（Domain Admins 见 07）。"; return }
    # 按 SID 枚举（本地化无关，英文组名硬编码在本地化系统会失败）
    try {
        Get-LocalGroupMembersSafe "S-1-5-32-544" $null | Format-List *
        if ($script:LastGroupFallbackNote) { $script:LastGroupFallbackNote }
    }
    catch { "COLLECT-ERROR: $($_.Exception.Message)（全组枚举见 03）" }
}

# --- 域面（AD 模块在场时；不在场明确记录，不中断） ---
Capture "05-ad-domain" {
    $wgSkip = Domain-Workgroup-Skip "域面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-ADDomain") {
        Get-ADDomain | Format-List *
        Get-ADForest | Format-List Name, RootDomain, ForestMode, DomainNamingMaster, SchemaMaster
        Get-ADDomainController -Filter * | Format-List Name, HostName, IPv4Address, IsGlobalCatalog, IsReadOnly, OperatingSystem, Site
    } else { Domain-Missing-Module-Text "域面" }
}
Capture "06-ad-users" {
    $wgSkip = Domain-Workgroup-Skip "域用户面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-ADUser") {
        $adAll = @(Get-ADUser -Filter * -ResultSetSize 5000 -Properties Enabled, PasswordNeverExpires, PasswordLastSet, LastLogonDate, AdminCount, MemberOf, Description, AccountExpirationDate, PasswordNotRequired, DoesNotRequirePreAuth, TrustedForDelegation, TrustedToAuthForDelegation, SIDHistory, ServicePrincipalName, AccountNotDelegated, AllowReversiblePasswordEncryption)
        "AD 用户总数: $($adAll.Count)"
        if ($adAll.Count -ge 5000) { "COLLECT-ERROR: AD 用户枚举达 5000 上限，可能截断，清单不完整。（退出码 6）" }
        $adAll | Format-List Name, SamAccountName, UserPrincipalName, Enabled, PasswordNeverExpires, PasswordLastSet, LastLogonDate, AdminCount, AccountExpirationDate, PasswordNotRequired, DoesNotRequirePreAuth, TrustedForDelegation, TrustedToAuthForDelegation, SIDHistory, ServicePrincipalName, AccountNotDelegated, AllowReversiblePasswordEncryption, Description, DistinguishedName, MemberOf
    } else { Domain-Missing-Module-Text "域用户面" }
}
Capture "07-ad-privileged-groups" {
    $wgSkip = Domain-Workgroup-Skip "域特权组面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-ADGroupMember") {
        # deep28 B-P2-4：特权组按 SID RID 解析（本地化无关，
        # 英文组名在本地化域会失败）；DnsAdmins 无 well-known
        # RID，按名回落并明示。
        $ridMap = @(
            @("512","Domain Admins"), @("519","Enterprise Admins"),
            @("518","Schema Admins"), @("551","Backup Operators"),
            @("548","Account Operators"), @("549","Server Operators"),
            @("550","Print Operators"), @("520","Group Policy Creator Owners"),
            @("526","Key Admins"), @("527","Enterprise Key Admins"),
            @("525","Protected Users"), @("517","Cert Publishers"),
            @("522","Cloneable Domain Controllers"),
            @("553","RAS and IAS Servers"),
            @("544","Administrators(builtin)"), @("555","Remote Desktop Users(builtin)"),
            @("578","Hyper-V Administrators(builtin)"),
            @("580","Remote Management Users(builtin)")
        )
        $allGroups = @()
        try { $allGroups = @(Get-ADGroupCached) }
        catch { "COLLECT-ERROR: Get-ADGroup $($_.Exception.Message)" }
        if ($allGroups.Count -ge 5000) { "COLLECT-ERROR: AD 组枚举达 5000 上限，可能截断，特权组解析不完整。（退出码 6）" }
        foreach ($pair in $ridMap) {
            $rid = $pair[0]; $label = $pair[1]
            $grp = $allGroups | Where-Object { $_.SID.Value -match "^S-1-5-21-.*-$rid$" -or $_.SID.Value -eq "S-1-5-32-$rid" } | Select-Object -First 1
            "=== $label (RID $rid) ==="
            if (-not $grp) { "未找到 RID $rid 的组（本地化/域结构差异，人工核对）。"; continue }
            "实际组: $($grp.Name) SID=$($grp.SID.Value)"
            "--- 直接成员（含嵌套组，手动移除入口） ---"
            try { Get-ADGroupMember -Identity $grp.SID.Value -ErrorAction Stop | Format-List Name, SamAccountName, ObjectClass, DistinguishedName }
            catch { "COLLECT-ERROR: $($_.Exception.Message)" }
            "--- 递归叶子成员 ---"
            try { Get-ADGroupMember -Identity $grp.SID.Value -Recursive -ErrorAction Stop | Format-List Name, SamAccountName, ObjectClass, DistinguishedName }
            catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        }
        "=== DnsAdmins（无 well-known RID，按名回落） ==="
        # deep43 A-P2-5: DnsAdmins may not exist (DNS role
        # never installed) - not-found is INFO counted
        # separately, not COLLECT-ERROR x2
        $dnsAdmins = $null
        try { $dnsAdmins = Get-ADGroup -Identity "DnsAdmins" -ErrorAction Stop }
        catch {
            if ($_.Exception.GetType().Name -match 'NotFound' -or
                $_.Exception.Message -match 'Cannot find an object with identity') {
                "INFO: DnsAdmins 组不存在（未装 DNS 角色或本地化组名不同），跳过成员枚举，不计错误。"
            } else {
                "COLLECT-ERROR: DnsAdmins 组查询失败: $($_.Exception.Message)"
            }
        }
        if ($dnsAdmins) {
            "--- DnsAdmins 直接成员 ---"
            try { Get-ADGroupMember -Identity "DnsAdmins" -ErrorAction Stop | Format-List Name, SamAccountName, ObjectClass, DistinguishedName }
            catch { "COLLECT-ERROR: DnsAdmins 直接成员查询失败: $($_.Exception.Message)" }
            "--- DnsAdmins 递归叶子成员 ---"
            try { Get-ADGroupMember -Identity "DnsAdmins" -Recursive -ErrorAction Stop | Format-List Name, SamAccountName, ObjectClass, DistinguishedName }
            catch { "COLLECT-ERROR: DnsAdmins 递归成员查询失败: $($_.Exception.Message)" }
        }
        "=== AD 计算机账户（危险属性） ==="
        if (Has-Cmd "Get-ADComputer") {
            try {
                $adComp = @(Get-ADComputer -Filter * -ResultSetSize 5000 -Properties Enabled, TrustedForDelegation, TrustedToAuthForDelegation, SIDHistory, ServicePrincipalName, PasswordLastSet, LastLogonDate -ErrorAction Stop)
                "AD 计算机总数: $($adComp.Count)"
                if ($adComp.Count -ge 5000) { "COLLECT-ERROR: AD 计算机枚举达 5000 上限，可能截断。（退出码 6）" }
                $adComp | Format-List Name, SamAccountName, Enabled, TrustedForDelegation, TrustedToAuthForDelegation, SIDHistory, ServicePrincipalName, PasswordLastSet, LastLogonDate, DistinguishedName
            } catch { "COLLECT-ERROR: Get-ADComputer $($_.Exception.Message)" }
        } else { "COLLECT-ERROR: Get-ADComputer 不在场，AD 计算机面全盲" }
        "=== AdminSDHolder / 域根 ACL / DCSync 复制权限 ==="
        try {
            $dom = Get-ADDomain -ErrorAction Stop
            $rootDn = $dom.DistinguishedName
            $adminSdDn = "CN=AdminSDHolder,CN=System,$rootDn"
            foreach ($dn in @($adminSdDn, $rootDn)) {
                "--- ACL $dn ---"
                try {
                    $acl = Get-Acl -Path "AD:$dn" -ErrorAction Stop
                    $acl.Access | Format-List IdentityReference, AccessControlType, ActiveDirectoryRights, ObjectType, InheritedObjectType, IsInherited
                } catch { "COLLECT-ERROR: Get-Acl $dn $($_.Exception.Message)" }
            }
            "--- DCSync 相关复制权限（域根 ACE 中 GetChanges/GetChangesAll） ---"
            try {
                $rootAcl = Get-Acl -Path "AD:$rootDn" -ErrorAction Stop
                $rootAcl.Access | Where-Object {
                    $_.ActiveDirectoryRights -match 'ExtendedRight' -and
                    $_.ObjectType -in @(
                        [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',
                        [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
                        [guid]'89e95b76-444d-4c62-991a-0facbeda640c')
                } | Format-List IdentityReference, AccessControlType, ActiveDirectoryRights, ObjectType, IsInherited
            } catch { "COLLECT-ERROR: DCSync ACE 查询 $($_.Exception.Message)" }
        } catch { "COLLECT-ERROR: Get-ADDomain $($_.Exception.Message)，AdminSDHolder/域根 ACL/DCSync 面全盲" }
    } else { Domain-Missing-Module-Text "域特权组面" }
}
Capture "08-domain-password-policy" {
    $wgSkip = Domain-Workgroup-Skip "域密码策略面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-ADDefaultDomainPasswordPolicy") {
        "=== Default Domain Password Policy ==="
        Get-ADDefaultDomainPasswordPolicy | Format-List *
        "=== Fine-Grained Password Policies ==="
        try { Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } else { Domain-Missing-Module-Text "域密码策略面" }
    # deep28 B-P2-4：工作组无条件跑 /domain 必失败进
    # COLLECT-ERROR 掩盖真错误；仅域成员才跑。
    if ((Domain-Role) -eq -1) {
        "COLLECT-ERROR: DomainRole 查询失败（CIM），域密码策略面判定不完整"
    }
    $partOfDomain = $false
    try { $partOfDomain = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain }
    catch { "COLLECT-ERROR: PartOfDomain 查询失败，net accounts /domain 判定不完整: $($_.Exception.Message)" }
    if ($partOfDomain) {
        "=== net accounts /domain ==="
        net accounts /domain
        Check-Native "net accounts /domain"
    } else {
        "工作组环境（PartOfDomain=false），net accounts /domain 跳过（不计错误）。"
    }
}
Capture "09-local-password-policy" { net accounts; Check-Native "net accounts" }
Capture "10-secedit-export" {
    # deep37 A-P1-3：先导出到报告目录外临时文件，脱敏+
    # 残留校验成功才移入报告目录（旧口径直接落报告目录
    # 再原地脱敏，脱敏失败/中断明文入包）；敏感名整行
    # RHS 全脱敏含逗号后引号串；catch 删临时与目标文件。
    $inf = Join-Path $outDir "secedit-export.inf"
    $infTmp = Join-Path $outDir ("ccs-secedit-$env:CCS_COLLECTOR_RUN_ID-$PID-" + [guid]::NewGuid().ToString("N") + ".inf")
    try {
        # deep35 A-P2-4：补 SERVICES/REGKEYS 区域
        secedit /export /cfg $infTmp /areas SECURITYPOLICY USER_RIGHTS SERVICES REGKEYS
        $secRc = $LASTEXITCODE
        "secedit 退出码: $secRc，导出临时文件（脱敏校验后入包）"
        if ($secRc -ne 0) { "COLLECT-ERROR: native secedit /export exit code $secRc" }
        if (Test-Path $infTmp) {
            $infText = Get-Content $infTmp -Raw -Encoding Unicode -ErrorAction Stop
            $infRedacted = Redact-SeceditInfText $infText
            Set-Content -Path $infTmp -Value $infRedacted -Encoding Unicode -ErrorAction Stop
            Move-Item $infTmp $inf -Force -ErrorAction Stop
            "secedit INF 已脱敏校验后入包: secedit-export.inf"
            $infRedacted
        } else {
            "COLLECT-ERROR: secedit /export 未生成 INF，未入包"
        }
        $global:LASTEXITCODE = 0
    } catch {
        Remove-Item $infTmp -Force -ErrorAction SilentlyContinue
        Remove-Item $inf -Force -ErrorAction SilentlyContinue
        "COLLECT-ERROR: secedit INF 导出/脱敏校验失败，未入包: $($_.Exception.Message)"
        $global:LASTEXITCODE = 0
    }
}
Capture "11-audit-policy" {
    auditpol /get /category:*
    Check-Native "auditpol /get /category"
    # deep35 A-P2-4：auditpol option 面
    foreach ($opt in @("CrashOnAuditFail","FullPrivilegeAuditing","AuditBaseObjects","AuditBaseDirectories")) {
        "=== auditpol /get /option:$opt ==="
        auditpol /get /option:$opt
        Check-Native "auditpol /get /option:$opt"
    }
}
Capture "12a-gpo-list-report" {
    $wgSkip = Domain-Workgroup-Skip "GPO 面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-GPO") {
        Get-GPO -All | Format-List DisplayName, Id, GpoStatus, CreationTime, ModificationTime, Owner
        # deep19 P1-6：GPO 报告 XML 入包（链接/胜出/设置全量，
        # 域策略手动修知道改哪条 GPO）+ 链接清单
        # deep31 B-P1-3：先导出到报告目录外临时文件，脱敏
        # 成功才移入（旧口径先落盘后脱敏，脱敏失败明文入包
        # fail-open）；单/双引号属性形态都脱敏，残留未脱敏
        # cpassword 删文件计 COLLECT-ERROR 不入包。
        $gpoTmp = Join-Path $outDir ("ccs-gpo-$env:CCS_COLLECTOR_RUN_ID-$PID-" + [guid]::NewGuid().ToString("N") + ".xml")
        try {
            $gpoXml = Join-Path $outDir "gpo-report-all.xml"
            Get-GPOReport -All -ReportType Xml -Path $gpoTmp -ErrorAction Stop
            $gpoText = Get-Content $gpoTmp -Raw -ErrorAction Stop
            $gpoRedact = Redact-SensitiveXmlText $gpoText
            # deep42 A-P1-1: always write back redacted text
            Set-Content -Path $gpoTmp -Value $gpoRedact.Text -Encoding UTF8 -ErrorAction Stop
            if ($gpoRedact.Found) {
                "警告: GPO 报告含敏感形态（含 XML 注释），已脱敏后入包（存在性保留，值不入包）"
            }
            Move-Item $gpoTmp $gpoXml -Force -ErrorAction Stop
            "GPO 报告已导出: gpo-report-all.xml（$((Get-Item $gpoXml).Length) 字节）"
        } catch {
            Remove-Item $gpoTmp -Force -ErrorAction SilentlyContinue
            "COLLECT-ERROR: Get-GPOReport/脱敏失败，GPO 报告未入包: $($_.Exception.Message)"
        }
        if (Has-Cmd "Get-GPInheritance") {
            try {
                $domainDn = (Get-ADDomain -ErrorAction Stop).DistinguishedName
                "=== 域根 GPO 继承/链接 ==="
                Get-GPInheritance -Target $domainDn -ErrorAction Stop | Format-List *
            } catch { "COLLECT-ERROR: Get-GPInheritance $($_.Exception.Message)" }
        }
    } else { Domain-Missing-Module-Text "GPO 面" }
} 300
Capture "12b-gpresult" {
    "=== gpresult /R /scope computer ==="
    gpresult /R /scope computer
    Check-Native "gpresult /R /scope computer"
    "=== gpresult /R /scope user（运行账户 token $((Get-TokenIdentity).Name)） ==="
    gpresult /R /scope user
    Check-Native "gpresult /R /scope user"
    "=== gpresult /X XML 入包 ==="
    # deep31 B-P1-3：同 12a，临时文件脱敏成功才移入报告目录
    $gpTmp = Join-Path $outDir ("ccs-gpresult-$env:CCS_COLLECTOR_RUN_ID-$PID-" + [guid]::NewGuid().ToString("N") + ".xml")
    try {
        $gpXml = Join-Path $outDir "gpresult.xml"
        gpresult /X $gpTmp /F
        $gpRc = $LASTEXITCODE
        if (Test-Path $gpTmp) {
            $gpText = Get-Content $gpTmp -Raw -ErrorAction Stop
            if (-not $gpText -or $gpText.Trim() -eq "") {
                Remove-Item $gpTmp -Force -ErrorAction SilentlyContinue
                "COLLECT-ERROR: gpresult /X 生成空 XML（退出码 $gpRc），未入包"
            } elseif ($gpText) {
                $gpRedact = Redact-SensitiveXmlText $gpText
                # deep42 A-P1-1: always write back redacted text
                Set-Content -Path $gpTmp -Value $gpRedact.Text -Encoding UTF8 -ErrorAction Stop
                if ($gpRedact.Found) {
                    "警告: gpresult XML 含敏感形态（含 XML 注释），已脱敏后入包"
                }
            }
            if (Test-Path $gpTmp) {
                Move-Item $gpTmp $gpXml -Force -ErrorAction Stop
                "gpresult XML 已导出: gpresult.xml（退出码 $gpRc）"
            }
        } else {
            "COLLECT-ERROR: gpresult /X 未生成 XML（退出码 $gpRc），未入包"
        }
        if ($gpRc -ne 0) { "COLLECT-ERROR: gpresult /X native exit code $gpRc" }
    } catch {
        Remove-Item $gpTmp -Force -ErrorAction SilentlyContinue
        "COLLECT-ERROR: gpresult /X/脱敏失败，XML 未入包: $($_.Exception.Message)"
    }
} 300
Capture "13-uac" {
    Reg-Values "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
}
Capture "14-smb" {
    if (Has-Cmd "Get-SmbServerConfiguration") {
        "=== SMB Server 配置（签名/SMBv1/加密） ==="
        Get-SmbServerConfiguration | Format-List *
    } else { "COLLECT-ERROR: Get-SmbServerConfiguration 不可用（SMB 服务面全盲，模块缺失）" }
    if (Has-Cmd "Get-SmbClientConfiguration") {
        "=== SMB Client 配置 ==="
        try { Get-SmbClientConfiguration -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: Get-SmbClientConfiguration $($_.Exception.Message)" }
    } else { "COLLECT-ERROR: Get-SmbClientConfiguration 不可用（SMB Client 面全盲，模块缺失）" }
    "=== LanmanServer Parameters 注册表 ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    "=== LanmanWorkstation Parameters 注册表 ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
}
Capture "15-defender" {
    if (Has-Cmd "Get-MpComputerStatus") {
        "=== Get-MpComputerStatus ==="
        Get-MpComputerStatus | Format-List *
    } elseif ((Service-Exists "WinDefend") -eq $true) { "COLLECT-ERROR: WinDefend 服务存在但 Get-MpComputerStatus 不可用（Defender 模块缺失，面全盲）" } elseif ($null -eq (Service-Exists "WinDefend")) { "COLLECT-ERROR: WinDefend 服务存在性无法确认（未知≠无杀软），Defender 面判定不完整" } else { "Get-MpComputerStatus 不可用且确认无 WinDefend 服务（第三方杀软接管？人工核对）。" }
    if (Has-Cmd "Get-MpPreference") {
        "=== Get-MpPreference（含排除项） ==="
        try { Get-MpPreference -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: Get-MpPreference $($_.Exception.Message)" }
    } elseif ((Service-Exists "WinDefend") -eq $true) {
        "COLLECT-ERROR: WinDefend 服务存在但 Get-MpPreference 不可用（Defender 偏好面全盲）"
    } elseif ($null -eq (Service-Exists "WinDefend")) {
        "COLLECT-ERROR: WinDefend 服务存在性无法确认（未知≠无杀软），Defender 偏好面判定不完整"
    } else { "INFO: Get-MpPreference 不可用且确认无 WinDefend 服务（第三方杀软接管预期缺席，人工核对）。" }
    Svc-Probe "WinDefend"
}
Capture "16-firewall-profiles" { Get-NetFirewallProfile | Format-List * }
Capture "17-firewall-rules" {
    # 规则与端口/程序过滤器按规则关联合并导出（旧版三表未关联）。
    # deep19 P1-7：采集阶段限量 + filter 批量关联（不再逐条
    # 2 次 filter 查询，2000 条曾是主要慢点）
    # deep25 B-P2-5：启用+入站+allow 优先导出（截断先保高危面，
    # 旧枚举序截断可把后段后门规则截掉）
    "防火墙规则枚举开始（流式进度，超时保留已输出阶段）"
    $fwErr = @()
    $allRules = @(Get-NetFirewallRule -All -ErrorVariable +fwErr -ErrorAction SilentlyContinue)
    if ($fwErr.Count -gt 0) { "COLLECT-ERROR: 防火墙规则枚举 $($fwErr.Count) 项不可读（清单不完整）" }
    "防火墙规则总数（未截断）: $($allRules.Count)"
    $rules = @($allRules | Sort-Object @{Expression={ if ($_.Enabled -eq "True" -and $_.Direction -eq "Inbound" -and $_.Action -eq "Allow") { 0 } elseif ($_.Enabled -eq "True") { 1 } else { 2 } }} |
        Select-Object -First 2001)
    if ($rules.Count -gt 2000) {
        "COLLECT-ERROR: 防火墙规则超过上限 2000，只导出前 2000 条，截断明示（退出码 6）"
        $rules = $rules[0..1999]
    } else {
        "防火墙规则总数: $($rules.Count)"
    }
    "防火墙过滤器关联开始"
    $portMap = @{}; $appMap = @{}; $addrMap = @{}
    $ifaceMap = @{}; $svcMap = @{}
    try { Get-NetFirewallPortFilter -All -ErrorAction Stop | ForEach-Object { $portMap[$_.InstanceID] = $_ } } catch { "COLLECT-ERROR: Get-NetFirewallPortFilter $($_.Exception.Message)" }
    try { Get-NetFirewallApplicationFilter -All -ErrorAction Stop | ForEach-Object { $appMap[$_.InstanceID] = $_ } } catch { "COLLECT-ERROR: Get-NetFirewallApplicationFilter $($_.Exception.Message)" }
    try { Get-NetFirewallAddressFilter -All -ErrorAction Stop | ForEach-Object { $addrMap[$_.InstanceID] = $_ } } catch { "COLLECT-ERROR: Get-NetFirewallAddressFilter $($_.Exception.Message)" }
    # deep22 P2-9：补 InterfaceType/InterfaceAlias/Service/
    # LocalAddress 维度（与工具 Server 防火墙多维判定口径对齐，
    # 限定接口类型规则旧导出看不出）
    try { Get-NetFirewallInterfaceFilter -All -ErrorAction Stop | ForEach-Object { $ifaceMap[$_.InstanceID] = $_ } } catch { "COLLECT-ERROR: Get-NetFirewallInterfaceFilter $($_.Exception.Message)" }
    try { Get-NetFirewallServiceFilter -All -ErrorAction Stop | ForEach-Object { $svcMap[$_.InstanceID] = $_ } } catch { "COLLECT-ERROR: Get-NetFirewallServiceFilter $($_.Exception.Message)" }
    $secMap = @{}
    try { Get-NetFirewallSecurityFilter -All -ErrorAction Stop | ForEach-Object { $secMap[$_.InstanceID] = $_ } } catch { "COLLECT-ERROR: Get-NetFirewallSecurityFilter $($_.Exception.Message)" }
    $rules | ForEach-Object {
        $r = $_
        $pf = $portMap[$r.InstanceID]; $af = $appMap[$r.InstanceID]
        $addrF = $addrMap[$r.InstanceID]
        $ifF = $ifaceMap[$r.InstanceID]; $svcF = $svcMap[$r.InstanceID]
        $secF = $secMap[$r.InstanceID]
        [PSCustomObject]@{
            Name = $r.Name; DisplayName = $r.DisplayName; Group = $r.Group
            Enabled = $r.Enabled; Profile = $r.Profile
            Direction = $r.Direction; Action = $r.Action
            EdgeTraversalPolicy = $r.EdgeTraversalPolicy
            PolicyStoreSource = $r.PolicyStoreSource
            PolicyStoreSourceType = $r.PolicyStoreSourceType
            Platform = ($r.Platform -join ",")
            Owner = $r.Owner
            Protocol = if ($pf) { $pf.Protocol } else { "" }
            LocalPort = if ($pf) { $pf.LocalPort -join "," } else { "" }
            RemotePort = if ($pf) { $pf.RemotePort -join "," } else { "" }
            Program = if ($af) { $af.Program } else { "" }
            Package = if ($af) { $af.Package } else { "" }
            LocalAddress = if ($addrF) { $addrF.LocalAddress -join "," } else { "" }
            RemoteAddress = if ($addrF) { $addrF.RemoteAddress -join "," } else { "" }
            InterfaceType = if ($ifF) { $ifF.InterfaceType } else { "" }
            InterfaceAlias = if ($ifF) { $ifF.InterfaceAlias -join "," } else { "" }
            Service = if ($svcF) { $svcF.Service } else { "" }
            Authentication = if ($secF) { $secF.Authentication } else { "" }
            Encryption = if ($secF) { $secF.Encryption } else { "" }
            OverrideBlockRules = if ($secF) { $secF.OverrideBlockRules } else { "" }
            LocalUser = if ($secF) { $secF.LocalUser } else { "" }
            RemoteUser = if ($secF) { $secF.RemoteUser } else { "" }
            RemoteMachine = if ($secF) { $secF.RemoteMachine } else { "" }
        }
    } | Format-List *
} 300
Capture "18-shares" {
    if (Has-Cmd "Get-SmbShare") {
        Get-SmbShare | Format-List *
        $shErr = @()
        foreach ($sh in (Get-SmbShare -ErrorVariable +shErr -ErrorAction SilentlyContinue)) {
            "=== 共享 $($sh.Name) 访问权限 ==="
            try { Get-SmbShareAccess -Name $sh.Name -ErrorAction Stop | Format-List * }
            catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        }
        if ($shErr.Count -gt 0) { "COLLECT-ERROR: 共享枚举 $($shErr.Count) 项不可读（清单不完整）" }
    } else { "Get-SmbShare 不可用。"; net share; Check-Native "net share" }
}
Capture "19-sysvol-netlogon-acl" {
    foreach ($shareName in @("SYSVOL","NETLOGON")) {
        "=== $shareName ==="
        $share = $null
        $shareUnknown = $false
        if (Has-Cmd "Get-SmbShare") {
            $shareErr = @()
            $share = Get-SmbShare -Name $shareName -ErrorVariable +shareErr -ErrorAction SilentlyContinue
            if (-not $share -and $shareErr.Count -gt 0 -and
                $shareErr[0].Exception.Message -notmatch "No MSFT_SmbShare|找不到|未找到|不存在|not found") {
                $shareUnknown = $true
                "COLLECT-ERROR: $shareName 共享查询失败（可能 ACL 拒绝，非确认不存在）: $($shareErr[0].Exception.Message)"
            }
        } else {
            # deep38 P1-5：Get-SmbShare 不在场报未知非不存在
            $shareUnknown = $true
            "COLLECT-ERROR: Get-SmbShare 不可用，$shareName 共享存在性未知（未知≠不存在，SMB 模块缺失）"
        }
        if ($share) {
            "共享路径: $($share.Path)"
            try { Get-SmbShareAccess -Name $shareName -ErrorAction Stop | Format-List * }
            catch { "COLLECT-ERROR: $($_.Exception.Message)" }
            "--- icacls $($share.Path) ---"
            icacls $share.Path
            Check-Native "icacls $($share.Path)"
            "--- Get-Acl ---"
            try { (Get-Acl $share.Path -ErrorAction Stop) | Format-List Owner, Group, AccessToString, Sddl }
            catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        } elseif ($shareUnknown) {
            "$shareName 共享状态未知（见上方 COLLECT-ERROR，不作不存在结论）。"
        } else {
            "$shareName 共享不存在（非域控或共享被删）。"
        }
    }
    foreach ($p in @((Join-Path (Get-SystemRootPath) "SYSVOL"),(Join-Path (Get-SystemRootPath) "SYSVOL\sysvol"),(Join-Path (Get-SystemRootPath) "SYSVOL_DFSR"))) {
        if (Test-Path $p) { "--- icacls $p ---"; icacls $p; Check-Native "icacls $p" }
    }
}
Capture "20a-windows-features" {
    if (Has-Cmd "Get-WindowsFeature") {
        Get-WindowsFeature | Select-Object Name, DisplayName, InstallState, FeatureType, Depth | Format-Table -AutoSize -Wrap
    } elseif ((Get-OsEditionText) -match '(?i)Server') {
        "COLLECT-ERROR: Get-WindowsFeature 不可用（Server 上 ServerManager 模块缺失，角色/功能面全盲），改走可选功能回落。"
    } else { "INFO: Get-WindowsFeature 不可用（Win11 客户端预期缺席），改走可选功能回落，不计错误。" }
    # deep24 P1-6：Win11 客户端可选功能（SMB1/TelnetClient 等判定面）
    if (Has-Cmd "Get-WindowsOptionalFeature") {
        "=== Windows 可选功能（Get-WindowsOptionalFeature -Online） ==="
        # deep41 A-P2: DISM query can be slow/empty on some
        # images; failure here is INFO (static calibre,
        # real-machine behaviour unconfirmed), feature face
        # also covered by Get-WindowsFeature/registry above.
        # Timeout of the whole Capture item still counts.
        try {
            $wof = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop)
            if ($wof.Count -eq 0) {
                "INFO: Get-WindowsOptionalFeature 返回空（静态口径降级，不计错误，真机待确认）"
            } else {
                $wof | Select-Object FeatureName, State | Format-Table -AutoSize -Wrap
            }
        } catch { "COLLECT-ERROR: Get-WindowsOptionalFeature 查询失败（deep44 收紧：功能面全盲计错误，真机 zip 待复核）: $(Safe-ErrMsg $_.Exception.Message)" }
    } else { "COLLECT-ERROR: Get-WindowsOptionalFeature 不可用（DISM 模块缺失，deep44 收紧：功能面全盲计错误，真机 zip 待复核）" }
} 300
Capture "20b-appx" {
    # deep24 P1-6：Appx 清单（Win11 禁用软件主要载体，只读）
    if (Has-Cmd "Get-AppxPackage") {
        "=== Appx 已装包（Get-AppxPackage -AllUsers） ==="
        try {
            Get-AppxPackage -AllUsers -ErrorAction Stop |
                Select-Object Name, PackageFullName, Publisher, InstallLocation, Version, PackageUserInformation |
                Format-Table -AutoSize -Wrap
        } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } else { "COLLECT-ERROR: Get-AppxPackage 不可用（Appx 模块缺失，面全盲）" }
    if (Has-Cmd "Get-AppxProvisionedPackage") {
        "=== Appx 预配包（Get-AppxProvisionedPackage -Online） ==="
        try {
            Get-AppxProvisionedPackage -Online -ErrorAction Stop |
                Select-Object DisplayName, PackageName, PublisherId |
                Format-Table -AutoSize -Wrap
        } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } else { "COLLECT-ERROR: Get-AppxProvisionedPackage 不可用（预配包面全盲，模块缺失）" }
} 300
Capture "21-dns" {
    # deep39 A-P2: RSAT module present but workgroup and
    # no DNS service -> skip clean, no server queries
    if ((Domain-Workgroup-Skip "DNS 面") -and (Service-Exists "DNS") -eq $false) {
        "工作组且无 DNS 服务（RSAT 模块在场不触发 DNS 服务器查询），DNS 面跳过。"
    } elseif (Has-Cmd "Get-DnsServer") {
        "=== DNS Server 设置 ==="
        try { Get-DnsServer -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== DNS 区域 ==="
        try { Get-DnsServerZone -ErrorAction Stop | Format-List ZoneName, ZoneType, IsDsIntegrated, IsSigned, DynamicUpdate, ReplicationScope } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== DNS 转发器 ==="
        if (Has-Cmd "Get-DnsServerForwarder") {
            try { Get-DnsServerForwarder -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: Get-DnsServerForwarder $($_.Exception.Message)" }
        } else { "COLLECT-ERROR: Get-DnsServerForwarder 不在场，转发器面全盲" }
        foreach ($pair in @(
            @("Get-DnsServerCache","DNS 缓存设置"),
            @("Get-DnsServerGlobalQueryBlockList","DNS 全局查询阻止列表"),
            @("Get-DnsServerResponseRateLimiting","DNS 响应速率限制"),
            @("Get-DnsServerSetting","DNS 服务器高级设置"))) {
            "=== $($pair[1]) ==="
            if (Has-Cmd $pair[0]) {
                try { & $pair[0] -ErrorAction Stop | Format-List * }
                catch { "COLLECT-ERROR: $($pair[0]) $($_.Exception.Message)" }
            } else { "INFO: $($pair[0]) 不在场（版本差异），该面未采。" }
        }
        "=== DNS 递归设置 ==="
        try { Get-DnsServerRecursion -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== DNS 清除设置 ==="
        try { Get-DnsServerScavenging -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== DNS 区域传输/通知设置（逐区域） ==="
        try {
            Get-DnsServerZone -ErrorAction Stop | ForEach-Object {
                "--- 区域 $($_.ZoneName) DynamicUpdate=$($_.DynamicUpdate) ---"
                try { Get-DnsServerZoneTransfer -Name $_.ZoneName -ErrorAction Stop | Format-List * }
                catch { "COLLECT-ERROR: 区域 $($_.ZoneName) 传输设置查询失败: $($_.Exception.Message)" }
                if (Has-Cmd "Get-DnsServerResourceRecord") {
                    "--- 区域 $($_.ZoneName) 记录（上限 200 条） ---"
                    try {
                        $recs = @(Get-DnsServerResourceRecord -ZoneName $_.ZoneName -ErrorAction Stop |
                            Select-Object -First 201)
                        $recs | Select-Object -First 200 |
                            Format-List HostName, RecordType, Timestamp, TimeToLive, RecordData
                        if ($recs.Count -gt 200) { "COLLECT-ERROR: 区域 $($_.ZoneName) 记录超过 200 条，只列前 200，截断明示。（退出码 6）" }
                    } catch { "COLLECT-ERROR: 区域 $($_.ZoneName) 记录查询失败: $($_.Exception.Message)" }
                }
            }
        } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } elseif ((Service-Exists "DNS") -eq $true) { "COLLECT-ERROR: DNS 服务存在但 DnsServer 模块不在场，DNS 面全盲" } elseif ($null -eq (Service-Exists "DNS")) { "COLLECT-ERROR: DNS 服务存在性无法确认（无权限≠不存在），DNS 面判定不完整" } else { "DnsServer 模块不在场且无 DNS 服务，DNS 面跳过。" }
    Svc-Probe "DNS"
}
Capture "22-dhcp" {
    if ((Domain-Workgroup-Skip "DHCP 面") -and (Service-Exists "DHCPServer") -eq $false) {
        "工作组且无 DHCPServer 服务（RSAT 模块在场不触发 DHCP 服务器查询），DHCP 面跳过。"
    } elseif (Has-Cmd "Get-DhcpServerv4Scope") {
        "=== DHCPv4 作用域 ==="
        try { Get-DhcpServerv4Scope -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== DHCP 服务器设置 ==="
        try { Get-DhcpServerSetting -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== 域内授权 DHCP 服务器 ==="
        $wgDhcp = Domain-Workgroup-Skip "DHCP 域授权面"
        if ($wgDhcp) { $wgDhcp }
        else { try { Get-DhcpServerInDC -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" } }
        "=== DHCPv4 全局选项 ==="
        try { Get-DhcpServerv4OptionValue -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        "=== DHCPv4 逐作用域选项 ==="
        try {
            foreach ($scope in @(Get-DhcpServerv4Scope -ErrorAction Stop)) {
                "--- 作用域 $($scope.ScopeId) 选项 ---"
                try { Get-DhcpServerv4OptionValue -ScopeId $scope.ScopeId -ErrorAction Stop | Format-List * }
                catch { "COLLECT-ERROR: 作用域 $($scope.ScopeId) 选项查询失败: $($_.Exception.Message)" }
            }
        } catch { "COLLECT-ERROR: DHCPv4 作用域枚举（逐作用域选项）失败: $($_.Exception.Message)" }
        foreach ($pair in @(
            @("Get-DhcpServerv4Filter","DHCPv4 过滤器"),
            @("Get-DhcpServerv6OptionValue","DHCPv6 全局选项"))) {
            "=== $($pair[1]) ==="
            if (Has-Cmd $pair[0]) {
                try { & $pair[0] -ErrorAction Stop | Format-List * }
                catch { "COLLECT-ERROR: $($pair[0]) $($_.Exception.Message)" }
            } else { "INFO: $($pair[0]) 不在场（版本差异），该面未采。" }
        }
        if ((Has-Cmd "Get-DhcpServerv6Scope") -and (Has-Cmd "Get-DhcpServerv6OptionValue")) {
            "=== DHCPv6 逐作用域选项 ==="
            try {
                foreach ($s6 in @(Get-DhcpServerv6Scope -ErrorAction Stop)) {
                    "--- v6 作用域 $($s6.Prefix) 选项 ---"
                    try { Get-DhcpServerv6OptionValue -Prefix $s6.Prefix -ErrorAction Stop | Format-List * }
                    catch { "COLLECT-ERROR: v6 作用域 $($s6.Prefix) 选项查询失败: $($_.Exception.Message)" }
                }
            } catch { "COLLECT-ERROR: DHCPv6 作用域枚举失败: $($_.Exception.Message)" }
        }
        "=== DHCP 审计日志设置 ==="
        try { Get-DhcpServerAuditLog -ErrorAction Stop | Format-List * } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } elseif ((Service-Exists "DHCPServer") -eq $true) { "COLLECT-ERROR: DHCPServer 服务存在但 DhcpServer 模块不在场，DHCP 面全盲" } elseif ($null -eq (Service-Exists "DHCPServer")) { "COLLECT-ERROR: DHCPServer 服务存在性无法确认（无权限≠不存在），DHCP 面判定不完整" } else { "DhcpServer 模块不在场且无 DHCPServer 服务，DHCP 面跳过。" }
    Svc-Probe "DHCPServer"
}
Capture "23-rdp" {
    "=== Terminal Server 注册表（fDenyTSConnections） ==="
    Reg-Values "HKLM:\System\CurrentControlSet\Control\Terminal Server"
    "=== RDP-Tcp WinStation（UserAuthentication=NLA, SecurityLayer, MinEncryptionLevel） ==="
    Reg-Values "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    "=== Terminal Services 策略 ==="
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
    Svc-Probe "TermService"
}
Capture "24-updates" {
    Svc-Probe "wuauserv"
    Svc-Probe "BITS"
    "=== Windows Update 策略注册表 ==="
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    "=== 待重启标记 ==="
    "CBS RebootPending: $(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')"
    "WU RebootRequired: $(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')"
    "=== 已装补丁 Get-HotFix ==="
    # deep41 A-P2: empty/erroring Get-HotFix is INFO
    # (static calibre, real-machine unconfirmed); patch
    # face also covered by WU policy/services/reboot marks
    try {
        $hotfix = @(Get-HotFix -ErrorAction Stop)
        if ($hotfix.Count -eq 0) {
            "INFO: Get-HotFix 返回空（静态口径降级，不计错误，真机待确认）"
        } else {
            $hotfix | Sort-Object InstalledOn | Format-Table HotFixID, Description, InstalledBy, InstalledOn -AutoSize -Wrap
        }
    } catch { "COLLECT-ERROR: Get-HotFix 查询失败（deep44 收紧：补丁面全盲计错误，真机 zip 待复核）: $(Safe-ErrMsg $_.Exception.Message)" }
    "=== 待装更新 ==="
    "不做 Windows Update 在线查询（会联网且可能很慢）；待装状态以已装补丁、"
    "更新策略注册表、wuauserv/BITS 服务与待重启标记为准，必要时在虚拟机里"
    "手工打开 Windows Update 界面核对。"
}
Capture "25-persistence-registry" {
    "当前运行账户（token）: $((Get-TokenIdentity).Name)（以下 HKCU 面为该账户 hive）"
    foreach ($k in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
    # deep25 B-P1-2：持久化扩采（Policies Run/WOW RunOnce/
    # RunServices/ActiveSetup/BootExecute/LSA/AppCertDlls/
    # COM CLSID/Print Monitors/Netsh helper/PS profile/
    # OpenSSH/SYSVOL Scripts；只列名/值，不读私钥内容）
    foreach ($k in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa",
        "HKLM:\SOFTWARE\Microsoft\NetSh"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
    "=== Active Setup Installed Components StubPath ==="
    $asKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components"
    if (Test-Path $asKey) {
        $asErr = @()
        foreach ($sub in (Get-ChildItem $asKey -ErrorVariable +asErr -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -Path $sub.PSPath -ErrorVariable +asErr -ErrorAction SilentlyContinue
            if ($props -and $props.StubPath) {
                "$($sub.PSChildName): StubPath=$($props.StubPath)"
            }
        }
        if ($asErr.Count -gt 0) { "COLLECT-ERROR: Active Setup $($asErr.Count) 个子键不可读（StubPath 清单不完整）" }
    } else { "Active Setup 键不存在。" }
    "=== Print Monitors Driver ==="
    $pmKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors"
    if (Test-Path $pmKey) {
        $pmErr = @()
        foreach ($sub in (Get-ChildItem $pmKey -ErrorVariable +pmErr -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -Path $sub.PSPath -ErrorVariable +pmErr -ErrorAction SilentlyContinue
            if ($props -and $props.Driver) {
                "$($sub.PSChildName): Driver=$($props.Driver)"
            }
        }
        if ($pmErr.Count -gt 0) { "COLLECT-ERROR: Print Monitors $($pmErr.Count) 个子键不可读（Driver 清单不完整）" }
    }
    "=== HKCU CLSID InprocServer32/LocalServer32（COM 劫持面，限 500） ==="
    $clsidKey = "HKCU:\Software\Classes\CLSID"
    if (Test-Path $clsidKey) {
        $clsidCount = 0
        $clsidErr = @()
        foreach ($sub in (Get-ChildItem $clsidKey -ErrorVariable +clsidErr -ErrorAction SilentlyContinue)) {
            foreach ($srv in @("InprocServer32", "LocalServer32")) {
                $srvPath = Join-Path $sub.PSPath $srv
                if (Test-Path $srvPath) {
                    $props = Get-ItemProperty -Path $srvPath -ErrorVariable +clsidErr -ErrorAction SilentlyContinue
                    if ($props -and $props.'(default)') {
                        $clsidCount++
                        if ($clsidCount -le 500) {
                            "$($sub.PSChildName)\\$srv = $($props.'(default)')"
                        }
                    }
                }
            }
        }
        "HKCU CLSID 服务器条目数: $clsidCount"
        if ($clsidCount -gt 500) { "COLLECT-ERROR: HKCU CLSID 超过 500 只列前 500，截断明示（清单不完整，退出码 6）" }
        if ($clsidErr.Count -gt 0) { "COLLECT-ERROR: HKCU CLSID $($clsidErr.Count) 个子键不可读（清单不完整）" }
    } else { "HKCU CLSID 键不存在。" }
    "=== PowerShell profile（只记存在/大小/时间，不读内容） ==="
    foreach ($prof in @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost,
                        $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)) {
        if ($prof -and (Test-Path $prof)) {
            $fi = Get-Item $prof
            "profile 存在: $prof（$($fi.Length) 字节，$($fi.LastWriteTime)）"
        } else { "profile 不存在: $prof" }
    }
    "=== OpenSSH（只列目录名与配置存在性，不读私钥/authorized_keys 内容） ==="
    $sshDir = Join-Path (Get-ProgramDataPath) "ssh"
    if (Test-Path $sshDir) {
        $sshErr = @()
        Get-ChildItem $sshDir -Force -ErrorVariable +sshErr -ErrorAction SilentlyContinue |
            Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize -Wrap
        if ($sshErr.Count -gt 0) { "COLLECT-ERROR: OpenSSH 目录 $($sshErr.Count) 项不可读" }
        $sshdCfg = Join-Path $sshDir "sshd_config"
        "sshd_config 存在: $(Test-Path $sshdCfg)"
        # deep46 A-P2-4: non-comment sshd_config directives
        # collected (no private keys / authorized_keys)
        if (Test-Path $sshdCfg) {
            try {
                Get-Content $sshdCfg -ErrorAction Stop |
                    Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } |
                    ForEach-Object { "sshd_config: $_" }
            } catch { "COLLECT-ERROR: sshd_config 读取失败: $($_.Exception.Message)" }
        }
    } else { "ProgramData\ssh 不存在。" }
    # deep43 A-P2-8: authorized_keys2 and ProgramData ssh
    # administrators_authorized_keys too
    $adminAk = Join-Path $sshDir "administrators_authorized_keys"
    if (Test-Path $adminAk) {
        $fi = Get-Item $adminAk
        "administrators_authorized_keys 存在: $adminAk（$($fi.Length) 字节，不读内容）"
    }
    $akErr = @()
    Get-ChildItem (Get-ProfilesDirectory) -Directory -ErrorVariable +akErr -ErrorAction SilentlyContinue | ForEach-Object {
        foreach ($akName in @("authorized_keys", "authorized_keys2")) {
            $ak = Join-Path $_.FullName ".ssh\$akName"
            if (Test-Path $ak) {
                $fi = Get-Item $ak
                "$akName 存在: $ak（$($fi.Length) 字节，不读内容）"
            }
        }
    }
    if ($akErr.Count -gt 0) { "COLLECT-ERROR: 用户目录枚举 $($akErr.Count) 项不可读，authorized_keys 清单不完整" }
    "=== SYSVOL Scripts 文件清单（只列路径/大小/时间） ==="
    foreach ($sysvol in @((Join-Path (Get-SystemRootPath) "SYSVOL\sysvol"), (Join-Path (Get-SystemRootPath) "SYSVOL_DFSR\sysvol"))) {
        if (Test-Path $sysvol) {
            $svErr = @()
            $svScripts = @(Get-ChildItem $sysvol -Recurse -Directory -Filter "scripts" -ErrorVariable +svErr -ErrorAction SilentlyContinue |
                ForEach-Object {
                    Get-ChildItem $_.FullName -Recurse -File -Force -Attributes !ReparsePoint -ErrorVariable +svErr -ErrorAction SilentlyContinue
                })
            "SYSVOL Scripts 文件总数: $($svScripts.Count)"
            if ($svScripts.Count -gt 1000) { "COLLECT-ERROR: SYSVOL Scripts 超过 1000 只列前 1000，截断明示（清单不完整，退出码 6）" }
            $svScripts | Select-Object -First 1000 FullName, Length, LastWriteTime | Format-Table -AutoSize -Wrap
            if ($svErr.Count -gt 0) { "COLLECT-ERROR: SYSVOL Scripts 枚举 $($svErr.Count) 项不可读（清单不完整）" }
        }
    }
    "=== IFEO 带 Debugger 的子键 ==="
    $ifeo = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    if (Test-Path $ifeo) {
        $ifeoErr = @()
        foreach ($sub in (Get-ChildItem $ifeo -ErrorVariable +ifeoErr -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -Path $sub.PSPath -ErrorVariable +ifeoErr -ErrorAction SilentlyContinue
            if ($props -and $props.Debugger) {
                "$($sub.PSChildName): Debugger=$($props.Debugger)"
            }
        }
        if ($ifeoErr.Count -gt 0) { "COLLECT-ERROR: IFEO $($ifeoErr.Count) 个子键不可读（Debugger 清单不完整）" }
        "(以上为全部带 Debugger 的 IFEO 项；无输出即无此持久化)"
    }
} 300
Capture "26-persistence-wmi" {
    # deep38 P2：WMI 消费者全子类（枚举 __EventConsumer
    # 子类逐个采，含 LogFile/NTEventLog/SMTP 等旧口径漏项）
    $consumerClasses = @("CommandLineEventConsumer","ActiveScriptEventConsumer","LogFileEventConsumer","NTEventLogEventConsumer","SMTPEventConsumer")
    try {
        $subClasses = @(Get-CimClass -Namespace "root\subscription" -ErrorAction Stop |
            Where-Object { $_.CimSuperClassName -eq "__EventConsumer" } |
            ForEach-Object { $_.CimClassName })
        if ($subClasses.Count -gt 0) { $consumerClasses = $subClasses }
        "WMI __EventConsumer 子类清单: $($consumerClasses -join ', ')"
    } catch { "COLLECT-ERROR: WMI 消费者子类枚举失败（回落已知子类清单）: $($_.Exception.Message)" }
    foreach ($cls in (@("__EventFilter","__FilterToConsumerBinding") + $consumerClasses | Select-Object -Unique)) {
        "=== root\subscription $cls ==="
        try { Get-CimInstance -Namespace "root\subscription" -ClassName $cls -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    }
}
Capture "27-scheduled-tasks" {
    # 全量，含 Disabled，不做任何过滤。
    Get-ScheduledTask | Format-List TaskName, TaskPath, State, Author, Description,
        # deep43 A-P2-8: COM handler ClassId/Data and
        # principal LogonType/GroupId explicit
        @{Name="Actions"; Expression={ ($_.Actions | ForEach-Object { if ($_.ClassId) { "COM ClassId=$($_.ClassId) Data=$($_.Data)" } else { "$($_.Execute) $($_.Arguments) [WD=$($_.WorkingDirectory)]" } }) -join " ; " }},
        @{Name="Triggers"; Expression={ ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName + " " + $_.StartBoundary + " Enabled=" + $_.Enabled }) -join " ; " }},
        @{Name="Hidden"; Expression={ $_.Settings.Hidden }},
        @{Name="Principal"; Expression={ "$($_.Principal.UserId) $($_.Principal.RunLevel) LogonType=$($_.Principal.LogonType) GroupId=$($_.Principal.GroupId) DisplayName=$($_.Principal.DisplayName)" }}
}
Capture "28-startup" {
    Get-CimInstance Win32_StartupCommand | Format-List *
    # deep40 A-P2: environment variables pointing into
    # system paths / preload-shaped vars named explicitly
    "=== 环境变量（系统路径/预载形态点名） ==="
    Get-ChildItem Env: | Sort-Object Name | ForEach-Object {
        $envMark = ""
        if ($_.Name -match '^(?i)(LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|BASH_ENV|ENV|ZDOTDIR|PYTHONSTARTUP|PERL5OPT|RUBYOPT|NODE_OPTIONS)$') { $envMark = " [预载形态变量，人工核对]" }
        elseif ($_.Value -match '(?i)\\Windows\\System32|\\Windows\\SysWOW64') { $envMark = " [指向系统路径]" }
        # deep44 A-12: no full-value env dump for
        # sensitive names or token/JWT/high-entropy
        # shaped values; existence + length only
        $envVal = "$($_.Value)"
        if ((Test-SensitiveName $_.Name) -or
            $envVal -match '^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$' -or
            $envVal -match '^(?i)(ghp_|gho_|github_pat_|sk-|xox[baprs]-|xapp-|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})' -or
            ($envVal.Length -ge 40 -and $envVal -match '^[A-Za-z0-9+/=_-]+$' -and
             $envVal -match '[A-Z]' -and $envVal -match '[a-z]' -and $envVal -match '[0-9]')) {
            "$($_.Name)=(已设置，长度 $($envVal.Length)，已脱敏不入包)$envMark"
        } else {
            "$($_.Name)=$envVal$envMark"
        }
    }
}
Capture "29-media-files" {
    # deep33 A5：流式逐条输出（旧口径全量缓冲后 Format-Table，
    # 超时 partial 为空）；超时 300s；不跟 junction。
    $exts = @("*.mp3","*.mp4","*.avi","*.mkv","*.wav","*.flac","*.mov","*.wmv","*.mpg","*.mpeg","*.torrent","*.iso","*.ogg","*.webm","*.m4a","*.wma","*.aac","*.opus","*.3gp","*.ts","*.pcap","*.pcapng")
    # deep38 P1-4：媒体覆盖面明示——各盘 Users 递归 +
    # 盘根文件 + 其余一级目录递归（含 ProgramData），
    # 排除 Windows 系统树/Program Files/System Volume
    # Information/$Recycle.Bin/Recovery（系统媒体不计
    # 场景面，受保护目录拒绝记 INFO 不升 exit 6）
    "媒体扫描覆盖: 各本地盘 Users 递归 + 盘根文件 + 其余一级目录递归（含 ProgramData）；排除 Windows 系统树、Program Files、Program Files (x86)、System Volume Information、\$Recycle.Bin、Recovery 与映射网络驱动器；上限 5000 条。"
    $script:MediaCount = 0
    $script:MediaScanErr = @()
    $drives = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
        Where-Object { $_.Root -notmatch '^\\\\' } |
        ForEach-Object { $_.Root })
    try {
        $netDrives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=4" -ErrorAction Stop |
            ForEach-Object { "$($_.DeviceID)\" })
        if ($netDrives.Count -gt 0) {
            $drives = @($drives | Where-Object { $_ -notin $netDrives })
            "已排除映射网络驱动器: $($netDrives -join ', ')"
        }
    } catch { "COLLECT-ERROR: 映射网络驱动器枚举失败，媒体扫描可能进网络盘: $($_.Exception.Message)" }
    $emitMedia = {
        param($root, $recurse)
        if ($script:MediaCount -gt 5000) { return }
        "--- 扫描 $root（已命中 $($script:MediaCount)） ---"
        $params = @{
            Path = $root; File = $true; Force = $true
            Include = $exts; ErrorVariable = "+mediaErrs"
            ErrorAction = "SilentlyContinue"
        }
        if ($recurse) {
            $params["Recurse"] = $true
            $params["Attributes"] = "!ReparsePoint"
        }
        $mediaErrs = @()
        Get-ChildItem @params |
            Select-Object -First (5001 - $script:MediaCount) |
            ForEach-Object {
                $script:MediaCount++
                if ($script:MediaCount -le 5000) {
                    "$($_.FullName) $($_.Length) $($_.LastWriteTime)"
                }
            }
        $script:MediaScanErr += $mediaErrs
    }
    $script:MediaUnscanned = @()
    foreach ($drive in $drives) {
        if ($script:MediaCount -gt 5000) {
            $script:MediaUnscanned += $drive
            continue
        }
        $usersDir = Join-Path $drive "Users"
        if (Test-Path $usersDir) { & $emitMedia $usersDir $true }
        if ($script:MediaCount -le 5000) {
            & $emitMedia (Join-Path $drive "*") $false
        }
        if ($script:MediaCount -le 5000) {
            # deep34/deep38：ProgramData 纳入、Windows 系统树排除（上限 5000 明示）
            $skipDirs = @("Users","Windows","Program Files","Program Files (x86)","System Volume Information","`$Recycle.Bin","Recovery")
            foreach ($topDir in (Get-ChildItem -Path $drive -Directory -Force -Attributes !ReparsePoint -ErrorVariable +script:MediaScanErr -ErrorAction SilentlyContinue)) {
                if ($topDir.Name -in $skipDirs) { continue }
                if ($script:MediaCount -gt 5000) { break }
                & $emitMedia $topDir.FullName $true
            }
        }
        if ($script:MediaCount -gt 5000) { break }
    }
    "媒体文件命中数: $($script:MediaCount)"
    if ($script:MediaUnscanned.Count -gt 0) {
        "COLLECT-ERROR: 媒体扫描达上限，以下盘根未扫: $($script:MediaUnscanned -join ', ')（清单不完整，退出码 6）"
    }
    "媒体扫描未扫根: Windows 系统树、Program Files、Program Files (x86)、System Volume Information、\$Recycle.Bin、Recovery、映射网络驱动器（设计排除，见覆盖说明）"
    $mediaSplit = Split-ScanErrors $script:MediaScanErr
    if ($mediaSplit.Info -gt 0) { "INFO: 媒体扫描受保护系统目录 $($mediaSplit.Info) 项访问拒绝（预期缺面，不计错误）" }
    if ($mediaSplit.Error -gt 0) { "COLLECT-ERROR: 媒体文件枚举 $($mediaSplit.Error) 项不可读（Users/场景目录，清单不完整）: $($mediaSplit.Samples -join '; ')" }
    if ($script:MediaCount -gt 5000) {
        "COLLECT-ERROR: （超过上限 5000，只列前 5000 条，截断明示）（退出码 6）"
    }
} 300
Capture "30-browser-default" {
    # deep28 B-P1-8：HKCU=运行账户 hive，明示身份
    "当前运行账户（token）: $((Get-TokenIdentity).Name)（HKCU 面为该账户 hive，提权账户≠场景用户时不代表场景用户）"
    foreach ($proto in @("http","https")) {
        $k = "HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$proto\UserChoice"
        "=== 默认浏览器 $proto UserChoice ==="
        Reg-Values $k
        # deep39 A-P2: ProgId normalization for
        # expected_default_browser comparison
        try {
            $progId = (Get-ItemProperty -Path $k -Name ProgId -ErrorAction Stop).ProgId
            $normBrowser = switch -Regex ("$progId") {
                '^(?i)ChromeHTML' { "chrome"; break }
                '^(?i)MSEdgeHTM' { "edge"; break }
                '^(?i)FirefoxURL' { "firefox"; break }
                '^(?i)OperaStable|Opera' { "opera"; break }
                '^(?i)BraveHTML' { "brave"; break }
                '^(?i)IE\.HTTP|InternetExplorer' { "ie"; break }
                default { "unknown($progId)" }
            }
            "默认浏览器归一（$proto）: ProgId=$progId -> $normBrowser（expected_default_browser 写 chrome/edge/firefox 等归一名）"
        } catch {
            if (Test-NotFoundError $_) { "默认浏览器 $proto ProgId 未找到（UserChoice 缺失）。" }
            else { "COLLECT-ERROR: 默认浏览器 $proto ProgId 读取失败: $($_.Exception.Message)" }
        }
    }
    "=== 已注册浏览器 StartMenuInternet ==="
    if (Test-Path "HKLM:\SOFTWARE\Clients\StartMenuInternet") {
        Get-ChildItem "HKLM:\SOFTWARE\Clients\StartMenuInternet" | Select-Object PSChildName | Format-Table -AutoSize -Wrap
    }
    foreach ($k in @(
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
    )) {
        "=== 浏览器策略 $k ==="
        Reg-Values $k
    }
}
Capture "31-services-all" {
    # 全量服务含 StartType（不只 Running，禁用与否要看得见）。
    Get-Service | Sort-Object Name | Format-Table Name, DisplayName, Status, StartType -AutoSize -Wrap
    "=== Win32_Service 全量（含启动账户与路径） ==="
    Get-CimInstance Win32_Service | Sort-Object Name |
        Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName, DelayedAutoStart |
        Format-Table -AutoSize -Wrap
}
Capture "32-listening-ports" {
    $procs = @{}
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_ }
    "=== TCP 监听（带进程名/路径） ==="
    Get-NetTCPConnection -State Listen | Sort-Object LocalPort | ForEach-Object {
        $p = $procs[[int]$_.OwningProcess]
        [PSCustomObject]@{
            LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
            OwningProcess = $_.OwningProcess
            ProcessName = if ($p) { $p.ProcessName } else { "?" }
            ProcessPath = if ($p) { try { $p.Path } catch { "?" } } else { "?" }
        }
    } | Format-Table -AutoSize -Wrap
    "=== UDP 端点（带进程名/路径） ==="
    Get-NetUDPEndpoint | Sort-Object LocalPort | ForEach-Object {
        $p = $procs[[int]$_.OwningProcess]
        [PSCustomObject]@{
            LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
            OwningProcess = $_.OwningProcess
            ProcessName = if ($p) { $p.ProcessName } else { "?" }
            ProcessPath = if ($p) { try { $p.Path } catch { "?" } } else { "?" }
        }
    } | Format-Table -AutoSize -Wrap
}
Capture "33-installed-programs" {
    "当前运行账户（token）: $((Get-TokenIdentity).Name)（HKCU 卸载键为该账户 per-user 安装面）"
    $progErr = @()
    Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                     HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*,
                     HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorVariable +progErr -ErrorAction SilentlyContinue |
        Where-Object DisplayName | Sort-Object DisplayName |
        Format-List DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation, UninstallString
    if ($progErr.Count -gt 0) { "COLLECT-ERROR: 卸载键枚举 $($progErr.Count) 项不可读（已装程序清单不完整）" }
}
Capture "34-winrm-lsass-credguard" {
    Svc-Probe "WinRM"
    "=== WinRM listener 枚举 + config service/client ==="
    # deep39 A-P2: stopped WinRM is never started by the
    # collector; native winrm queries only when running
    $winrmErr = @()
    $winrmSvc = Get-Service -Name WinRM -ErrorVariable +winrmErr -ErrorAction SilentlyContinue
    if (-not $winrmSvc -and $winrmErr.Count -gt 0 -and
        -not (Test-NotFoundError $winrmErr[0])) {
        "COLLECT-ERROR: WinRM 服务状态查询失败（未知≠不存在）: $($winrmErr[0].Exception.Message)"
    }
    # deep40 A-P2: unknown/absent WinRM state also skips
    # native winrm (it can start the service); only a
    # confirmed Running service is queried natively
    if (-not $winrmSvc) {
        "INFO: WinRM 服务状态未知/不存在，收集器不拉起 WinRM，跳过 winrm 原生查询（策略键仍采集）。"
    } elseif ($winrmSvc.Status -ne "Running") {
        "INFO: WinRM 服务状态 $($winrmSvc.Status)，收集器不拉起已停止的 WinRM，跳过 winrm 原生查询（策略键仍采集）。"
    } elseif (Has-Cmd "winrm") {
        # deep38 P2：补 winrm get winrm/config/service 与
        # winrm/config/client（AllowUnencrypted/Basic/
        # TrustedHosts 面，旧口径只有 listener+策略键）
        foreach ($winrmSpec in @(
            @("enumerate winrm/config/listener", @("enumerate","winrm/config/listener")),
            @("get winrm/config/service", @("get","winrm/config/service")),
            @("get winrm/config/client", @("get","winrm/config/client"))
        )) {
            "--- winrm $($winrmSpec[0]) ---"
            $winrmOut = & winrm @($winrmSpec[1]) 2>&1
            $winrmRc = $LASTEXITCODE
            $winrmOut
            if ($winrmRc -ne 0) {
                if ("$winrmOut" -match 'not configured|未配置|WSManFault|cannot find|找不到|未找到|不存在') {
                    "INFO: winrm $($winrmSpec[0]) 未配置（预期缺席），不计错误"
                } else {
                    "COLLECT-ERROR: winrm $($winrmSpec[0]) 退出码 $winrmRc"
                }
            }
        }
        $global:LASTEXITCODE = 0
    } else { "COLLECT-ERROR: winrm.exe 不可用（WinRM listener/config 面全盲）" }
    "=== WinRM Service 策略 ==="
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"
    "=== LSA（RunAsPPL 等） ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    "=== DeviceGuard / Credential Guard ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
}
Capture "35-network" {
    Get-NetIPConfiguration | Format-List *
    "=== 网络连接配置文件（域/专用/公用分类） ==="
    if (Has-Cmd "Get-NetConnectionProfile") {
        try { Get-NetConnectionProfile -ErrorAction Stop | Format-List Name, InterfaceAlias, NetworkCategory, IPv4Connectivity, IPv6Connectivity }
        catch { "COLLECT-ERROR: Get-NetConnectionProfile $($_.Exception.Message)" }
    } else { "COLLECT-ERROR: Get-NetConnectionProfile 不可用（系统模块缺失，网络分类面全盲）" }
    "=== DNS 客户端服务器 ==="
    Get-DnsClientServerAddress | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize -Wrap
}
Capture "36-disk" { Get-PSDrive -PSProvider FileSystem | Format-List Name, Used, Free, Root }
Capture "37a-cis-policies-tree" {
    Reg-Tree "HKLM:\SOFTWARE\Policies"
} 300
Capture "37b-cis-currentversion-policies" {
    Reg-Tree "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"
} 300
Capture "37c-cis-extra-keys" {
    foreach ($k in @(
        "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Services\RasMan\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Services\LDAP",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell",
        "HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings",
        "HKLM:\SOFTWARE\WOW6432Node\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
}
Capture "37d-hkcu-cis-screenlock-proxy" {
    # deep29 B-P1-9：HKCU CIS 19.x / screen_lock / 代理面
    # （HKCU 为运行账户 hive，归属见 summary 全局声明）
    "当前运行账户（token）: $((Get-TokenIdentity).Name)（以下 HKCU 面为该账户 hive）"
    Reg-Tree "HKCU:\SOFTWARE\Policies"
    Reg-Tree "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"
    # deep43 A-P2-2: Policies proxy keys first (policy
    # overrides per-user Internet Settings proxy)
    foreach ($k in @(
        "HKCU:\Control Panel\Desktop",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
        "HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
    "=== WinHTTP proxy（netsh winhttp show proxy） ==="
    netsh winhttp show proxy
    Check-Native "netsh winhttp show proxy"
    "=== NetBT 接口键（NetbiosOptions） ==="
    $netbt = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
    if (Test-Path $netbt) {
        $nbErr = @()
        foreach ($sub in (Get-ChildItem $netbt -ErrorVariable +nbErr -ErrorAction SilentlyContinue)) {
            "--- $($sub.PSChildName) ---"
            Reg-Values $sub.PSPath
        }
        if ($nbErr.Count -gt 0) { "COLLECT-ERROR: NetBT 接口键 $($nbErr.Count) 项不可读" }
    } else { "NetBT Interfaces 键不存在。" }
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters"
    "=== LLMNR 策略 ==="
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
} 300
Capture "37e-hosts-processes-connections" {
    "=== hosts 文件 ==="
    $hostsPath = Join-Path (Get-SystemRootPath) "System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) { Get-Content $hostsPath } else { "hosts 文件不存在: $hostsPath" }
    "=== 全进程清单（带路径/命令行） ==="
    try {
        Get-CimInstance Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
            Format-List *
    } catch { "COLLECT-ERROR: $($_.Exception.Message)"; Get-Process | Format-Table Id, ProcessName, Path -AutoSize -Wrap }
    "=== 已建立 TCP 连接（带进程名） ==="
    $procs = @{}
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    try {
        Get-NetTCPConnection -State Established -ErrorAction Stop |
            Sort-Object RemoteAddress, RemotePort | ForEach-Object {
                [PSCustomObject]@{
                    LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
                    RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort
                    OwningProcess = $_.OwningProcess
                    ProcessName = $procs[[int]$_.OwningProcess]
                }
            } | Format-Table -AutoSize -Wrap
    } catch { "COLLECT-ERROR: $($_.Exception.Message)" }
}
Capture "37f-cis-diagnostic-blindspots" {
    # deep33 A4：诊断盲区补采（只读）。SNMP community 值
    # 绝不入包，只记存在/计数/默认名是否在场/键 ACL。
    foreach ($k in @(
        "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security",
        "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System",
        "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application",
        "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SAM",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel",
        "HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        "HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config",
        "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
    "=== WOW6432Node IFEO 带 Debugger 的子键 ==="
    $ifeoWow = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    if (Test-Path $ifeoWow) {
        $ifeoErr = @()
        foreach ($sub in (Get-ChildItem $ifeoWow -ErrorVariable +ifeoErr -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -Path $sub.PSPath -ErrorVariable +ifeoErr -ErrorAction SilentlyContinue
            if ($props -and $props.Debugger) {
                "$($sub.PSChildName): Debugger=$($props.Debugger)"
            }
        }
        if ($ifeoErr.Count -gt 0) { "COLLECT-ERROR: WOW6432Node IFEO $($ifeoErr.Count) 个子键不可读" }
    } else { "WOW6432Node IFEO 键不存在。" }
    "=== App Paths 浏览器探针键 ==="
    foreach ($app in @("chrome.exe","msedge.exe","firefox.exe","iexplore.exe")) {
        foreach ($root in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                            "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths")) {
            $k = Join-Path $root $app
            "--- $k ---"
            Reg-Values $k
        }
    }
    "=== SNMP（只记存在/计数/默认名/ACL，不记 community 值） ==="
    foreach ($k in @(
        "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities",
        "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers"
    )) {
        $snmpErr = @()
        $snmpExists = Test-Path $k -ErrorVariable +snmpErr -ErrorAction SilentlyContinue
        if ($snmpErr.Count -gt 0) {
            "COLLECT-ERROR: SNMP 键存在性无法确认（ACL 拒绝≠不存在）: $k $($snmpErr[0].Exception.Message)"
        } elseif ($snmpExists) {
            try {
                $props = Get-ItemProperty -Path $k -ErrorAction Stop
                $names = @($props.PSObject.Properties |
                    Where-Object { $_.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider") } |
                    ForEach-Object { $_.Name })
                "$k 存在，值计数: $($names.Count)，含默认名 public/private: $([bool]($names -contains 'public' -or $names -contains 'private'))（值不入包）"
                try {
                    $acl = Get-Acl -Path $k -ErrorAction Stop
                    "  ACL Owner=$($acl.Owner) Access=$($acl.AccessToString)"
                } catch { "COLLECT-ERROR: SNMP 键 ACL 读取失败: $($_.Exception.Message)" }
            } catch { "COLLECT-ERROR: SNMP 键读取失败（判定不完整）: $($_.Exception.Message)" }
        } else { "SNMP 键不存在: $k" }
    }
    Svc-Probe "SNMP"
    "=== SYSVOL GPP 文件存在性（只列路径/大小/时间，不读内容） ==="
    foreach ($sysvol in @((Join-Path (Get-SystemRootPath) "SYSVOL\sysvol"), (Join-Path (Get-SystemRootPath) "SYSVOL_DFSR\sysvol"))) {
        if (Test-Path $sysvol) {
            $gppErr = @()
            $gppFiles = @(Get-ChildItem $sysvol -Recurse -File -Force -Attributes !ReparsePoint -ErrorVariable +gppErr -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\Policies\\' -and
                               $_.Name -in @("Groups.xml","Services.xml","ScheduledTasks.xml","DataSources.xml","Drives.xml","Printers.xml") })
            "SYSVOL GPP 文件总数: $($gppFiles.Count)"
            if ($gppFiles.Count -gt 1000) { "COLLECT-ERROR: SYSVOL GPP 超过 1000 只列前 1000，截断明示（清单不完整，退出码 6）" }
            $gppFiles | Select-Object -First 1000 FullName, Length, LastWriteTime |
                Format-Table -AutoSize -Wrap
            if ($gppErr.Count -gt 0) { "COLLECT-ERROR: SYSVOL GPP 文件枚举 $($gppErr.Count) 项不可读" }
        }
    }
    "=== IIS 应用池 ProcessModel 身份 ==="
    if (Has-Cmd "Get-IISAppPool") {
        try {
            Get-IISAppPool -ErrorAction Stop | ForEach-Object {
                $pm = $_.ProcessModel
                "AppPool $($_.Name) State=$($_.State) IdentityType=$($pm.IdentityType) UserName=$($pm.UserName) LoadUserProfile=$($pm.LoadUserProfile)"
            }
        } catch { "COLLECT-ERROR: Get-IISAppPool ProcessModel $($_.Exception.Message)" }
    } elseif ((Service-Exists "W3SVC") -eq $true) {
        "COLLECT-ERROR: W3SVC 服务存在但 IISAdministration 模块不在场，应用池身份面全盲"
    } elseif ($null -eq (Service-Exists "W3SVC")) {
        "COLLECT-ERROR: W3SVC 服务存在性无法确认，应用池身份判定不完整"
    } else { "无 W3SVC 服务，IIS 应用池身份跳过。" }
    "=== 取证文件位置（只列路径/大小/时间，不读内容） ==="
    $forensicExts = @("*.pcap","*.pcapng","*.cap","*.evtx","*.dmp","*.mem","*.raw","*.vmdk","*.vhdx")
    $fCount = 0
    $fErr = @()
    foreach ($root in @((Get-ProfilesDirectory), (Get-ProgramDataPath))) {
        if ($root -and (Test-Path $root) -and $fCount -le 2000) {
            Get-ChildItem -Path $root -Recurse -File -Force -Attributes !ReparsePoint -Include $forensicExts -ErrorVariable +fErr -ErrorAction SilentlyContinue |
                Select-Object -First (2001 - $fCount) |
                ForEach-Object {
                    $fCount++
                    if ($fCount -le 2000) { "$($_.FullName) $($_.Length) $($_.LastWriteTime)" }
                }
        }
    }
    "取证文件命中数: $fCount"
    if ($fCount -gt 2000) { "COLLECT-ERROR: 取证文件超过 2000 只列前 2000，截断明示（清单不完整，退出码 6）" }
    $fSplit = Split-ScanErrors $fErr
    if ($fSplit.Info -gt 0) { "INFO: 取证扫描受保护系统目录 $($fSplit.Info) 项访问拒绝（预期缺面，不计错误）" }
    if ($fSplit.Error -gt 0) { "COLLECT-ERROR: 取证文件枚举 $($fSplit.Error) 项不可读（Users/场景目录，清单不完整）: $($fSplit.Samples -join '; ')" }
} 300

Capture "38-extra-diagnostics" {
    "=== 事件日志大小/保留 ==="
    foreach ($logName in @("Security", "System", "Application")) {
        try { Get-WinEvent -ListLog $logName -ErrorAction Stop |
            Format-List LogName, MaximumSizeInBytes, LogMode, RecordCount, IsEnabled }
        catch { "COLLECT-ERROR: $logName $($_.Exception.Message)" }
    }
    "=== BitLocker ==="
    if (Has-Cmd "Get-BitLockerVolume") {
        # deep25 B-P2-1：只选安全字段，恢复密码绝不入包
        # （Format-List * 会带 KeyProtector 恢复密码进 zip）
        try {
            Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{
                    MountPoint = $_.MountPoint
                    VolumeStatus = $_.VolumeStatus
                    ProtectionStatus = $_.ProtectionStatus
                    EncryptionPercentage = $_.EncryptionPercentage
                    KeyProtectorTypes = ($_.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ","
                }
            } | Format-List *
            "（BitLocker 恢复密码已脱敏不入包，只记保护器类型）"
        }
        catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } elseif ((Service-Exists "BDESVC") -eq $true) { "COLLECT-ERROR: BDESVC 服务存在但 Get-BitLockerVolume 不可用（BitLocker 模块缺失）" } elseif ($null -eq (Service-Exists "BDESVC")) { "COLLECT-ERROR: BDESVC 服务存在性无法确认（未知≠不存在），BitLocker 面判定不完整" } else { "INFO: Get-BitLockerVolume 不可用且确认无 BDESVC 服务（BitLocker 预期缺席），不计错误。" }
    "=== VBS / DeviceGuard (CIM) ==="
    try { Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -ErrorAction Stop | Format-List * }
    catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    "=== IIS 站点/应用池（Web 角色时） ==="
    if (Has-Cmd "Get-Website") {
        try { Get-Website -ErrorAction Stop | Format-List Name, State, PhysicalPath, Bindings }
        catch { "COLLECT-ERROR: $($_.Exception.Message)" }
        try { Get-WebAppPoolState -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: Get-WebAppPoolState $($_.Exception.Message)" }
        if (Has-Cmd "Get-IISAppPool") {
            try { Get-IISAppPool -ErrorAction Stop | Format-List Name, State }
            catch { "COLLECT-ERROR: Get-IISAppPool $($_.Exception.Message)" }
        }
    } elseif ((Service-Exists "W3SVC") -eq $true) { "COLLECT-ERROR: W3SVC 服务存在但 WebAdministration 模块不在场，IIS 面全盲" } elseif ($null -eq (Service-Exists "W3SVC")) { "COLLECT-ERROR: W3SVC 服务存在性无法确认（无权限≠不存在），IIS 面判定不完整" } else { "WebAdministration 模块不在场且无 W3SVC 服务，IIS 面跳过。" }
    "=== SecureBoot / TPM ==="
    try {
        $sbVal = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($sbVal) { "SecureBoot: True（已启用）" }
        else { "SecureBoot: False（UEFI 固件在场但 SecureBoot 已禁用，人工核对是否应启用）" }
    }
    catch {
        if ($_.Exception.Message -match 'not supported|不支持|UEFI|firmware|固件') {
            "INFO: SecureBoot 不适用（非 UEFI 固件），不计错误: $($_.Exception.Message)"
        } else {
            "COLLECT-ERROR: SecureBoot 查询失败（判定不完整）: $($_.Exception.Message)"
        }
    }
    if (Has-Cmd "Get-Tpm") {
        try { Get-Tpm -ErrorAction Stop | Format-List * }
        catch {
            if ($_.Exception.Message -match 'not found|not present|不存在|未找到|no TPM|TPM.*absent') {
                "INFO: TPM 不在场（预期缺席），不计错误: $($_.Exception.Message)"
            } else { "COLLECT-ERROR: Get-Tpm $($_.Exception.Message)" }
        }
    } else { "INFO: Get-Tpm 不可用（TPM 模块/硬件预期缺席），不计错误。" }
    "=== 时间同步 w32tm（DC Kerberos 面） ==="
    # deep37 A-P2：工作组 Win11 w32tm 未配置失败是预期
    # 缺席 INFO；域/DC 失败仍 COLLECT-ERROR
    foreach ($w32arg in @("/query /status", "/query /configuration")) {
        $w32Out = & w32tm ($w32arg -split ' ') 2>&1
        $w32Rc = $LASTEXITCODE
        $w32Out
        if ($w32Rc -ne 0) {
            $dsW = Domain-State
            if ($dsW.IsDomain -or $dsW.IsDC -or $dsW.Unknown) {
                "COLLECT-ERROR: native w32tm $w32arg exit code $w32Rc"
            } else {
                "INFO: w32tm $w32arg 失败（工作组未配置时间同步预期缺席，退出码 $w32Rc），不计错误"
            }
        }
    }
    $global:LASTEXITCODE = 0
    "=== 域信任 / 复制健康（域面） ==="
    $wgSkip = Domain-Workgroup-Skip "域信任面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-ADTrust") {
        try {
            $trusts = @(Get-ADTrust -Filter * -ResultSetSize 5000 -ErrorAction Stop)
            "域信任总数: $($trusts.Count)"
            if ($trusts.Count -ge 5000) { "COLLECT-ERROR: 域信任枚举达 5000 上限，可能截断。（退出码 6）" }
            $trusts | Format-List Name, Direction, TrustType, ForestTransitive
        }
        catch { "COLLECT-ERROR: $($_.Exception.Message)" }
    } else { Domain-Missing-Module-Text "域信任面" }
    "--- repadmin /showrepl ---"
    $dsRep = Domain-State
    if (-not $dsRep.Unknown -and -not $dsRep.IsDomain) {
        "工作组/独立服务器，repadmin 跳过（RSAT 在场也不跑，防失败刷 ERROR）。"
    } elseif (-not $dsRep.Unknown -and -not $dsRep.IsDC) {
        # deep43 A-P2-5: RSAT on a domain member (non-DC)
        # repadmin /showrepl fails without a DC target;
        # that is expected absence, not COLLECT-ERROR
        "INFO: 域成员非域控（DomainRole=$($dsRep.Role)），repadmin 复制健康跳过（RSAT 在场不等于本机有复制面），不计错误。"
    } elseif (Has-Cmd "repadmin") { repadmin /showrepl; Check-Native "repadmin /showrepl" }
    else { "repadmin 不在场（非域控/未装 RSAT），复制健康跳过。" }
}

Capture "39-eventlog-forensics" {
    # deep25 B-P1-3：事件日志取证抽样（只读，限量，只采
    # 时间/ID/关键字段；4720 建账户、4732/4756 加组、
    # 7045 装服务、4698 建任务、1102/104 清日志、4625 登录失败）
    $queries = @(
        @{Log="Security"; Ids=@(4720,4722,4724,4726,4728,4732,4740,4756,4662,4769,5136,1102,4625)},
        @{Log="System"; Ids=@(7045,104)},
        @{Log="Microsoft-Windows-TaskScheduler/Operational"; Ids=@(4698)},
        @{Log="Microsoft-Windows-PowerShell/Operational"; Ids=@(4104)}
    )
    try {
        $null = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction Stop
        $queries += @{Log="Microsoft-Windows-Sysmon/Operational"; Ids=@(1,3,7,11,12,13)}
        "Sysmon 通道在场，已纳入抽样（1/3/7/11/12/13）。"
    } catch { "Sysmon 通道不在场，跳过（不计错误）。" }
    foreach ($q in $queries) {
        foreach ($id in $q.Ids) {
            "=== $($q.Log) EventID $id（最近 50 条） ==="
            try {
                $events = @(Get-WinEvent -FilterHashtable @{LogName=$q.Log; Id=$id} -MaxEvents 50 -ErrorAction Stop)
                "命中数（上限 50）: $($events.Count)"
                if ($events.Count -gt 0) {
                    "覆盖时间窗（旧->新）: $($events[-1].TimeCreated) .. $($events[0].TimeCreated)（最近 50 条上限，窗外事件未采）"
                }
                foreach ($e in $events) {
                    $msg = ($e.Message -replace "\s+", " ")
                    if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) + "...(截断)" }
                    "$($e.TimeCreated) ID=$($e.Id) Provider=$($e.ProviderName) $msg"
                }
            } catch {
                $logEnabled = $true
                try { $logEnabled = (Get-WinEvent -ListLog $q.Log -ErrorAction Stop).IsEnabled } catch {}
                if (-not $logEnabled) {
                    "事件日志 $($q.Log) 已禁用（默认状态），无事件可采，不计错误。"
                } elseif ($_.Exception.Message -match "No events were found|找不到|未找到|不存在|No events|没有事件") {
                    "无此事件。"
                } else {
                    "COLLECT-ERROR: Get-WinEvent $($q.Log)/$id $($_.Exception.Message)"
                }
            }
        }
    }
} 300
Capture "40-suspicious-files" {
    # deep33 A5：流式逐条输出，超时 partial 有已扫部分；
    # 不跟 junction。
    $exts = @("*.exe","*.dll","*.bat","*.cmd","*.ps1","*.vbs","*.js","*.scr","*.jar","*.pcap","*.pcapng")
    $script:SuspCount = 0
    $scanErr = @()
    foreach ($root in @((Get-ProfilesDirectory), (Get-ProgramDataPath))) {
        if ($root -and (Test-Path $root) -and $script:SuspCount -le 5000) {
            "--- 扫描 $root（已命中 $($script:SuspCount)） ---"
            Get-ChildItem -Path $root -Recurse -File -Force -Attributes !ReparsePoint -Include $exts -ErrorVariable +scanErr -ErrorAction SilentlyContinue |
                Select-Object -First (5001 - $script:SuspCount) |
                ForEach-Object {
                    $script:SuspCount++
                    if ($script:SuspCount -le 5000) {
                        "$($_.FullName) $($_.Length) $($_.LastWriteTime)"
                    }
                }
        }
    }
    "可疑便携文件命中数: $($script:SuspCount)"
    $suspSplit = Split-ScanErrors $scanErr
    if ($suspSplit.Info -gt 0) { "INFO: 可疑文件扫描受保护系统目录 $($suspSplit.Info) 项访问拒绝（预期缺面，不计错误）" }
    if ($suspSplit.Error -gt 0) { "COLLECT-ERROR: 可疑文件枚举 $($suspSplit.Error) 项不可读（Users/场景目录，清单不完整）: $($suspSplit.Samples -join '; ')" }
    if ($script:SuspCount -gt 5000) {
        "COLLECT-ERROR: （超过上限 5000，只列前 5000 条，截断明示）（退出码 6）"
    }
} 300

Capture "41a-extra-surfaces" {
    "当前运行账户（token）: $((Get-TokenIdentity).Name)（以下当前用户 Startup/HKCU 面为该账户）"
    # deep30 B-P2 诊断缺口补采（只读）
    "=== Startup 文件夹内容（公共+当前用户+各用户） ==="
    $startupDirs = @(
        (Join-Path (Get-ProgramDataPath) "Microsoft\Windows\Start Menu\Programs\StartUp"),
        (Join-Path (Get-AppDataPath) "Microsoft\Windows\Start Menu\Programs\Startup")
    )
    $suErr = @()
    Get-ChildItem (Get-ProfilesDirectory) -Directory -ErrorVariable +suErr -ErrorAction SilentlyContinue |
        ForEach-Object { $startupDirs += (Join-Path $_.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") }
    foreach ($dir in ($startupDirs | Select-Object -Unique)) {
        if (Test-Path $dir) {
            "--- $dir ---"
            $suItems = @(Get-ChildItem $dir -Force -ErrorVariable +suErr -ErrorAction SilentlyContinue)
            $suItems | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize -Wrap
            # deep38 P2：Startup .lnk 目标解析（只读
            # WScript.Shell CreateShortcut，不执行）
            foreach ($lnk in ($suItems | Where-Object { $_.Extension -ieq ".lnk" })) {
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    $sc = $shell.CreateShortcut($lnk.FullName)
                    "Startup 快捷方式: $($lnk.FullName) -> Target=$($sc.TargetPath) Arguments=$($sc.Arguments) WorkingDirectory=$($sc.WorkingDirectory)"
                } catch { "COLLECT-ERROR: Startup .lnk 目标解析失败 $($lnk.FullName): $($_.Exception.Message)" }
            }
        } else { "Startup 目录不存在: $dir" }
    }
    if ($suErr.Count -gt 0) { "COLLECT-ERROR: Startup 枚举 $($suErr.Count) 项不可读" }
    "=== 文件 ACL（Public/Users/ProgramData） ==="
    foreach ($p in @((Get-PublicPath), (Get-ProfilesDirectory), (Get-ProgramDataPath))) {
        if ($p -and (Test-Path $p)) {
            "--- icacls $p ---"
            icacls $p
            Check-Native "icacls $p"
        }
    }
    "=== Windows Update 最近安装/扫描时间（本地注册表） ==="
    foreach ($k in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Detect",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\UX\Settings"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
    "=== SCHANNEL 子键树（Protocols/Ciphers/Hashes/KeyExchangeAlgorithms） ==="
    Reg-Tree "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"
    "=== DHCPv6 / failover / 保留 ==="
    # deep42 A-P2-1: same workgroup guard as item 22 DHCP
    if ((Domain-Workgroup-Skip "DHCPv6 面") -and (Service-Exists "DHCPServer") -eq $false) {
        "工作组且无 DHCPServer 服务（RSAT 模块在场不触发 DHCPv6/failover 查询），DHCPv6 面跳过。"
    } elseif (Has-Cmd "Get-DhcpServerv6Scope") {
        try { Get-DhcpServerv6Scope -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: Get-DhcpServerv6Scope $($_.Exception.Message)" }
        if (Has-Cmd "Get-DhcpServerv4Failover") {
            try { Get-DhcpServerv4Failover -ErrorAction Stop | Format-List * }
            catch { "COLLECT-ERROR: DHCP failover 查询失败: $($_.Exception.Message)" }
        }
        if (Has-Cmd "Get-DhcpServerv4Scope") {
            try {
                Get-DhcpServerv4Scope -ErrorAction Stop | ForEach-Object {
                    "--- 作用域 $($_.ScopeId) 保留 ---"
                    try { Get-DhcpServerv4Reservation -ScopeId $_.ScopeId -ErrorAction Stop | Format-List * }
                    catch { "COLLECT-ERROR: DHCP 作用域 $($_.ScopeId) 保留查询失败: $($_.Exception.Message)" }
                }
            } catch { "COLLECT-ERROR: DHCP 保留枚举 $($_.Exception.Message)" }
        }
    } elseif ((Service-Exists "DHCPServer") -eq $true) {
        "COLLECT-ERROR: DHCPServer 服务存在但 DhcpServer 模块不在场，DHCPv6/failover 面全盲"
    } elseif ($null -eq (Service-Exists "DHCPServer")) {
        "COLLECT-ERROR: DHCPServer 服务存在性无法确认（无权限≠不存在），DHCPv6/failover 判定不完整"
    } else { "无 DHCPServer 服务，DHCPv6/failover 跳过。" }
    # deep31 B-P2-9：41 拆 41a/41b，单项不再 300s 塞全部面
} 300
Capture "41b-browser-ad-surfaces" {
    "=== 浏览器策略子键树（ExtensionInstallForcelist 等） ==="
    foreach ($k in @(
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
    )) { Reg-Tree $k }
    "=== AD OU 与 GPO 链接全貌 ==="
    $wgSkip = Domain-Workgroup-Skip "OU/GPO 链接面"
    if ($wgSkip) { $wgSkip }
    elseif (Has-Cmd "Get-ADOrganizationalUnit") {
        try {
            $ous = @(Get-ADOrganizationalUnit -Filter * -ResultSetSize 5000 -Properties gPLink, gPOptions, LinkedGroupPolicyObjects -ErrorAction Stop)
            "OU 总数: $($ous.Count)"
            if ($ous.Count -ge 5000) { "COLLECT-ERROR: OU 枚举达 5000 上限，可能截断。（退出码 6）" }
            $ous | Select-Object -First 200 Name, DistinguishedName, gPLink, gPOptions, LinkedGroupPolicyObjects | Format-List *
            if ($ous.Count -gt 200) { "COLLECT-ERROR: （OU 超过 200 只列前 200，截断明示）（退出码 6）" }
            "--- 域根 GPO 链接 ---"
            try {
                $rootDn = (Get-ADDomain -ErrorAction Stop).DistinguishedName
                Get-ADObject -Identity $rootDn -Properties gPLink, gPOptions -ErrorAction Stop |
                    Select-Object Name, DistinguishedName, gPLink, gPOptions | Format-List *
            } catch { "COLLECT-ERROR: 域根 gPLink 查询 $($_.Exception.Message)" }
            "--- 站点容器 GPO 链接 ---"
            try {
                $cfgNc = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
                $sitesDn = "CN=Sites,$cfgNc"
                Get-ADObject -Identity $sitesDn -Properties gPLink, gPOptions -ErrorAction Stop |
                    Select-Object Name, DistinguishedName, gPLink, gPOptions | Format-List *
                if (Has-Cmd "Get-ADReplicationSite") {
                    foreach ($site in @(Get-ADReplicationSite -Filter * -ErrorAction Stop)) {
                        "--- 站点 $($site.Name) ---"
                        try {
                            Get-ADObject -Identity $site.DistinguishedName -Properties gPLink, gPOptions -ErrorAction Stop |
                                Select-Object Name, DistinguishedName, gPLink, gPOptions | Format-List *
                        } catch { "COLLECT-ERROR: 站点 $($site.Name) gPLink 查询 $($_.Exception.Message)" }
                    }
                }
            } catch { "COLLECT-ERROR: 站点容器 gPLink 查询 $($_.Exception.Message)" }
        } catch { "COLLECT-ERROR: Get-ADOrganizationalUnit $($_.Exception.Message)" }
    } else { Domain-Missing-Module-Text "OU/GPO 链接面" }
    "=== LAPS / gMSA / AD CS 面（存在性与策略，不读密码） ==="
    foreach ($k in @(
        "HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd",
        "HKLM:\SOFTWARE\Microsoft\Policies\LAPS",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LAPS"
    )) {
        "=== $k ==="
        Reg-Values $k
    }
    $wgSkip2 = Domain-Workgroup-Skip "gMSA 面"
    if ($wgSkip2) { $wgSkip2 }
    elseif (Has-Cmd "Get-ADServiceAccount") {
        try {
            $gmsas = @(Get-ADServiceAccount -Filter * -ResultSetSize 5000 -ErrorAction Stop)
            "gMSA 总数: $($gmsas.Count)"
            if ($gmsas.Count -ge 5000) { "COLLECT-ERROR: gMSA 枚举达 5000 上限，可能截断。（退出码 6）" }
            $gmsas | Format-List Name, SamAccountName, Enabled, PrincipalsAllowedToRetrieveManagedPassword
        }
        catch { "COLLECT-ERROR: Get-ADServiceAccount $($_.Exception.Message)" }
    } else { Domain-Missing-Module-Text "gMSA 面" }
    Svc-Probe "CertSvc"
    if (Has-Cmd "Get-CACertificate") { "PSPKI Get-CACertificate 在场（AD CS 管理模块已装）。" }
    else { "Get-CACertificate 不在场（无 PSPKI 模块，AD CS 面以 CertSvc 服务存在性为准）。" }
} 300

Capture "42-persistence-extra" {
    "当前运行账户（token）: $((Get-TokenIdentity).Name)（以下 HKCU/屏保面为该账户 hive）"
    # deep31 B-P2-5：持久化盲区补采（只读）
    "=== 其他用户已加载 hive Run/RunOnce/屏保（HKU） ==="
    $hkuErr = @()
    $loadedSids = @()
    foreach ($hive in (Get-ChildItem "Registry::HKEY_USERS" -ErrorVariable +hkuErr -ErrorAction SilentlyContinue)) {
        $sid = $hive.PSChildName
        # deep43 A-P2-8: Entra ID hives are S-1-12-1-*
        if ($sid -match '^S-1-(5-21|12-1)-' -and $sid -notmatch '_Classes$') {
            $loadedSids += $sid
            foreach ($rel in @("SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                               "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                               "Control Panel\Desktop")) {
                $k = "Registry::HKEY_USERS\$sid\$rel"
                if (Test-Path $k) { "--- HKU\$sid\$rel ---"; Reg-Values $k }
            }
            $clsidK = "Registry::HKEY_USERS\$sid\Software\Classes\CLSID"
            if (Test-Path $clsidK) {
                $n = 0
                foreach ($sub in (Get-ChildItem $clsidK -ErrorVariable +hkuErr -ErrorAction SilentlyContinue)) {
                    foreach ($srv in @("InprocServer32","LocalServer32")) {
                        $srvPath = Join-Path $sub.PSPath $srv
                        if (Test-Path $srvPath) {
                            $props = Get-ItemProperty -Path $srvPath -ErrorVariable +hkuErr -ErrorAction SilentlyContinue
                            if ($props -and $props.'(default)') {
                                $n++
                                if ($n -le 200) { "HKU\$sid CLSID $($sub.PSChildName)\$srv = $($props.'(default)')" }
                            }
                        }
                    }
                }
                "HKU\$sid CLSID 服务器条目数: $n"
                if ($n -gt 200) { "COLLECT-ERROR: HKU\$sid CLSID 超过 200 只列前 200，截断明示（清单不完整，退出码 6）" }
            }
        }
    }
    "已加载用户 hive SID: $($loadedSids -join ', ')"
    "未加载 profile 清单（其 Run/CLSID 面未采，人工核对）:"
    try {
        Get-CimInstance Win32_UserProfile -ErrorAction Stop |
            Select-Object LocalPath, SID, Loaded, LastUseTime | Format-List *
    } catch { "COLLECT-ERROR: Win32_UserProfile $($_.Exception.Message)" }
    if ($hkuErr.Count -gt 0) { "COLLECT-ERROR: HKU 枚举 $($hkuErr.Count) 项不可读（清单不完整）" }
    "=== 屏保 SCRNSAVE.EXE（当前用户） ==="
    Reg-Values "HKCU:\Control Panel\Desktop"
    "=== 根 CA 存储（LocalMachine\Root，非 Microsoft 颁发者标出） ==="
    try {
        foreach ($cert in (Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop)) {
            $flag = if ($cert.Issuer -notmatch "Microsoft") { " [非 Microsoft 颁发者，人工核对]" } else { "" }
            "RootCA Subject=$($cert.Subject) Issuer=$($cert.Issuer) Thumbprint=$($cert.Thumbprint) NotAfter=$($cert.NotAfter)$flag"
        }
    } catch { "COLLECT-ERROR: 根 CA 存储 $($_.Exception.Message)" }
    "=== 服务 ServiceDll / FailureActions / FailureCommand ==="
    $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services"
    $svcErr2 = @()
    foreach ($sub in (Get-ChildItem $svcKey -ErrorVariable +svcErr2 -ErrorAction SilentlyContinue)) {
        $params = Join-Path $sub.PSPath "Parameters"
        if (Test-Path $params) {
            $props = Get-ItemProperty -Path $params -ErrorVariable +svcErr2 -ErrorAction SilentlyContinue
            if ($props -and $props.ServiceDll) {
                "$($sub.PSChildName): ServiceDll=$($props.ServiceDll)"
            }
        }
        $props2 = Get-ItemProperty -Path $sub.PSPath -ErrorVariable +svcErr2 -ErrorAction SilentlyContinue
        if ($props2 -and $props2.FailureActions) {
            "$($sub.PSChildName): FailureActions 存在（$($props2.FailureActions.Count) 字节）"
        }
        # deep38 P2：服务 FailureCommand（失败时执行命令，
        # 持久化/提权面，旧口径只记 FailureActions 存在性）
        if ($props2 -and $props2.FailureCommand) {
            "$($sub.PSChildName): FailureCommand=$($props2.FailureCommand)"
        }
    }
    if ($svcErr2.Count -gt 0) { "COLLECT-ERROR: 服务键枚举 $($svcErr2.Count) 项不可读（ServiceDll 清单不完整）" }
    "=== LSA Authentication/Security/Notification Packages ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    "=== BITS 任务（全用户） ==="
    # deep43 A-P2-9: Get-BitsTransfer may start BITS;
    # only query when already running
    $bitsErr = @()
    $bitsSvc = Get-Service -Name BITS -ErrorVariable +bitsErr -ErrorAction SilentlyContinue
    if (-not $bitsSvc -and $bitsErr.Count -gt 0 -and
        -not (Test-NotFoundError $bitsErr[0])) {
        "COLLECT-ERROR: BITS 服务状态查询失败（未知≠不存在）: $($bitsErr[0].Exception.Message)"
    }
    if (-not (Has-Cmd "Get-BitsTransfer")) {
        "COLLECT-ERROR: Get-BitsTransfer 不可用（BITS 面全盲，模块缺失）"
    } elseif (-not $bitsSvc -or $bitsSvc.Status -ne "Running") {
        "INFO: BITS 服务未运行，BITS 任务查询跳过（不拉起服务，只读守卫）。"
    } else {
        try { Get-BitsTransfer -AllUsers -ErrorAction Stop | Format-List DisplayName, JobState, OwnerAccount, TransferType, FileList }
        catch { "COLLECT-ERROR: Get-BitsTransfer $($_.Exception.Message)" }
    }
    "=== 凭据提供程序 ==="
    $cpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers"
    $cpErr = @()
    $cpExists = Test-Path $cpKey -ErrorVariable +cpErr -ErrorAction SilentlyContinue
    if ($cpExists) {
        Get-ChildItem $cpKey -ErrorVariable +cpErr -ErrorAction SilentlyContinue | ForEach-Object {
            $props = Get-ItemProperty -Path $_.PSPath -ErrorVariable +cpErr -ErrorAction SilentlyContinue
            "CredentialProvider $($_.PSChildName) = $($props.'(default)')"
        }
        if ($cpErr.Count -gt 0) { "COLLECT-ERROR: 凭据提供程序枚举 $($cpErr.Count) 项不可读（清单不完整）: $($cpErr[0].Exception.Message)" }
    } elseif ($cpErr.Count -gt 0) {
        "COLLECT-ERROR: Credential Providers 键存在性无法确认（ACL 拒绝≠不存在）: $($cpErr[0].Exception.Message)"
    } else { "COLLECT-ERROR: Credential Providers 键不存在（凭据提供程序面全盲）" }
    "=== Winsock LSP 目录 ==="
    netsh winsock show catalog
    Check-Native "netsh winsock show catalog"
} 300

Capture "43-extra-diagnostics-2" {
    # deep35 A-P2-4：诊断缺口补采（只读）
    "=== whoami /all ==="
    whoami /all
    Check-Native "whoami /all"
    "=== PATH 环境（Machine/User/Process） ==="
    foreach ($scope in @("Machine","User","Process")) {
        try { "PATH[$scope] = $([Environment]::GetEnvironmentVariable('Path', $scope))" }
        catch { "COLLECT-ERROR: PATH[$scope] 读取失败: $($_.Exception.Message)" }
    }
    "=== WDAC / Code Integrity 策略 ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy"
    $ciDir = Join-Path (Get-SystemRootPath) "System32\CodeIntegrity\CiPolicies\Active"
    if (Test-Path $ciDir) {
        $ciErr = @()
        Get-ChildItem $ciDir -File -ErrorVariable +ciErr -ErrorAction SilentlyContinue |
            Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize -Wrap
        if ($ciErr.Count -gt 0) { "COLLECT-ERROR: CiPolicies 枚举 $($ciErr.Count) 项不可读" }
    } else { "CiPolicies\Active 目录不存在（无 WDAC 部署策略）。" }
    "=== bcdedit /enum（只读） ==="
    bcdedit /enum
    Check-Native "bcdedit /enum"
    "=== HKLM\SOFTWARE\Microsoft\Ole ==="
    Reg-Values "HKLM:\SOFTWARE\Microsoft\Ole"
    # deep38 P2：执行策略各作用域（只读，不改策略）
    "=== Get-ExecutionPolicy -List ==="
    try { Get-ExecutionPolicy -List -ErrorAction Stop | Format-Table Scope, ExecutionPolicy -AutoSize -Wrap }
    catch { "COLLECT-ERROR: Get-ExecutionPolicy -List $($_.Exception.Message)" }
}

Capture "44-diagnostics-3" {
    # deep36 A-P1: diagnostic blind spots (read-only)
    "=== kernel drivers (Win32_SystemDriver) ==="
    try {
        Get-CimInstance Win32_SystemDriver -ErrorAction Stop |
            Select-Object Name, DisplayName, State, StartMode, PathName |
            Format-Table -AutoSize -Wrap
    } catch { "COLLECT-ERROR: Win32_SystemDriver $($_.Exception.Message)" }
    "=== AppLocker effective policy ==="
    if (Has-Cmd "Get-AppLockerPolicy") {
        try {
            $alp = Get-AppLockerPolicy -Effective -ErrorAction Stop
            $alp.RuleCollections | ForEach-Object {
                "AppLocker $($_.RuleCollectionType) Enforcement=$($_.EnforcementMode) Rules=$(@($_.Rules).Count)"
            }
        } catch { "COLLECT-ERROR: Get-AppLockerPolicy $($_.Exception.Message)" }
    } elseif (Test-HomeEdition) {
        "INFO: Get-AppLockerPolicy unavailable on Home edition (expected absent), not an error."
    } else { "COLLECT-ERROR: Get-AppLockerPolicy unavailable (AppLocker face blind, module missing)" }
    "=== SRP registry ==="
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
    "=== DeviceGuard/HVCI registry ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"
    "=== LSA RunAsPPL / Credential Guard ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    "=== LDAP signing / channel binding / NTLM ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
    "=== Kerberos encryption types ==="
    Reg-Values "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters"
    "=== DoH / DNS client policy ==="
    Reg-Values "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
    "=== WinHTTP / IE proxy ==="
    netsh winhttp show proxy
    Check-Native "netsh winhttp show proxy"
    Reg-Values "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
    Reg-Values "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    "=== route / ARP ==="
    try { Get-NetRoute -ErrorAction Stop | Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric | Format-Table -AutoSize -Wrap }
    catch { "COLLECT-ERROR: Get-NetRoute $($_.Exception.Message)" }
    arp -a
    Check-Native "arp -a"
    "=== machine cert store inventory (no private keys) ==="
    try {
        Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop |
            Select-Object Subject, Issuer, NotAfter, Thumbprint, HasPrivateKey |
            Format-Table -AutoSize -Wrap
    } catch { "COLLECT-ERROR: Cert LocalMachine My $($_.Exception.Message)" }
    "=== VSS shadow copies ==="
    # deep43 A-P2-9: vssadmin would start the VSS service;
    # only query when already running (read-only guard)
    $vssErr = @()
    $vssSvc = Get-Service -Name VSS -ErrorVariable +vssErr -ErrorAction SilentlyContinue
    if (-not $vssSvc -and $vssErr.Count -gt 0 -and
        -not (Test-NotFoundError $vssErr[0])) {
        "COLLECT-ERROR: VSS 服务状态查询失败（未知≠不存在）: $($vssErr[0].Exception.Message)"
    }
    if ($vssSvc -and $vssSvc.Status -eq "Running") {
        vssadmin list shadows
        Check-Native "vssadmin list shadows"
    } else {
        "INFO: VSS 服务未运行，shadow copies 查询跳过（不拉起服务，只读守卫）。"
    }
    "=== crash dump / DEP / ASLR ==="
    Reg-Values "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl"
    if (Has-Cmd "Get-ProcessMitigation") {
        try { Get-ProcessMitigation -System -ErrorAction Stop | Format-List * }
        catch { "COLLECT-ERROR: Get-ProcessMitigation $($_.Exception.Message)" }
    } else { "COLLECT-ERROR: Get-ProcessMitigation unavailable (mitigation face blind, module missing)" }
    "=== Defender CFA / network protection / PUA ==="
    if (Has-Cmd "Get-MpPreference") {
        try {
            Get-MpPreference -ErrorAction Stop |
                Select-Object EnableControlledFolderAccess, EnableNetworkProtection, PUAProtection, AttackSurfaceReductionRules_Actions, ExclusionIpAddress, AttackSurfaceReductionOnlyExclusions, ControlledFolderAccessAllowedApplications |
                Format-List *
        } catch { "COLLECT-ERROR: Get-MpPreference subset $($_.Exception.Message)" }
    } elseif ((Service-Exists "WinDefend") -eq $true) {
        "COLLECT-ERROR: WinDefend present but Get-MpPreference unavailable (Defender preference subset blind)"
    } elseif ($null -eq (Service-Exists "WinDefend")) {
        "COLLECT-ERROR: WinDefend existence unknown (unknown is not no-AV), Defender preference subset incomplete"
    } else { "INFO: Get-MpPreference unavailable and confirmed no WinDefend service (third-party AV expected absent), not an error." }
} 300

# deep20 P2-11：单项 ERROR/超时/写盘失败影响退出码（6），
# 不再恒 0 正常（旧口径靠人工看索引，漏看即误报收全）。
# deep37 A-P2：.partial 清理前移到 summary 生成前，
# summary 与包一致（旧口径 summary 报残留后才删，包内
# 无残留但 summary 称 COLLECT-ERROR，或反之）
$script:TempRemains = @(Get-ResidualSensitiveTemp)
if ($script:TempRemains.Count -gt 0) {
    Write-Host "警告：未脱敏临时文件残留（$($script:TempRemains -join ', ')），可能被超时孤儿进程占用，退出码 6，请手动删除 %TEMP% 下这些文件。" -ForegroundColor Yellow
}
Get-ChildItem $outDir -Filter ".partial-*.txt" -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
$script:PartialRemains = @(Get-ChildItem $outDir -Filter ".partial-*.txt" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.Name })
if ($script:PartialRemains.Count -gt 0) {
    Write-Host "警告：.partial 残留仍在（$($script:PartialRemains -join ', ')），将随包保留，退出码 6。" -ForegroundColor Yellow
}
$script:ErrorCount = @($script:CaptureIndex | Where-Object { $_.HasError -or -not $_.WriteOk }).Count
if ($script:PartialRemains.Count -gt 0) { $script:ErrorCount += 1 }
if ($script:TempRemains.Count -gt 0) { $script:ErrorCount += 1 }
# deep28 B-P2-6：scenario/ReadMe 入包失败或超限计入退出码
$script:ErrorCount += @($script:ScenarioCopyResults | Where-Object { $_ -match '入包失败|超过 1MB|COLLECT-ERROR:' }).Count
$script:ErrorCount += $script:ManifestErrorCount
if ($script:NonAdminContinued) { $script:ErrorCount += 1 }
if ($script:CaptureCimDegraded) { $script:ErrorCount += 1 }
if ($script:AclResult -match '^COLLECT-ERROR:') { $script:ErrorCount += 1 }
# deep36 A-P1: ConstrainedLanguageMode explicit + exit 6
$script:LanguageMode = "$($ExecutionContext.SessionState.LanguageMode)"
# deep45 A-P2 B-5: non-FullLanguage exits early (exit 6)
# before collection; no dead ErrorCount increment here
# deep29 B-P2-22：summary 索引含 secedit/gpo/gpresult/scenario 副本
$extraIndex = @()
foreach ($extra in @("secedit-export.inf", "gpo-report-all.xml", "gpresult.xml")) {
    $ep = Join-Path $outDir $extra
    if (Test-Path $ep) {
        $extraIndex += "  $extra  $((Get-Item $ep).Length) 字节"
    } else {
        $extraIndex += "  $extra  （未生成/模块不在场）"
    }
}
foreach ($sc in (Get-ChildItem $outDir -Filter "00-*" -ErrorAction SilentlyContinue)) {
    if ($sc.Name -ne "00-summary.txt") {
        $extraIndex += "  $($sc.Name)  $($sc.Length) 字节"
    }
}
$indexLines = ($script:CaptureIndex | ForEach-Object {
    $mark = ""
    if (-not $_.WriteOk) { $mark = " [写盘失败]" }
    elseif ($_.HasError) { $mark = " [含 ERROR 行]" }
    "  $($_.Name).txt  $($_.Bytes) 字节$mark"
}) -join "`n"
# deep25 B-P2-2：脚本版本/哈希/PSVersion/OS 进 summary，
# 模式文案按 OS 区分 Win11/Server（旧恒称 Server）
$scriptHash = ""
try { $scriptHash = (Get-FileHash $MyInvocation.MyCommand.Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $scriptHash = "(无法计算)" }
$osCaption = ""; $osBuild = ""
try {
    $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $osCaption = $osInfo.Caption; $osBuild = $osInfo.BuildNumber
} catch {}
$modeText = if ($osCaption -match "Server") {
    "只读收集（Server 暂无可运行 ccs-audit 产物；不要把 Linux .com 拷进 Server 试跑）"
} elseif ($osCaption -match "Windows 11|Windows 10") {
    "只读收集（Win11 代 Server 只验诊断面，验不了 Server fix 收敛；.com 是 Linux 产物不要试跑）"
} else {
    "只读收集（.com 是 Linux 产物，不要在 Windows 试跑）"
}
$scenarioLines = ($script:ScenarioCopyResults | ForEach-Object { "  $_" }) -join "`n"
$manifestLines = ($script:ManifestResults | ForEach-Object { "  $_" }) -join "`n"
$tempLine = if ($script:TempRemains.Count -gt 0) {
    "COLLECT-ERROR: 未脱敏临时文件残留（超时孤儿可能仍在写）: $($script:TempRemains -join ', ')（在 %TEMP% 下，请手动删除，勿转发）"
} else { "未脱敏临时文件残留复扫: 无" }
$partialLine = if ($script:PartialRemains.Count -gt 0) {
    "COLLECT-ERROR: 打包前仍有 .partial 残留（$($script:PartialRemains -join ', ')），可能被残留进程占用"
} else { "打包前 .partial 残留: 无" }
$worstText = Format-Elapsed ([TimeSpan]::FromSeconds($script:CaptureWorstSec))
# deep31 B-P1-5：summary 点名含 ERROR/未采面项
$errorItemNames = @($script:CaptureIndex | Where-Object { $_.HasError -or -not $_.WriteOk } |
    ForEach-Object { $_.Name })
$nonCaptureErrors = @()
if ($script:PartialRemains.Count -gt 0) { $nonCaptureErrors += ".partial残留" }
if ($script:TempRemains.Count -gt 0) { $nonCaptureErrors += "未脱敏临时残留" }
$nonCaptureErrors += @($script:ScenarioCopyResults | Where-Object { $_ -match '入包失败|超过 1MB|COLLECT-ERROR:' } | ForEach-Object { "scenario/ReadMe: $_" })
if ($script:ManifestErrorCount -gt 0) { $nonCaptureErrors += "manifest/artifact($($script:ManifestErrorCount))" }
if ($script:NonAdminContinued) { $nonCaptureErrors += "非管理员继续" }
if ($script:CaptureCimDegraded) { $nonCaptureErrors += "CIM追踪降级" }
if ($script:AclResult -match '^COLLECT-ERROR:') { $nonCaptureErrors += "报告目录ACL未收紧" }
$errorItemsLine = if ($errorItemNames.Count -gt 0 -or $nonCaptureErrors.Count -gt 0) {
    (@($errorItemNames) + @($nonCaptureErrors)) -join ", "
} else { "（无）" }
$summary = @"
vm-test-collect 报告
主机: $hostName
时间: $stamp
管理员身份: $isAdmin
当前运行账户（token）: $($script:TokenIdentity) SID=$($script:TokenSid)（HKCU 相关面为该账户 hive，提权账户≠场景用户时 HKCU 判定不代表场景用户；当前账户勿删/勿摘管理员）
收集脚本版本: $($script:CollectorVersion)
收集脚本 SHA256: $scriptHash
PowerShell 版本: $($PSVersionTable.PSVersion)
LanguageMode: $($script:LanguageMode)$(if ($script:LanguageMode -ne "FullLanguage") { " COLLECT-ERROR: 非 FullLanguage，.NET 调用受限收集不完整（退出码 6）" })
收集项数: $($script:CaptureIndex.Count)/$($script:CaptureTotal)
操作系统: $osCaption (Build $osBuild)
模式: $modeText
scenario/ReadMe 入包结果:
$scenarioLines
manifest/artifact 组装检查:
$manifestLines
$($script:AclResult)
$($script:OperatorAclNote)
$(if ($script:EnvHostMismatch) { "警告: COMPUTERNAME 环境变量与 MachineName 不一致，诊断路径/主机名以注册表/token 为准（env 可能被污染）" })
$partialLine
$tempLine
job 等待上界（各单项超时之和，不含 CIM 枚举/杀树/打包开销）: $worstText（共 $($script:CaptureTotal) 项，单项 120s/长项 300s 档，典型数分钟）
CIM 追踪降级: $(if ($script:CaptureCimDegraded) { 'COLLECT-ERROR: CIM 子进程枚举失败/超时，job PID 追踪跳过（超时只 Stop-Job）' } else { '无' })
jobPid 取不到项（记录，快 job 已退出属良性竞态）: $(if ($script:CaptureJobPidMiss.Count -gt 0) { $script:CaptureJobPidMiss -join ', ' } else { '无' })
基线 diff 核对范围: 00-baseline-diff 核 authorized_users/admins/required_services/prohibited_items 四键 + expected_* 九个特权组期望键与本机对照；deep47 另对无消费键/Linux 面键逐键警告并给已采集面存在性对照行；其余 scenario 键只做解析/未知键/空值警告。脱敏表 deep48 补双词标签、sk_live_/whsec_/SG./npm_/pypi-/dckr_pat_ 裸令牌与 PGP/STATIC KEY/ppk/DPAPI 前缀；deep49 补 ASIA/xapp-/Telegram/.pgpass/#access_token= 形态，旧包回传后按新表复扫。deep49 补采: AD 危险属性/计算机/AdminSDHolder/域根 ACL/DCSync、特权组 RID 517/522/525/526/527/553/578/580、DNS 转发器/缓存/阻止列表/速率限制/区域记录（逐区上限 200）、DHCP 逐作用域选项/过滤器/v6 选项、OU/域根/站点 gPLink、事件 4722/4724/4726/4728/4740/4662/4769/5136/4104 与 Sysmon（在场才采）及每 ID 覆盖时间窗。
说明: 输出完整保存（媒体/防火墙/注册表树有明示上限）；单项失败记录在对应文件里；
未收集密码哈希/私钥/浏览器数据；未主动联网下载（域查询走域网络）、未开隧道；
secedit-export.inf 为安全策略导出，落在报告目录内；00-scenario/ReadMe 为同目录授权清单副本。
敏感面提醒: 包内含全进程命令行、计划任务参数、服务 PathName、账户描述、WMI ActiveScriptEventConsumer.ScriptText、Winlogon 注册表（DefaultPassword 已脱敏）、GPO/gpresult XML（GPP cpassword/DefaultPassword 属性/元素/Name-Data 形态已脱敏、残留校验失败则拒绝入包）、事件日志抽样；命令行 -p/--password=/net user 等手敲凭据形态已逐行脱敏（保留存在性），但非常规写法仍可能残留。SNMP community 值不入包（只记存在/计数/默认名/ACL）；BitLocker 恢复密码已脱敏不入包。deep46 脱敏表新增全角分隔/中文为是/32hex/shadow/bcrypt/DPAPI/Oracle/storepass 族，旧 zip 须按新表复扫。发包前留意。、URL userinfo 密码、Authorization Basic 凭据已脱敏；DigitalProductId/ProductId 不入包。
未采面清单: 浏览器历史/收藏（不读）、密码哈希/私钥（不收）、Windows Update 在线待装（不联网查）、LAPS 密码值（只采策略面）、AD CS 证书内容（只采服务/模块存在性）、SYSVOL GPP XML 内容（只列 Groups.xml 等文件存在性）、取证文件内容（37f 只列 pcap/evtx/dmp 等位置）、证书私钥内容（44 只列主题/颁发者/过期/HasPrivateKey）、BitLocker 恢复密码（38 只记保护器类型）、其他用户 per-user 卸载键（33 只采当前 token HKCU）、NTFS ACL 全量（仅 Public/Users/ProgramData/SYSVOL 等点采）、事件通道全清单（39 只采 Security/System/TaskScheduler/PowerShell 抽样，Sysmon 在场才采，每 ID 最近 50 条并明示时间窗）、DNSSEC 签名密钥/套接字池/cache locking 细节（只采转发器/缓存/阻止列表/速率限制/区域记录上限 200）、DHCP 策略/故障转移细节（只采选项/过滤器面）、IPsec 策略、WLAN 配置文件（不采，含密钥风险）；其余诊断面见文件清单，模块不在场且角色/服务表明应有时对应文件含 COLLECT-ERROR 并升退出码 6。直接关窗/杀进程时 partial 包不保证生成，已采文件留在报告目录。
收集包退出码: 0=正常 1=无法建报告目录 2=参数错/非管理员取消 6=单项 ERROR/超时/写盘失败（包不完整）/中断 partial 包已生成 7=打包失败/重打包失败/summary 写失败/中断 partial 打包失败（发包前先看退出码与本页）。
错误计数（单项 ERROR/写盘失败 + 非单项错误）: $($script:ErrorCount)（大于 0 时退出码 6，见下方索引 [含 ERROR 行]/[写盘失败] 与点名行）
含 ERROR/未采面项（点名）: $errorItemsLine
包大小/SHA256 在打包后才知道，见完成时终端打印的三行（完成/大小/SHA256）；包内本页没有，属正常。
文件清单（大小与成败索引）:
$indexLines
附属文件（secedit/gpo/gpresult/scenario 副本）:
$($extraIndex -join "`n")
"@
if (-not $isAdmin) {
    $summary = "警告: 非管理员身份运行，多项收集可能失败或缺面，建议以管理员身份重跑。`n" + $summary
}
try {
    Set-Content -Path (Join-Path $outDir "00-summary.txt") -Value $summary -Encoding UTF8 -ErrorAction Stop
} catch {
    # deep28 B-P2-6：summary 写失败升退出码 7，不假报正常
    Write-Host "警告：00-summary.txt 写盘失败（$(Safe-ErrMsg $_.Exception.Message)），包不完整，退出码 7。" -ForegroundColor Yellow
    $script:SummaryWriteFailed = $true
}

# .partial 清理已前移至 summary 生成前（deep37）
# deep34 A-P2-3：zip 名复用 outDir 唯一后缀防同秒碰撞覆盖
$bundleLeaf = (Split-Path -Leaf $outDir) + ".zip"
$bundle = Join-Path $bundleDir $bundleLeaf
try {
    # deep36 A-P2: disk precheck before packaging
    try {
        $reportBytes = (Get-ChildItem $outDir -Recurse -File -ErrorAction Stop |
            Measure-Object Length -Sum).Sum
        $drive = Get-PSDrive -Name ([IO.Path]::GetPathRoot($bundleDir).Substring(0,1)) -ErrorAction Stop
        if ($null -eq $drive.Free) {
            # deep37 A-P2：Free 为 null 未知放行并明示
            Write-Host "磁盘预检：可用空间未知（Free 为 null），放行继续打包" -ForegroundColor Yellow
        } elseif ($drive.Free -lt $reportBytes * 2) {
            throw "磁盘可用空间不足（可用 $($drive.Free) 字节，报告 $reportBytes 字节，需 2 倍余量）"
        }
    } catch {
        if ($_.Exception.Message -match '磁盘可用空间不足') { throw }
        Write-Host "警告：打包磁盘预检失败（$(Safe-ErrMsg $_.Exception.Message)），继续尝试打包" -ForegroundColor Yellow
    }
    # deep42 A-P2-6: rescan right before packaging
    $prePackTemp = @(Get-ResidualSensitiveTemp)
    if ($prePackTemp.Count -gt 0) {
        Write-Host "COLLECT-ERROR: 打包前复扫仍有未脱敏临时残留（$($prePackTemp -join ', ')），请手动删除报告目录/%TEMP% 下这些文件，勿转发（打包将被拒绝，退出码 7）" -ForegroundColor Yellow
        try {
            Add-Content -Path (Join-Path $outDir "00-summary.txt") -Value "COLLECT-ERROR: 打包前复扫未脱敏临时残留: $($prePackTemp -join ', ')（报告目录/%TEMP% 下请手动删除，打包将被拒绝）" -Encoding UTF8 -ErrorAction Stop
        } catch {
            Write-Host "COLLECT-ERROR: summary 追加修正行失败（$(Safe-ErrMsg $_.Exception.Message)），summary 与包不一致" -ForegroundColor Yellow
            $script:SummaryWriteFailed = $true
        }
        if ($script:TempRemains.Count -eq 0) { $script:ErrorCount++ }
        $script:TempRemains = $prePackTemp
    }
    Compress-ReportBundle $bundle
    # deep36 A-P1: zip ACL tighten like report dir
    # deep37 A-P2/deep38 P2：打包后修正（zip ACL 失败 /
    # Compress-Archive 平铺重试）追加修正行进 summary
    # 并重打包一次，summary 与包一致；重打包失败升 7
    # （外层 catch exit 7），不假报包完整。
    $packCorrections = @()
    if ($script:CompressFlattened) {
        $script:ErrorCount++
        $packCorrections += "COLLECT-ERROR: Compress-Archive 首次失败后平铺重试成功（已排除 .partial，zip 内为文件平铺结构），单项 ERROR 项数修正为 $($script:ErrorCount)，收集包退出码 6（打包后追加修正行）"
        $script:CompressFlattened = $false
    }
    $zipAclCounted = $false
    if (-not $script:TokenSid) {
        Write-Host "COLLECT-ERROR: 当前用户 SID 未知，zip ACL 未收紧" -ForegroundColor Yellow
        $script:ErrorCount++
        $zipAclCounted = $true
        $packCorrections += "COLLECT-ERROR: 当前用户 SID 未知，zip ACL 未收紧，单项 ERROR 项数修正为 $($script:ErrorCount)，收集包退出码 6（打包后追加修正行）"
    }
    if ($script:TokenSid) {
        $zipAclOut = icacls $bundle /inheritance:r /grant:r "*$($script:TokenSid):F" @script:ZipAclGrants 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Host "COLLECT-ERROR: zip ACL 收紧失败（icacls 退出码 $LASTEXITCODE）: $zipAclOut" -ForegroundColor Yellow
            $script:ErrorCount++
            $zipAclCounted = $true
            $packCorrections += "COLLECT-ERROR: zip ACL 收紧失败（icacls 退出码 $LASTEXITCODE），单项 ERROR 项数修正为 $($script:ErrorCount)，收集包退出码 6（打包后追加修正行）"
        } else {
            Write-Host "zip ACL: 已收紧（当前用户+Administrators+SYSTEM）"
        }
    }
    if ($packCorrections.Count -gt 0) {
        foreach ($corrLine in $packCorrections) {
            Add-Content -Path (Join-Path $outDir "00-summary.txt") -Value $corrLine -Encoding UTF8 -ErrorAction Stop
        }
        # 重打包失败直接抛错升 7（deep38）
        Compress-ReportBundle $bundle
        if ($script:CompressFlattened) {
            # deep45 A-P2 B-5: second flatten also lands
            # in summary, then one final repack
            Write-Host "COLLECT-ERROR: 重打包仍为平铺结构（修正行追加进 summary 后再打包）" -ForegroundColor Yellow
            $script:CompressFlattened = $false
            try {
                Add-Content -Path (Join-Path $outDir "00-summary.txt") -Value "COLLECT-ERROR: 重打包仍为平铺结构（已排除 .partial，zip 内为文件平铺结构），收集包退出码 6（打包后追加修正行）" -Encoding UTF8 -ErrorAction Stop
                Compress-ReportBundle $bundle
                $script:CompressFlattened = $false
            } catch {
                $script:SummaryWriteFailed = $true
                Write-Host "COLLECT-ERROR: 平铺修正行追加/再打包失败（$(Safe-ErrMsg $_.Exception.Message)），退出码 7" -ForegroundColor Yellow
            }
        }
        if ($script:TokenSid) {
            $zipAclOut2 = icacls $bundle /inheritance:r /grant:r "*$($script:TokenSid):F" @script:ZipAclGrants 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Host "COLLECT-ERROR: 重打包后 zip ACL 仍收紧失败（icacls 退出码 $LASTEXITCODE）: $zipAclOut2" -ForegroundColor Yellow
                if (-not $zipAclCounted) { $script:ErrorCount++ }
            }
        }
    }
    $bundleItem = Get-Item $bundle
    $bundleHash = (Get-FileHash $bundle -Algorithm SHA256).Hash
    Write-Host "完成。把这个包发回聊天即可："
    Write-Host "  $bundle"
    Write-Host "  大小 $($bundleItem.Length) 字节，SHA256 $bundleHash"
    if ($script:SummaryWriteFailed) {
        $script:FinalExitCode = 7
    } elseif ($script:ErrorCount -gt 0) {
        Write-Host "警告：$($script:ErrorCount) 项收集含 ERROR/超时/写盘失败，本包不完整（收集包退出码 6），见 00-summary.txt 索引。" -ForegroundColor Yellow
        $script:FinalExitCode = 6
    } else {
        $script:FinalExitCode = 0
    }
    Write-Host "收集包退出码: $($script:FinalExitCode)"
    # deep40 A-P2: sensitive temp cleanup after packaging
    Cleanup-SensitiveTemp
    $script:Completed = $true
} catch {
    $script:Completed = $true
    Write-Host "打包失败（$(Safe-ErrMsg $_.Exception.Message)），报告目录在这里，整个文件夹发回也行：$outDir"
    exit 7
}
} catch {
    # deep36 A-P0：try/catch/finally 顺序（旧 try/finally/
    # catch 为 PowerShell 语法错误，脚本无法解析）
    # deep35 A-P1-1：未捕获异常明示并设退出码 6（partial
    # 将由 finally 打包），不假报 0
    Write-Host "收集异常中断: $(Safe-ErrMsg $_.Exception.Message)（partial 包见上方，退出码 6）" -ForegroundColor Yellow
    if ($script:FinalExitCode -eq 0) { $script:FinalExitCode = 6 }
} finally {
    if (-not $script:Completed) {
        # deep33 A-P2-13：中断（Ctrl-C/可捕获异常）时把已采
        # 部分打包；直接关窗/杀进程 finally 不保证运行。
        Cleanup-SensitiveTemp
        try {
            # deep31 B-P2-4：打包前尽量停 job 子进程，防与打包竞态
            try {
                # deep43 A-P2-7: partial pack kills the full
                # descendant tree (was grandchildren only),
                # CIM enumeration time-bounded
                $kids = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$PID" -OperationTimeoutSec 5 -ErrorAction Stop |
                    Where-Object { $_.Name -in @("powershell.exe","pwsh.exe") })
                if ($kids.Count -gt 0) {
                    $allP = @(Get-CimInstance Win32_Process -OperationTimeoutSec 5 -ErrorAction Stop)
                    $tree = @($kids | ForEach-Object { $_.ProcessId })
                    $grew = $true
                    while ($grew) {
                        $grew = $false
                        foreach ($proc in $allP) {
                            if ($proc.ParentProcessId -in $tree -and $proc.ProcessId -notin $tree) {
                                $tree += $proc.ProcessId; $grew = $true
                            }
                        }
                    }
                    [array]::Reverse($tree)
                    foreach ($treePid in $tree) {
                        Stop-Process -Id $treePid -Force -ErrorAction SilentlyContinue
                    }
                }
            } catch {}
            $doneNames = @($script:CaptureIndex | ForEach-Object { $_.Name })
            $partialFiles = @(Get-ChildItem $outDir -Filter ".partial-*.txt" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
            $inProgress = @($partialFiles | ForEach-Object { $_ -replace '^\.partial-','' -replace '\.txt$','' })
            $partialNote = "警告: 收集被中断，以下为部分报告。进行中未完成项: " +
                ($inProgress -join ", ") +
                "（部分输出在 .partial-*.txt: $($partialFiles -join ', ')）。已完成项: " +
                ($doneNames -join ", ") +
                "`n其余未开始项不在包内；请重跑补全或把本 partial 包发回并说明中断。`n"
            Set-Content -Path (Join-Path $outDir "00-PARTIAL.txt") -Value $partialNote -Encoding UTF8
            $partialBundle = Join-Path $bundleDir ((Split-Path -Leaf $outDir) + "-partial.zip")
            Compress-ReportBundle $partialBundle
            if ($script:TokenSid) {
                $null = icacls $partialBundle /inheritance:r /grant:r "*$($script:TokenSid):F" @script:ZipAclGrants 2>&1
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "COLLECT-ERROR: partial zip ACL 收紧失败（icacls 退出码 $LASTEXITCODE）" -ForegroundColor Yellow
                }
            }
            Write-Host "已打包部分报告（中断打包）: $partialBundle" -ForegroundColor Yellow
            # deep35 A-P1-1：partial 包退出码 6，不假报 0
            $script:FinalExitCode = 6
            Write-Host "收集包退出码: 6（中断 partial 包已生成，不完整）" -ForegroundColor Yellow
        } catch {
            Write-Host "中断打包失败（$(Safe-ErrMsg $_.Exception.Message)），已采部分在报告目录: $outDir" -ForegroundColor Yellow
            $script:FinalExitCode = 7
            Write-Host "收集包退出码: 7（中断 partial 打包失败）" -ForegroundColor Yellow
        }
    }
}
exit $script:FinalExitCode
