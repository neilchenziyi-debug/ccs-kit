# fix-report 2026-12-23df pwquality 布尔有效值+PAM 弱化 token

enforce_for_root 旧只查主文件存在：drop-in 单独设置假
FAIL、=0 假 PASS。新 pwquality_bool_effective 主文件+
drop-in 末胜、裸键=1。fix 注释坏值后写主文件。
PAM 行 difok/dictcheck/usercheck/gecoscheck=0 覆盖 conf
好值旧未建模：scan WARN 明示，fix 剥 token（含 profile）。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
