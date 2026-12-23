# fix-report 2026-12-23cd win-only scenario 键警告补全

审查 P3-4：expected_account/server/print/network_
configuration_operators、expected_hyperv_administrators、
expected_remote_management_users 六键在 Linux 静默无效，
补进 win_only_keys WARN 表。make gcc 0 警告。
