# ed Win11 checks_win_a-d review batch (2026-12-23)
Fixed: privileged-group strict-empty/explicit-empty convergence (remove unprotected), operator_user + current-SID fail-closed removal protection, interactive_logon AutoAdminLogon gate + half-config WARN (4 test expectations flipped intentionally), prohibited service stopped+disabled PASS and no repeat disable queue, firewall prohibited verdict before outbound/builtin, proxy PAC fix keeps declared manual proxy, required-feature-not-enabled MANUAL skip reason.
Gates: make gcc 0 warnings; serial selftest FAIL 0 / SKIP 20.
Residual from review (not this batch): CIS baseline per-row reg.exe speed, collector caching, file ACL breadth, DC/GPO gate unification, browser per-user/https/Firefox.
