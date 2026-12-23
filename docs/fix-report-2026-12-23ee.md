# ee config/schema/facts review batch (2026-12-23)
Fixed: register consumed keys in schema (linux.firewall.default_routed, linux.apps.chrome_clear_login_data, linux.desktop.screen_lock_desktops, linux.password_age.warn_days/reset_last_change, windows.password.force_expire_aged, windows.userrights.auto_revoke_nonadmin, [linux.confirm] confirm_<class>_fix x8); allow_guest boolean validation; allow_autologin_user single-value+identifier; facts os-release /usr/lib fallback; win roles/features requires both lines (partial collection no longer zero-role).
Note: runtime restart zeroed ccs-audit binary mid-link; rebuilt and re-verified.
Gates: make gcc 0 warnings; serial selftest FAIL 0 / SKIP 20.
Residual from review: allowlist zero-match fallback identity contradiction, partial parent-profile zip merge, list tokenizer unification, runtime detect/EV validation, EV range table, explicit-profile inherits contradiction, ambient dual-file merge, facts/detect speed.
