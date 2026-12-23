# ef main/engine review batch (2026-12-23)
Fixed: contradiction WARN counted in fix-no-candidate and auto exit codes (+interrupted); auto sets CCS_FIX_MODE and dry-run flag before contradiction scan; Windows eng_read embedded-NUL fail-closed + sb_addn failure; systemd IS_ENABLED empty output is error not disabled (3 test stubs updated to echo enabled/disabled like real systemctl); FreeBSD/OpenBSD RELOAD query error (rc<0) no longer treated as not-running.
Gates: make gcc 0 warnings; serial selftest FAIL 0 / SKIP 20.
Residual: POSIX grandchild pipe timeout, Windows stdin thread UAF, deadline funnel, interactive unselected FAIL exit, auto final-scan handler, triple full scans, eng_read pseudo-file hang, Windows env rebuild speed.
