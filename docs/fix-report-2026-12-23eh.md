# eh Win11 CIS registry cache (2026-12-23)
win_cis_baseline scan/fix now whole-key reg query cache per distinct key (147 rows, was per-row reg.exe x3 passes), same model as Server du. Cache only within sweep, released after; rescan re-collects.
Gates: make gcc 0 warnings; serial selftest FAIL 0 / SKIP 20 (see log). Real-machine speed gain unmeasured.
