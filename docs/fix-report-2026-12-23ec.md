# ec collector/txn review batch (2026-12-23)

Fresh-context review at 4f27b79, 11 findings, all addressed:
1. ps1 Capture residual throw now caught per-file (replace + continue); bundle excludes .partial-* on first try and zip-entry gate rejects them.
2. sh unverified artifact not executed before explicit run-hash confirmation (interactive); non-interactive = snapshot only, exit 6.
3. txn parent-dir symlink alias: atomic_write and protected_inode_alias check effective landing path against protected gate.
4. Multi-word password redacted to end of line (password is / Chinese copula / sshpass|docker login -p), sh+ps1.
5. sh scenario header tolerates BOM and [ scenario ] spacing, all awk section checks.
6. sh account legal() allows DOMAIN\alice, O'Brien, UTF-8 names.
7. ps1 scenario empty zero-baseline keys exempt like sh; ""/'' and leading-# comment normalized to empty.
8. sh bundle/partial tmp via mktemp exclusive + non-link verify (symlink race closed).
9. sh sudo -v moved before final sha recheck so recheck is adjacent to exec.
10. txn snapshot of link-to-dir/special registers link metadata only (dangling model), restore recreates link.
11. ps1 manifest duplicate-key check counts top-level JSON keys only (scanner, \u decoding), nested/string occurrences no longer false-positive.

Gates: bash -n ok; scenario header/legal + multiword redaction functional tests pass; make gcc 0 warnings; serial selftest FAIL 0 / SKIP 20.
Residual: ps1 changes not executed (no pwsh on box); unverified-artifact gate changes scan-only UX when manifest missing (run-hash prompt).
