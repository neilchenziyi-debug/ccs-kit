#!/usr/bin/env python3
# test-migrate-conf.py — migrate-conf.py 的自检：跑示例迁移并断言关键输出。
import subprocess, sys, os

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "migrate-conf.py")
EX = os.path.join(HERE, "examples", "old.conf.example")

r = subprocess.run([sys.executable, TOOL, EX], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
out = r.stdout
checks = [
    "[core]" in out,
    "service_allowlist_mode = true" in out,      # yes -> true 归一化
    "local_deb_dir = /opt/debs" in out,
    "[linux.accounts]" in out,
    "expected_users = alice bob carol" in out,
    "[linux.password]" in out,
    "pass_max_days = 60" in out,
    "[linux.firewall]" in out,
    "rules = allow 22/tcp, deny 23/tcp" in out,  # firewall_rules -> rules 改名
    "some_unknown_key" in out and "# L" in out,  # 未知键以注释保留
    "未知键未迁移" in r.stderr,                  # stderr 有提醒
]
for i, ok in enumerate(checks):
    print(("PASS" if ok else "FAIL"), f"migrate-check-{i}")
assert all(checks), "migrate-conf 自检失败"
print(f"migrate-conf selftest: {len(checks)}/{len(checks)} PASS")
