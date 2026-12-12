#!/usr/bin/env python3
# migrate-conf.py — 旧 mint-audit.conf（key=value）→ 新 ccs-audit.conf（INI）迁移工具
# 映射依据：docs/config-key-mapping.md（设计文档 §7；语义继承，语法重写）。
# 用法：migrate-conf.py <旧conf> [-o 输出文件]（缺省输出到 stdout）
# 未知键：不丢弃——在输出中以注释形式保留并在 stderr 列出，提醒人工处理。
import sys

# 旧键 -> (新段, 新键, 类型)
MAPPING = {
    "destructive":               ("core", "destructive", "bool"),
    "quarantine_enabled":        ("core", "quarantine_enabled", "bool"),
    "service_allowlist_mode":    ("core", "service_allowlist_mode", "bool"),
    "local_deb_dir":             ("core", "local_deb_dir", "string"),
    "disabled_checks":           ("core", "disabled_checks", "list"),
    "expected_users":            ("linux.accounts", "expected_users", "list"),
    "std_sys_users":             ("linux.accounts", "std_sys_users", "list"),
    "desktop_autologin_users":   ("linux.accounts", "desktop_autologin_users", "list"),
    "remove_unexpected_users":   ("linux.accounts", "remove_unexpected_users", "bool"),
    "known_passwords":           ("linux.accounts", "known_passwords", "list"),
    "pass_max_days":             ("linux.password", "pass_max_days", "int"),
    "pass_min_days":             ("linux.password", "pass_min_days", "int"),
    "pass_warn_age":             ("linux.password", "pass_warn_age", "int"),
    "pass_min_len":              ("linux.password", "pass_min_len", "int"),
    "lockout_attempts":          ("linux.password", "lockout_attempts", "int"),
    "lockout_unlock_time":       ("linux.password", "lockout_unlock_time", "int"),
    "default_new_password":      ("linux.password", "default_new_password", "string"),
    "deny_services":             ("linux.services", "deny_services", "list"),
    "business_allowlist":        ("linux.services", "business_allowlist", "list"),
    "allowlist_services":        ("linux.services", "allowlist_services", "list"),
    "authorized_keys_whitelist": ("linux.ssh", "authorized_keys_whitelist", "list"),
    "max_auth_tries":            ("linux.ssh", "max_auth_tries", "int"),
    "firewall_rules":            ("linux.firewall", "rules", "list"),
    "sysctl_params":             ("linux.sysctl", "params", "list"),
    "file_modes":                ("linux.permissions", "file_modes", "list"),
    "allowed_suid":              ("linux.setuid", "allowed_suid", "list"),
}

BOOL_TRUE = {"1", "true", "yes", "on", "y", "t"}
BOOL_FALSE = {"0", "false", "no", "off", "n", "f", ""}


def norm_bool(v):
    lv = v.strip().lower()
    if lv in BOOL_TRUE:
        return "true"
    if lv in BOOL_FALSE:
        return "false"
    return None


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip().splitlines()[3])
        print("用法: migrate-conf.py <旧conf> [-o 输出文件]")
        return 0 if len(argv) >= 2 else 2
    src = argv[1]
    out_path = None
    if "-o" in argv:
        out_path = argv[argv.index("-o") + 1]

    sections = {}   # section -> [(key, value, lineno)]
    unknown = []    # (lineno, raw line)
    errors = []
    with open(src, encoding="utf-8", errors="replace") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                errors.append(f"{src}:{lineno}: 无 '=' 的行，已跳过: {line}")
                continue
            key, _, val = line.partition("=")
            key, val = key.strip(), val.strip()
            if key not in MAPPING:
                unknown.append((lineno, line))
                continue
            sec, nkey, typ = MAPPING[key]
            if typ == "bool":
                nv = norm_bool(val)
                if nv is None:
                    errors.append(f"{src}:{lineno}: 键 {key} 期望 bool，得到 '{val}'，原样保留")
                    nv = val
                val = nv
            elif typ == "int":
                try:
                    val = str(int(val))
                except ValueError:
                    errors.append(f"{src}:{lineno}: 键 {key} 期望 int，得到 '{val}'，原样保留")
            sections.setdefault(sec, []).append((nkey, val, lineno))

    out = ["# 由 migrate-conf.py 从旧 mint-audit.conf 迁移生成",
           "# 映射表见 docs/config-key-mapping.md；请人工复核后使用。", ""]
    for sec in sorted(sections):
        out.append(f"[{sec}]")
        for nkey, val, _ in sections[sec]:
            out.append(f"{nkey} = {val}")
        out.append("")
    if unknown:
        out.append("# —— 以下旧键无对应新键（未迁移，请人工处理）——")
        for lineno, line in unknown:
            out.append(f"# L{lineno}: {line}")
        out.append("")
    text = "\n".join(out)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    for e in errors:
        print(e, file=sys.stderr)
    for lineno, line in unknown:
        print(f"{src}:{lineno}: 未知键未迁移: {line}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
