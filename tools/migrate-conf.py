#!/usr/bin/env python3
# migrate-conf.py — 旧 mint-audit.conf（key=value）→ 新 ccs-audit.conf（INI）迁移工具
# 映射依据：docs/config-key-mapping.md（设计文档 §7；语义继承，语法重写）。
# 用法：migrate-conf.py <旧conf> [-o 输出文件]（缺省输出到 stdout）
# 未知键：不丢弃——在输出中以注释形式保留并在 stderr 列出，提醒人工处理。
import os
import re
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
BOOL_FALSE = {"0", "false", "no", "off", "n", "f"}  # deep11 A-P2-10：空 bool 不再归一为 false，属解析错误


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
    force = "--force" in argv
    if "-o" in argv:
        oi = argv.index("-o")
        if oi + 1 >= len(argv):
            print("用法: migrate-conf.py <旧conf> [-o 输出文件] [--force]", file=sys.stderr)
            return 2
        out_path = argv[oi + 1]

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
            if any(k == nkey for k, _, _ in sections.get(sec, [])):
                errors.append(f"{src}:{lineno}: 键 {key} 重复出现，拒绝迁移（后写覆写不得静默）")
                continue
            if typ == "bool":
                nv = norm_bool(val)
                if nv is None:
                    errors.append(f"{src}:{lineno}: 键 {key} 期望 bool，得到 '{val}'")
                    continue
                val = nv
            elif typ == "int":
                if not re.fullmatch(r"-?[0-9]+", val):
                    errors.append(f"{src}:{lineno}: 键 {key} 期望 int，得到 '{val}'")
                    continue
                val = str(int(val))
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
    for e in errors:
        print(e, file=sys.stderr)
    for lineno, line in unknown:
        print(f"{src}:{lineno}: 未知键未迁移: {line}", file=sys.stderr)
    # deep11 A-P2-10：解析错误非零退出且不产出输出（旧实现 rc=0 且把
    # 非法值原样写入，脚本无法察觉迁移失败）。
    if errors:
        print(f"migrate-conf: {len(errors)} 个解析错误，未产出输出", file=sys.stderr)
        return 1
    if out_path:
        # 独占创建且不跟随符号链接；--force 才允许覆盖既有普通文件
        # （仍 O_NOFOLLOW，链接目标绝不截断）。
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        flags |= os.O_TRUNC if force else os.O_EXCL
        try:
            fd = os.open(out_path, flags, 0o644)
        except OSError as exc:
            print(f"migrate-conf: 无法创建输出 {out_path}: {exc}"
                  "（已存在时加 --force 覆盖普通文件；符号链接一律拒绝）",
                  file=sys.stderr)
            return 1
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
