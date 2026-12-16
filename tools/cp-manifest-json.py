#!/usr/bin/env python3
"""cp-manifest JSON 生成器（deep9 P2-43 + 用户审查 U6）。

旧实现用 shell printf 拼接 manifest，字段值（产物/配置路径、主机名、
编译器版本、自检摘要等）含引号、反斜杠或换行时会产出非法 JSON 或
错误溯源。本脚本改用 Python json 模块生成，全部字段经环境变量传入
（shell 变量展开不做二次解析，特殊字符原样到达），产物/配置的
sha256 与内嵌条目清单（zip 条目名 + 内容 sha256）也由本脚本计算，
条目名含特殊字符同样安全。

输入（环境变量）：
  CP_ARTIFACT / CP_CONFIG / CP_LABEL   产物路径 / baked 配置路径 / 标签
  COSMOCC_VERSION / SCHEMA_VERSION     锁定工具链版本 / schema 版本
  CP_MF_SOURCE_COMMIT / CP_MF_SOURCE_DIRTY / CP_MF_SOURCE_TREE_SHA256
  CP_MF_BUILD_HOST / CP_MF_COMPILER_VERSION / CP_MF_BUILT_AT_UTC
  CP_MF_CI_RUN_ID / CP_MF_SELFTEST_SUMMARY
输出：stdout 一份 JSON（字段顺序与旧 printf 版一致；CP_LABEL 为
cp-artifact-win 时在 baked_config_sha256 后插入
windows_runtime_engine=none 及 deep9 P0-1 的
windows_runnable_on_windows=false / windows_artifact_status /
windows_verification 无歧义标注，分片 E 字段迁入本脚本，
不恢复 shell printf 拼接）。
任一输入缺失、文件不可读或产物不是可读 zip 时退出非零且不输出
半成品（调用方删 .tmp、不发布 manifest）。
"""
import hashlib
import json
import os
import re
import stat
import sys
import zipfile

EMBEDDED_RE = re.compile(
    r"^(ccs-audit\.conf|ccs-audit\.cp|profiles/[^/]+\.conf|"
    r"fix_tier_defaults\.conf)$"
)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_stream(f):
    # deep43 B-P2-8: hash from the already-open fd, then
    # rewind - artifact sha and zip entries come from the
    # same open file (no path reopen TOCTOU swap)
    h = hashlib.sha256()
    f.seek(0)
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
    f.seek(0)
    return h.hexdigest()


def collector_version():
    # deep44 B-P2-15: single source of truth is the
    # collector script header (sh + ps1 must agree);
    # fail-closed on missing/mismatched version
    repo = os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))
    versions = set()
    for rel, pat in (
            ("collector/vm-test-collect.sh",
             r"deep\d+-\d{4}-\d{2}-\d{2}"),
            ("collector/vm-test-collect.ps1",
             r'CollectorVersion = "(deep\d+-\d{4}-\d{2}-\d{2})"')):
        with open(os.path.join(repo, rel), "rb") as f:
            head = f.read(65536).decode("utf-8", "replace")
        m = re.search(pat, head)
        if not m:
            raise ManifestError(
                "collector version not found in %s" % rel)
        versions.add(m.group(1) if m.groups() else m.group(0))
    if len(versions) != 1:
        raise ManifestError(
            "collector sh/ps1 version mismatch: %s"
            % sorted(versions))
    ver = versions.pop()
    # deep52 B-P2-7: README must carry current version
    with open(os.path.join(repo, "collector/README.md"),
              "rb") as f:
        readme = f.read().decode("utf-8", "replace")
    if ver not in readme:
        raise ManifestError(
            "collector README missing version %s" % ver)
    return ver


class ManifestError(Exception):
    pass


def _normalize_entry(name):
    """C-P2-6：zip 条目名归一化（./x、x/../y 别名）。.. 逃逸根
    保留 ../ 前缀，不与内嵌类混同。"""
    parts = []
    escape = 0
    for seg in name.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            else:
                escape += 1
            continue
        parts.append(seg)
    return "../" * escape + "/".join(parts)

def _looks_embedded(name):
    """形似内嵌配置却不在 EMBEDDED_RE 内的条目（deep11 A-P1-4）：
    profiles/ 下任意层级、根级 *.conf、ccs-audit.*、fix_tier*。
    deep38 B-P2-9：scenario/报告包/tarball/collector/
    manifest/.env 等未知内嵌条目同样拒绝（场景与报告
    绝不进 artifact）。APE 本体的其余条目（zipos
    运行时文件）不属此类，只计数。"""
    # deep39 B-P2: backslash + case-insensitive unknown
    # detection (SCENARIO.TXT, sub\\scenario.txt, bundle.ZIP,
    # x.INF, x.XML, PROFILES/X.CONF all suspicious);
    # whitelist EMBEDDED_RE stays exact canonical.
    name = _normalize_entry(name.replace("\\", "/")).lower()
    # deep49 B-P2-6: ADS + trailing dot/space aliases
    if ":" in name:
        return True
    name = name.rstrip(". ")
    base = name.rsplit("/", 1)[-1].rstrip(". ")
    parts = [seg.rstrip(". ") for seg in name.split("/")]
    # deep41 B-P2: any-level conf/profiles component,
    # wider extension table (same as pack purge)
    return ("profiles" in parts
            or base.endswith(".conf")
            or base.startswith("ccs-audit.")
            or base.startswith("fix_tier")
            or base in ("scenario.txt", "scenario.ini")
            or any(part.startswith("vm-test-report-") for part in parts)
            or base.endswith((".tar.gz", ".tgz", ".zip", ".inf",
                              ".xml", ".env", ".exe", ".msi",
                              ".yaml", ".yml", ".toml", ".ini",
                              ".ps1", ".sh", ".bat", ".cmd",
                              ".dll", ".so", ".deb", ".rpm",
                              ".7z", ".rar", ".iso", ".img",
                              ".key", ".pem", ".partial",
                              ".bak", ".orig", "~",
                              # deep43 B-P2-6 unified table:
                              # key material / reports / logs
                              ".p12", ".pfx", ".kdbx", ".log",
                              # deep45 B-P2-14
                              ".json", ".txt", ".md", ".crt",
                              ".der", ".htpasswd", ".jks",
                              ".keystore", ".p8", ".ovpn",
                              ".sqlite",
                              # deep46 B-P2-9
                              ".db", ".sqlite3", ".gpg", ".asc",
                              ".ppk", ".keytab", ".cer", ".p7b",
                              ".dump",
                              # deep48 B-P1-4 exec/config
                              ".com", ".scr", ".vbs", ".js",
                              ".wsf", ".hta", ".cpl", ".ocx",
                              ".efi",
                              ".run", ".appimage", ".pkg",
                              ".dmg", ".cab", ".bz2",
                              ".xz", ".zst",
                              ".properties", ".reg", ".pol",
                              ".msix", ".appx", ".appxbundle", ".nupkg", ".whl", ".msu", ".msp", ".jse", ".vbe", ".scf", ".url", ".msc", ".mof", ".sct", ".crx", ".xpi", ".vsix", ".mobileconfig", ".plist",
                              ".lnk", ".jar", ".vhd", ".vhdx",
                              ".ova", ".psm1", ".psd1",
                              # deep49 B-P2-6 carriers
                              ".elf", ".ko", ".o", ".a",
                              ".dylib", ".wasm", ".py",
                              ".apk", ".class", ".pyc",
                              ".sys", ".drv", ".bin", ".tar",
                              ".gz", ".bundle",
                              # deep52 B-P2-3 parity
                              ".cfg", ".sql", ".service",
                              ".timer", ".socket",
                              ".desktop", ".rules", ".cnf",
                              ".old", ".save", ".dpkg-old",
                              ".ucf-old", ".rpmnew", ".swp",
                              ".pdf", ".docx", ".xlsx",
                              ".eml", ".pst", ".pcap",
                              ".har", ".dmp", ".core",
                              ".vdi", ".qcow2", ".vmdk",
                              ".csr", ".crl"))
            or base.startswith(("id_rsa", "id_ed25519",
                                "id_ecdsa", "id_dsa",
                                "credentials"))
            or base in (".netrc", ".git-credentials",
                        "authorized_keys", "secrets.txt",
                        "secrets", ".aws", ".gnupg",
                        # deep46 B-P2-9 bare sensitive names
                        "shadow", "passwd", "token", "secret",
                        "api_token", "scenario", "readme",
                        ".envrc", "gshadow", "htpasswd",
                        "id_rsa", "private.key")
            or "ccs-audit-out" in parts
            or base in ("vm-test-collect.sh", "vm-test-collect.ps1")
            or (base.startswith("manifest") and base.endswith(".json"))
            or base == ".env" or base.startswith(".env."))


def embedded_entries(artifact, baked_config_sha256):
    """内嵌条目清单 + 完整性交叉核对（deep11 A-P1-4）：
    - 任一条目名重复即失败（zip 重复条目下 z.open(name) 只取末条，
      首条内容在清单中不可见，溯源可被绕过）；哈希按 ZipInfo 逐条
      计算，不按名字取；
    - 内嵌 ccs-audit.conf 必须恰一条且哈希等于声称的 baked 配置
      哈希（声称配置 != 实际内嵌即失败）；
    - 形似内嵌配置但不在清单正则内的条目（profiles/sub/deep.conf
      等）失败，不静默漏列；其余 APE 本体条目计数返回。
    返回 (entries, non_embedded_count)。"""
    entries = []
    seen = set()
    non_embedded = 0
    embedded_conf = []
    # artifact may be a path or the caller's open binary
    # stream (deep43 B-P2-8 single-fd; ZipFile only
    # closes a file it opened by name, caller keeps fd)
    if hasattr(artifact, "read"):
        artifact.seek(0)
    with zipfile.ZipFile(artifact) as z:
        for info in z.infolist():
            name = info.filename
            # deep41 B-P2: control chars in entry names
            # fail-closed (log/terminal injection)
            if any(ord(c) < 32 or ord(c) == 127 for c in name):
                raise ManifestError(
                    "artifact zip entry name contains control "
                    "characters, refusing manifest")
            # deep42 B-P2-11: only regular files (and dirs);
            # symlink/fifo/device/socket entries refused.
            # mode==0 APE symtab entries carry no unix type.
            mode = info.external_attr >> 16
            # deep43 B-P2-6: symlink/special check applies
            # whenever unix mode bits are present, not only
            # create_system==3 (a DOS-marked entry can still
            # carry symlink mode bits)
            if mode:
                # deep45 B-P2-14: setuid/setgid/sticky
                # entries refused
                if mode & 0o7000:
                    raise ManifestError(
                        "artifact zip entry has setuid/"
                        "setgid/sticky mode: %s" % name)
                ftype = stat.S_IFMT(mode)
                if ftype not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ManifestError(
                        "artifact zip entry is not a regular "
                        "file (symlink/special): %s" % name)
                if EMBEDDED_RE.match(_normalize_entry(name)) \
                        and ftype not in (0, stat.S_IFREG):
                    raise ManifestError(
                        "embedded zip entry is not a regular "
                        "file: %s" % name)
            norm = _normalize_entry(name)
            # C-P2-6：重复判定按归一化名；归一化属内嵌类但原名
            # 为别名路径即拒绝（zipos 归一化行为未实证，fail-closed）。
            if norm in seen:
                raise ManifestError(
                    "artifact 含重复 zip 条目：%s（归一化 %s，重复条目"
                    "哈希不可信，拒绝生成 manifest）" % (name, norm))
            seen.add(norm)
            if EMBEDDED_RE.match(norm) and norm != name:
                raise ManifestError(
                    "artifact 含别名路径内嵌条目：%s（归一化 %s，"
                    "拒绝生成 manifest）" % (name, norm))
            if not EMBEDDED_RE.match(norm):
                if _looks_embedded(name):
                    raise ManifestError(
                        "artifact 含清单外内嵌类条目：%s（不在内嵌清单"
                        "正则内，拒绝生成 manifest）" % name)
                non_embedded += 1
                continue
            h = hashlib.sha256()
            with z.open(info) as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            digest = h.hexdigest()
            if norm == "ccs-audit.conf":
                embedded_conf.append(digest)
            entries.append({"zip_path": "/zip/" + name,
                            "sha256": digest})
    if len(embedded_conf) != 1:
        raise ManifestError(
            "artifact 内嵌 ccs-audit.conf 条目数 = %d（期望恰 1 条），"
            "拒绝生成 manifest" % len(embedded_conf))
    if embedded_conf[0] != baked_config_sha256:
        raise ManifestError(
            "内嵌 ccs-audit.conf 哈希（%s）与声称 baked 配置哈希（%s）"
            "不一致，拒绝生成 manifest"
            % (embedded_conf[0], baked_config_sha256))
    return entries, non_embedded


def main():
    env = os.environ
    required = [
        "CP_ARTIFACT", "CP_CONFIG", "CP_LABEL", "COSMOCC_VERSION",
        "SCHEMA_VERSION", "CP_MF_SOURCE_COMMIT", "CP_MF_SOURCE_DIRTY",
        "CP_MF_SOURCE_TREE_SHA256", "CP_MF_FULL_BUILD_INPUT_SHA256",
        "CP_MF_BUILD_HOST",
        "CP_MF_COMPILER_VERSION", "CP_MF_BUILT_AT_UTC", "CP_MF_CI_RUN_ID",
        "CP_MF_SELFTEST_SUMMARY",
    ]
    # deep38 B-P2-9：必填 env 非空 fail-closed（空串与
    # 缺失同罪，溯源字段不得为空）；CP_LABEL 白名单；
    # full_build_input_sha256 必填且为 64 位十六进制。
    missing = [k for k in required if not env.get(k)]
    if missing:
        print("cp-manifest-json: 缺少/为空环境变量 %s" % ", ".join(missing),
              file=sys.stderr)
        return 1
    if env["CP_LABEL"] not in ("cp-artifact", "cp-artifact-win",
                               "cp-artifact-server", "cp-artifact-mint"):
        print("cp-manifest-json: CP_LABEL 不在白名单：%s" % env["CP_LABEL"],
              file=sys.stderr)
        return 1
    if not re.fullmatch(r"[0-9a-f]{64}",
                        env["CP_MF_FULL_BUILD_INPUT_SHA256"]):
        print("cp-manifest-json: CP_MF_FULL_BUILD_INPUT_SHA256 "
              "不是 64 位十六进制哈希", file=sys.stderr)
        return 1
    # deep39 B-P2: manifest field validation
    field_rules = [
        ("CP_MF_SOURCE_DIRTY", r"clean|dirty|unknown"),
        ("CP_MF_SOURCE_TREE_SHA256", r"[0-9a-f]{64}"),
        ("CP_MF_SOURCE_COMMIT", r"nogit|[0-9a-fA-F]{7,40}"),
        ("CP_MF_BUILT_AT_UTC", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"),
        ("CP_MF_CI_RUN_ID", r"local|[0-9]+"),
        ("COSMOCC_VERSION", r"[0-9]+\.[0-9]+\.[0-9]+"),
        ("SCHEMA_VERSION", r"[A-Za-z0-9][A-Za-z0-9._-]*"),
    ]
    for key, pat in field_rules:
        if not re.fullmatch(pat, env[key]):
            print("cp-manifest-json: %s 字段格式非法：%s"
                  % (key, env[key]), file=sys.stderr)
            return 1
    # deep44 B-P2-15: production derived from artifact
    # selftest probe rc (2 = prod/no selftest), env
    # CP_MF_PRODUCTION no longer trusted
    probe_rc = env.get("CP_MF_ARTIFACT_SELFTEST_RC", "")
    if probe_rc not in ("0", "2"):
        print("cp-manifest-json: artifact selftest probe rc "
              "须为 0/2（实得 %r），拒绝生成 manifest" % probe_rc,
              file=sys.stderr)
        return 1
    artifact = env["CP_ARTIFACT"]
    config = env["CP_CONFIG"]
    try:
        manifest = {}
        # deep36 A-P1: artifact leaf name only (collector
        # rejects paths; legacy dist/<leaf> still accepted)
        manifest["artifact"] = artifact.replace("\\", "/").rsplit("/", 1)[-1]
        # deep44 B-P2-15: single source - parse collector
        # version from collector script header
        manifest["collector_version"] = collector_version()
        # deep43 B-P2-8: single fd for artifact sha +
        # embedded entries (swap between the two reads
        # cannot split provenance)
        artifact_f = open(artifact, "rb")
        manifest["artifact_sha256"] = sha256_stream(artifact_f)
        manifest["cosmocc_version"] = env["COSMOCC_VERSION"]
        manifest["baked_config"] = config
        manifest["baked_config_sha256"] = sha256_file(config)
        if env["CP_LABEL"] in ("cp-artifact-win", "cp-artifact-server"):
            manifest["windows_runtime_engine"] = (
                "none (POSIX-only APE; Windows checks require a native "
                "MinGW build)")
            # deep9 P0-1（分片 E）：无歧义写明 win 产物不可在 Windows
            # 运行、Server 2022 无可运行产物、路线待用户决定。
            manifest["windows_runnable_on_windows"] = False
            manifest["windows_artifact_status"] = (
                "NOT a runnable Windows artifact: this .com refuses to "
                "run Windows checks on a Windows host (fail-closed). "
                "Windows Server 2022 target currently has NO runnable "
                "artifact; a native MinGW build plus Windows "
                "real-machine verification are required and have NOT "
                "been done. Do not deliver as a Windows build.")
            manifest["windows_verification"] = (
                "win32-syntax-check is stub-header syntax checking only; "
                "it is NOT MinGW compilation verification and NOT "
                "Windows runtime verification")
        manifest["schema_version"] = env["SCHEMA_VERSION"]
        manifest["source_commit"] = env["CP_MF_SOURCE_COMMIT"]
        manifest["source_dirty"] = env["CP_MF_SOURCE_DIRTY"]
        manifest["source_tree_sha256"] = env["CP_MF_SOURCE_TREE_SHA256"]
        manifest["full_build_input_sha256"] = env["CP_MF_FULL_BUILD_INPUT_SHA256"]
        manifest["build_host"] = env["CP_MF_BUILD_HOST"]
        manifest["compiler_version"] = env["CP_MF_COMPILER_VERSION"]
        manifest["built_at_utc"] = env["CP_MF_BUILT_AT_UTC"]
        manifest["ci_run_id"] = env["CP_MF_CI_RUN_ID"]
        try:
            entries, non_embedded = embedded_entries(
                artifact_f, manifest["baked_config_sha256"])
        finally:
            artifact_f.close()
        manifest["embedded_entries"] = entries
        manifest["non_embedded_entry_count"] = non_embedded
        # deep44 B-P2-15: production/selftest_included
        # derived from artifact selftest probe rc above
        manifest["production"] = (probe_rc == "2")
        manifest["selftest_included"] = (probe_rc == "0")
        manifest["selftest"] = env["CP_MF_SELFTEST_SUMMARY"]
        # deep11 A-P2-8：自检摘要来自原生 BIN 而非 artifact 本体，
        # 明示来源，勿把摘要误读为产物自检结果（产物本体门禁为
        # Makefile cp-artifact/cp-artifact-win 的 selftest-runtime）。
        manifest["selftest_source"] = (
            "native BIN selftest summary (not run on the artifact "
            "itself; artifact runtime gate is the Makefile "
            "selftest-runtime step)")
    except (OSError, zipfile.BadZipFile, ManifestError) as exc:
        print("cp-manifest-json: %s" % exc, file=sys.stderr)
        return 1
    json.dump(manifest, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
