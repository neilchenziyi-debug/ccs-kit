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


def embedded_entries(artifact):
    entries = []
    with zipfile.ZipFile(artifact) as z:
        for name in z.namelist():
            if not EMBEDDED_RE.match(name):
                continue
            h = hashlib.sha256()
            with z.open(name) as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            entries.append({"zip_path": "/zip/" + name,
                            "sha256": h.hexdigest()})
    return entries


def main():
    env = os.environ
    required = [
        "CP_ARTIFACT", "CP_CONFIG", "CP_LABEL", "COSMOCC_VERSION",
        "SCHEMA_VERSION", "CP_MF_SOURCE_COMMIT", "CP_MF_SOURCE_DIRTY",
        "CP_MF_SOURCE_TREE_SHA256", "CP_MF_BUILD_HOST",
        "CP_MF_COMPILER_VERSION", "CP_MF_BUILT_AT_UTC", "CP_MF_CI_RUN_ID",
        "CP_MF_SELFTEST_SUMMARY",
    ]
    missing = [k for k in required if k not in env]
    if missing:
        print("cp-manifest-json: 缺少环境变量 %s" % ", ".join(missing),
              file=sys.stderr)
        return 1
    artifact = env["CP_ARTIFACT"]
    config = env["CP_CONFIG"]
    try:
        manifest = {}
        manifest["artifact"] = artifact
        manifest["artifact_sha256"] = sha256_file(artifact)
        manifest["cosmocc_version"] = env["COSMOCC_VERSION"]
        manifest["baked_config"] = config
        manifest["baked_config_sha256"] = sha256_file(config)
        if env["CP_LABEL"] == "cp-artifact-win":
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
        manifest["build_host"] = env["CP_MF_BUILD_HOST"]
        manifest["compiler_version"] = env["CP_MF_COMPILER_VERSION"]
        manifest["built_at_utc"] = env["CP_MF_BUILT_AT_UTC"]
        manifest["ci_run_id"] = env["CP_MF_CI_RUN_ID"]
        manifest["embedded_entries"] = embedded_entries(artifact)
        manifest["selftest"] = env["CP_MF_SELFTEST_SUMMARY"]
    except (OSError, zipfile.BadZipFile) as exc:
        print("cp-manifest-json: %s" % exc, file=sys.stderr)
        return 1
    json.dump(manifest, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
