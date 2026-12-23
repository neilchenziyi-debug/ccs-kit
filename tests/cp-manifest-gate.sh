#!/bin/sh
# cp-manifest-gate.sh — B6 manifest 门禁树内回归（deep9 P2-43）+
# manifest JSON 转义回归（用户审查 U6）。
#
# 此前 B6 验证完全依赖树外替身（~/workspace/v3-fix-k/b6-double/，
# 不在 git 管控内）；本脚本把替身验证转为树内测试：用假 BIN（只
# 打印总计行/FAIL 行并按指定码退出）驱动真实 `make cp-manifest`，
# 断言四态：
#   1. 退出非零（总计行正常）→ 拒绝、无 manifest、无 .tmp；
#   2. 退出 0 但含 FAIL 行 → 拒绝、无 manifest；
#   3. 退出 0、总计 FAIL 非 0 → 拒绝、无 manifest；
#   4. 退出 0、总计正常 → 发布合法 JSON，字段/哈希/内嵌条目正确，
#      Debian 无 windows_runtime_engine、win 标签有该标注；
#   5. 产物/配置路径含 " \ 与换行 → 仍发布合法 JSON 且字段往返
#      一致（U6；旧 printf 拼接在此产出非法 JSON 或 shell 语法错）；
#   6. 失败/成功均不在 TMPDIR 残留 ccs-selftest-final-*.log（P2-35）。
# 另直测 tools/cp-manifest-json.py：全部字段含 " \ 换行/中文时
# JSON 合法且逐字段往返一致。
#
# 用法：sh tests/cp-manifest-gate.sh（仓库根目录执行；fix20261211l
# 自检组亦调用）。需要 make + python3；缺失时退出 2 并说明（调用方
# 按 SKIP 处理，不冒充通过）。
set -u
cd "$(dirname "$0")/.." || exit 2
command -v make >/dev/null 2>&1 || { echo "cp-manifest-gate: SKIP 无 make"; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "cp-manifest-gate: SKIP 无 python3"; exit 2; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ccs-cp-manifest-gate-XXXXXX") || exit 2
trap 'rm -rf "$TMP"' EXIT
trap 'rm -rf "$TMP"; exit 130' INT
trap 'rm -rf "$TMP"; exit 143' TERM
mkdir -p "$TMP/tmpdir"
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS cp-manifest-gate: $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL cp-manifest-gate: $1"; }

# 假产物：zip，含内嵌条目（含特殊字符条目名）与无关条目。
python3 - "$TMP/art.com" <<'PYEOF'
import io, os, sys, zipfile
buf = io.BytesIO()
z = zipfile.ZipFile(buf, "w")
z.writestr("ccs-audit.conf", "[core]\nfix_tier = cp-core\n")
z.writestr("ccs-audit.cp", "marker\n")
z.writestr('profiles/we"ird\\name.conf', "[profiles.x]\n")
z.writestr("fix_tier_defaults.conf", "[fix_tier_defaults.base]\n")
z.writestr("unrelated.zzz", "nope")
z.close()
# deep44 B-P2-15: executable polyglot so Makefile
# artifact selftest probe rc=0 (selftest included)
with open(sys.argv[1], "wb") as f:
    f.write(b"#!/bin/sh\nexit 0\n")
    f.write(buf.getvalue())
os.chmod(sys.argv[1], 0o755)
PYEOF
printf '[core]\nfix_tier = cp-core\n' > "$TMP/conf.conf"

mk_fake_bin() {
    # $1=路径 $2=退出码 $3=总计 FAIL 数 $4=是否打印 FAIL 行
    {
        echo '#!/bin/sh'
        if [ "$4" = "1" ]; then echo 'echo "FAIL fake:1 (injected)"'; fi
        echo "echo \"selftest 总计：主 FAIL 0 + 扩围/win/compat/M1/M2 FAIL $3 = $3，SKIP 0，SKIP-GROUP 0 组\""
        echo "exit $2"
    } > "$1"
    chmod +x "$1"
}

run_gate() {
    # $1=fake-bin $2=manifest $3=label $4=artifact $5=config
    # 外层 make 的 MAKEFLAGS（含 CP_MF_REQUIRE_PROVENANCE=1）会经环境
    # 漏进嵌套 make 使假 BIN 门禁误拒（deep53 实测）；嵌套调用清 MAKEFLAGS
    TMPDIR="$TMP/tmpdir" MAKEFLAGS= make --no-print-directory cp-manifest CP_ALLOW_EXTERNAL_PATH=1 CP_MF_REQUIRE_PROVENANCE=0 \
        BIN="$1" CP_ARTIFACT="$4" CP_CONFIG="$5" \
        CP_MANIFEST="$2" CP_LABEL="$3" > "$TMP/make.out" 2>&1
    echo $?
}

check_no_residual() {
    if ls "$TMP/tmpdir"/ccs-selftest-final-*.log >/dev/null 2>&1; then
        bad "TMPDIR 残留 ccs-selftest-final-*.log（$1）"
    else
        ok "TMPDIR 无自检日志残留（$1）"
    fi
}

# 1. 退出非零
mk_fake_bin "$TMP/fake-fail-exit" 3 0 0
rc=$(run_gate "$TMP/fake-fail-exit" "$TMP/m1.json" cp-artifact "$TMP/art.com" "$TMP/conf.conf")
[ "$rc" != "0" ] && ok "退出非零被拒（rc=$rc）" || bad "退出非零未被拒"
[ ! -e "$TMP/m1.json" ] && [ ! -e "$TMP/m1.json.tmp" ] \
    && ok "退出非零无 manifest/.tmp 写出" || bad "退出非零仍写出 manifest/.tmp"
check_no_residual "退出非零"

# 2. FAIL 行
mk_fake_bin "$TMP/fake-fail-line" 0 0 1
rc=$(run_gate "$TMP/fake-fail-line" "$TMP/m2.json" cp-artifact "$TMP/art.com" "$TMP/conf.conf")
[ "$rc" != "0" ] && [ ! -e "$TMP/m2.json" ] \
    && ok "FAIL 行被拒且无 manifest" || bad "FAIL 行未被拒或写出 manifest"

# 3. 总计 FAIL 非 0
mk_fake_bin "$TMP/fake-fail-total" 0 1 0
rc=$(run_gate "$TMP/fake-fail-total" "$TMP/m3.json" cp-artifact "$TMP/art.com" "$TMP/conf.conf")
[ "$rc" != "0" ] && [ ! -e "$TMP/m3.json" ] \
    && ok "总计 FAIL 非 0 被拒且无 manifest" || bad "总计 FAIL 非 0 未被拒或写出 manifest"
check_no_residual "失败三态"

# 4. 通过（Debian + win 标签）
mk_fake_bin "$TMP/fake-ok" 0 0 0
rc=$(run_gate "$TMP/fake-ok" "$TMP/m4.json" cp-artifact "$TMP/art.com" "$TMP/conf.conf")
[ "$rc" = "0" ] && [ -f "$TMP/m4.json" ] && [ ! -e "$TMP/m4.json.tmp" ] \
    && ok "通过替身发布 manifest 且无 .tmp 残留" || bad "通过替身未发布 manifest（rc=$rc）"
rc=$(run_gate "$TMP/fake-ok" "$TMP/m4win.json" cp-artifact-win "$TMP/art.com" "$TMP/conf.conf")
[ "$rc" = "0" ] && [ -f "$TMP/m4win.json" ] \
    && ok "win 标签发布 manifest" || bad "win 标签未发布 manifest（rc=$rc）"
python3 - "$TMP/m4.json" "$TMP/m4win.json" "$TMP/art.com" "$TMP/conf.conf" <<'PYEOF'
import hashlib, json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
w = json.load(open(sys.argv[2], encoding="utf-8"))
art, conf = sys.argv[3], sys.argv[4]
import os
assert m["artifact"] == os.path.basename(art) and m["baked_config"] == conf
import re
assert re.fullmatch(r"deep[0-9]+-[0-9]{4}-[0-9]{2}-[0-9]{2}",
                    m["collector_version"]), m["collector_version"]
assert m["artifact_sha256"] == hashlib.sha256(open(art, "rb").read()).hexdigest()
assert m["baked_config_sha256"] == hashlib.sha256(open(conf, "rb").read()).hexdigest()
assert "windows_runtime_engine" not in m, "Debian manifest 不应有 win 标注"
assert w["windows_runtime_engine"].startswith("none"), "win manifest 缺标注"
assert w["windows_runnable_on_windows"] is False, "win manifest 缺 runnable=false（P0-1）"
assert w["windows_artifact_status"].startswith("NOT a runnable Windows artifact"), "win manifest 缺 artifact_status（P0-1）"
assert "NOT MinGW" in w["windows_verification"], "win manifest 缺 verification 标注（P0-1）"
assert "windows_runnable_on_windows" not in m, "Debian manifest 不应有 win runnable 标注"
paths = [e["zip_path"] for e in m["embedded_entries"]]
assert "/zip/ccs-audit.conf" in paths and "/zip/ccs-audit.cp" in paths
assert "/zip/fix_tier_defaults.conf" in paths
assert '/zip/profiles/we"ird\\name.conf' in paths, paths
assert "/zip/unrelated.zzz" not in paths
for k in ("cosmocc_version", "schema_version", "source_commit",
          "source_dirty", "source_tree_sha256", "build_host",
          "compiler_version", "built_at_utc", "ci_run_id", "selftest"):
    assert m[k] not in ("", None), k
assert "= 0，SKIP" in m["selftest"] and "SKIP-GROUP 0 组" in m["selftest"]
print("json-fields-ok")
PYEOF
[ $? -eq 0 ] && ok "manifest JSON 字段/哈希/内嵌条目/win 标注正确" \
    || bad "manifest JSON 字段校验失败"
check_no_residual "通过"

# 5. 特殊字符路径（" \ 换行）
WEIRD_DIR="$TMP/a\"b\\c
d"
mkdir -p "$WEIRD_DIR"
cp "$TMP/art.com" "$WEIRD_DIR/art.com"
cp "$TMP/conf.conf" "$WEIRD_DIR/conf.conf"
rc=$(run_gate "$TMP/fake-ok" "$WEIRD_DIR/manifest.json" cp-artifact \
        "$WEIRD_DIR/art.com" "$WEIRD_DIR/conf.conf")
[ "$rc" = "0" ] && [ -f "$WEIRD_DIR/manifest.json" ] \
    && ok "特殊字符路径发布 manifest" || bad "特殊字符路径未发布（rc=$rc）"
python3 - "$WEIRD_DIR/manifest.json" "$WEIRD_DIR/art.com" "$WEIRD_DIR/conf.conf" <<'PYEOF'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
import os
assert m["artifact"] == os.path.basename(sys.argv[2]), repr(m["artifact"])
assert m["baked_config"] == sys.argv[3], repr(m["baked_config"])
print("weird-path-ok")
PYEOF
[ $? -eq 0 ] && ok "特殊字符路径 JSON 合法且往返一致" \
    || bad "特殊字符路径 JSON 往返失败"

# 6. 生成器直测：全部字段含特殊字符
CP_ARTIFACT="$TMP/art.com" CP_CONFIG="$TMP/conf.conf" CP_LABEL=cp-artifact-win \
COSMOCC_VERSION='4.0.2' SCHEMA_VERSION='v3-m1' \
CP_MF_SOURCE_COMMIT='abcdef1' CP_MF_SOURCE_DIRTY='dirty' \
CP_MF_SOURCE_TREE_SHA256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' \
CP_MF_FULL_BUILD_INPUT_SHA256='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' CP_MF_BUILD_HOST='host"name\back
newline 主机' \
CP_MF_COMPILER_VERSION='gcc "13" \n literal
second line' \
CP_MF_BUILT_AT_UTC='2026-12-11T00:00:00Z' CP_MF_CI_RUN_ID='local' \
CP_MF_SELFTEST_SUMMARY='selftest 总计：= 0，SKIP 0，SKIP-GROUP 0 组 "quoted" \' \
CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > "$TMP/direct.json" 2> "$TMP/direct.err"
[ $? -eq 0 ] && ok "生成器直测退出 0" || bad "生成器直测失败"
python3 - "$TMP/direct.json" <<'PYEOF'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
assert m["cosmocc_version"] == '4.0.2', repr(m["cosmocc_version"])
assert m["schema_version"] == "v3-m1"
assert m["source_commit"] == 'abcdef1'
assert m["build_host"] == 'host"name\\back\nnewline 主机'
assert m["compiler_version"] == 'gcc "13" \\n literal\nsecond line'
assert m["windows_runtime_engine"].startswith("none")
print("direct-ok")
PYEOF
[ $? -eq 0 ] && ok "生成器特殊字符字段往返一致" || bad "生成器字段往返失败"

# deep38 B-P2-9：collector 版本抽取赋值/打印行精确比对
# （不硬编码版本串；README 历史 deep 段落旧版本不计，
# 只取「版本核对」当前行）
python3 - "$TMP/m4.json" <<'PYEOF2'
import json, re, sys
ver_re = r"deep[0-9]+-[0-9]{4}-[0-9]{2}-[0-9]{2}"
def grab(path, pattern):
    text = open(path, encoding="utf-8", errors="replace").read()
    return re.findall(pattern, text)
found = {}
found["ps1 assignment"] = grab(
    "collector/vm-test-collect.ps1",
    r'\$script:CollectorVersion\s*=\s*"(' + ver_re + r')"')
found["sh print"] = grab(
    "collector/vm-test-collect.sh",
    r'echo "vm-test-collect\.sh 版本 (' + ver_re + r')')
found["sh report"] = grab(
    "collector/vm-test-collect.sh",
    r"printf 'vm-test-collect 报告（collector 版本 (" + ver_re + r")）")
found["sh manifest check"] = grab(
    "collector/vm-test-collect.sh",
    r'if cv != "(' + ver_re + r')"')
# deep44 B-P2-15: manifest py has no version literal;
# collector_version() parses collector headers
assert "collector_version()" in open(
    "tools/cp-manifest-json.py", encoding="utf-8").read()
found["README current"] = grab(
    "collector/README.md",
    r"版本核对：启动打印 `(" + ver_re + r")`")
m = json.load(open(sys.argv[1], encoding="utf-8"))
found["manifest json"] = [m["collector_version"]]
versions = set()
for label, vals in found.items():
    assert vals, "未抽取到 %s 版本行" % label
    versions.update(vals)
assert len(versions) == 1, "collector 版本不一致：%r" % (found,)
print("collector-version-ok", versions.pop())
PYEOF2
[ $? -eq 0 ] && ok "collector 版本赋值/打印行精确一致" \
    || bad "collector 版本赋值/打印行不一致"

# deep38 B-P2-9 负例：必填 env 空/坏 label/full hash 缺失/
# scenario 与报告包内嵌条目均 fail-closed
gen_env() {
    CP_ARTIFACT="$TMP/art.com" CP_CONFIG="$TMP/conf.conf" \
    CP_LABEL="$1" COSMOCC_VERSION=4.0.2 SCHEMA_VERSION=v3-m1 \
    CP_MF_SOURCE_COMMIT=abcdef1 CP_MF_SOURCE_DIRTY=clean \
    CP_MF_SOURCE_TREE_SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb CP_MF_BUILD_HOST=x \
    CP_MF_COMPILER_VERSION=x CP_MF_BUILT_AT_UTC=2026-12-15T00:00:00Z \
    CP_MF_CI_RUN_ID=local CP_MF_SELFTEST_SUMMARY=x \
    CP_MF_FULL_BUILD_INPUT_SHA256="$2" \
    CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > /dev/null 2>&1
    echo $?
}
FULL64=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
[ "$(gen_env cp-artifact "$FULL64")" = "0" ] \
    && ok "生成器合法 env 通过" || bad "生成器合法 env 被拒"
[ "$(gen_env cp-artifact "")" != "0" ] \
    && ok "full hash 为空被拒" || bad "full hash 为空未被拒"
[ "$(gen_env cp-artifact unknown)" != "0" ] \
    && ok "full hash 非哈希被拒" || bad "full hash 非哈希未被拒"
[ "$(gen_env bogus-label "$FULL64")" != "0" ] \
    && ok "CP_LABEL 白名单外被拒" || bad "CP_LABEL 白名单外未被拒"
CP_ARTIFACT="$TMP/art.com" CP_CONFIG="$TMP/conf.conf" \
CP_LABEL=cp-artifact COSMOCC_VERSION= SCHEMA_VERSION=v3-m1 \
CP_MF_SOURCE_COMMIT=abcdef1 CP_MF_SOURCE_DIRTY=clean \
CP_MF_SOURCE_TREE_SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb CP_MF_BUILD_HOST=x \
CP_MF_COMPILER_VERSION=x CP_MF_BUILT_AT_UTC=x \
CP_MF_CI_RUN_ID=x CP_MF_SELFTEST_SUMMARY=x \
CP_MF_FULL_BUILD_INPUT_SHA256="$FULL64" \
CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > /dev/null 2>&1
[ $? -ne 0 ] && ok "必填 env 空串被拒" || bad "必填 env 空串未被拒"
for entry in scenario.txt SCENARIO.TXT 'sub\scenario.txt' sub/scenario.ini vm-test-report-2026/x.txt bundle.tar.gz bundle.ZIP x.INF x.XML PROFILES/X.CONF .env sub/x.conf x/profiles/y.txt x.yaml x.yml x.toml x.ini x.ps1 x.sh x.bat x.cmd x.dll x.so x.deb x.rpm x.7z x.rar x.iso x.img x.key x.pem x.partial x.bak x.orig 'x~'; do
    python3 - "$TMP/art-bad.com" "$entry" <<'PYEOF2'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w")
z.writestr("ccs-audit.conf", "[core]\nfix_tier = cp-core\n")
z.writestr(sys.argv[2], "junk")
z.close()
PYEOF2
    CP_ARTIFACT="$TMP/art-bad.com" CP_CONFIG="$TMP/conf.conf" \
    CP_LABEL=cp-artifact COSMOCC_VERSION=x SCHEMA_VERSION=x \
    CP_MF_SOURCE_COMMIT=abcdef1 CP_MF_SOURCE_DIRTY=clean \
    CP_MF_SOURCE_TREE_SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb CP_MF_BUILD_HOST=x \
    CP_MF_COMPILER_VERSION=x CP_MF_BUILT_AT_UTC=2026-12-15T00:00:00Z \
    CP_MF_CI_RUN_ID=local CP_MF_SELFTEST_SUMMARY=x \
    CP_MF_FULL_BUILD_INPUT_SHA256="$FULL64" \
    CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > /dev/null 2>&1
    [ $? -ne 0 ] && ok "内嵌未知条目 $entry 被拒" \
        || bad "内嵌未知条目 $entry 未被拒"
done

# deep39 B-P2: manifest field validation negatives
for badfield in dirty tree commit built ci; do
    case "$badfield" in
      dirty)  D=banana; T=$FULL64; C=abcdef1; B=2026-12-15T00:00:00Z; I=local ;;
      tree)   D=clean; T=xyz; C=abcdef1; B=2026-12-15T00:00:00Z; I=local ;;
      commit) D=clean; T=$FULL64; C='bad commit!'; B=2026-12-15T00:00:00Z; I=local ;;
      built)  D=clean; T=$FULL64; C=abcdef1; B=yesterday; I=local ;;
      ci)     D=clean; T=$FULL64; C=abcdef1; B=2026-12-15T00:00:00Z; I='run-1' ;;
    esac
    CP_ARTIFACT="$TMP/art.com" CP_CONFIG="$TMP/conf.conf" \
    CP_LABEL=cp-artifact COSMOCC_VERSION=4.0.2 SCHEMA_VERSION=v3-m1 \
    CP_MF_SOURCE_COMMIT="$C" CP_MF_SOURCE_DIRTY="$D" \
    CP_MF_SOURCE_TREE_SHA256="$T" CP_MF_BUILD_HOST=x \
    CP_MF_COMPILER_VERSION=x CP_MF_BUILT_AT_UTC="$B" \
    CP_MF_CI_RUN_ID="$I" CP_MF_SELFTEST_SUMMARY=x \
    CP_MF_FULL_BUILD_INPUT_SHA256="$FULL64" \
    CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > /dev/null 2>&1
    [ $? -ne 0 ] && ok "manifest 字段 $badfield 非法被拒" \
        || bad "manifest 字段 $badfield 非法未被拒"
done

# deep41 B-P2: control-char entry + ignore anchoring
python3 - "$TMP/art-ctl.com" <<'PYEOF3'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w")
z.writestr("ccs-audit.conf", "[core]\nfix_tier = cp-core\n")
z.writestr("bad\tname.txt", "junk")
z.close()
PYEOF3
CP_ARTIFACT="$TMP/art-ctl.com" CP_CONFIG="$TMP/conf.conf" \
CP_LABEL=cp-artifact COSMOCC_VERSION=x SCHEMA_VERSION=x \
CP_MF_SOURCE_COMMIT=abcdef1 CP_MF_SOURCE_DIRTY=clean \
CP_MF_SOURCE_TREE_SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb CP_MF_BUILD_HOST=x \
CP_MF_COMPILER_VERSION=x CP_MF_BUILT_AT_UTC=2026-12-15T00:00:00Z \
CP_MF_CI_RUN_ID=local CP_MF_SELFTEST_SUMMARY=x \
CP_MF_FULL_BUILD_INPUT_SHA256="$FULL64" \
CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > /dev/null 2>&1
[ $? -ne 0 ] && ok "control-char zip entry rejected" \
    || bad "control-char zip entry not rejected"
for ign in .gitignore .dockerignore; do
    if grep -qx '/tools/cosmocc/\*' "$ign" && ! grep -q '//tools' "$ign"; then
        ok "$ign cosmocc anchored"
    else
        bad "$ign cosmocc not anchored"
    fi
done

# deep42 B-P2: symlink zip entry + key-material ignores
python3 - "$TMP/art-link.com" <<'PYEOF4'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w")
z.writestr("ccs-audit.conf", "[core]\nfix_tier = cp-core\n")
info = zipfile.ZipInfo("link.txt")
info.create_system = 3
info.external_attr = 0o120777 << 16
z.writestr(info, "/etc/passwd")
z.close()
PYEOF4
CP_ARTIFACT="$TMP/art-link.com" CP_CONFIG="$TMP/conf.conf" \
CP_LABEL=cp-artifact COSMOCC_VERSION=x SCHEMA_VERSION=x \
CP_MF_SOURCE_COMMIT=abcdef1 CP_MF_SOURCE_DIRTY=clean \
CP_MF_SOURCE_TREE_SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb CP_MF_BUILD_HOST=x \
CP_MF_COMPILER_VERSION=x CP_MF_BUILT_AT_UTC=2026-12-15T00:00:00Z \
CP_MF_CI_RUN_ID=local CP_MF_SELFTEST_SUMMARY=x \
CP_MF_FULL_BUILD_INPUT_SHA256="$FULL64" \
CP_MF_ARTIFACT_SELFTEST_RC=0 python3 tools/cp-manifest-json.py > /dev/null 2>&1
[ $? -ne 0 ] && ok "symlink zip entry rejected" \
    || bad "symlink zip entry not rejected"
for ign in .gitignore .dockerignore; do
    if grep -qx '\*\*/\*.key' "$ign" && grep -qx '\*\*/id_rsa\*' "$ign" \
       && grep -qx '\*\*/credentials' "$ign"; then
        ok "$ign key material excluded"
    else
        bad "$ign key material not excluded"
    fi
done

echo "cp-manifest-gate: PASS $PASS FAIL $FAIL"
[ "$FAIL" -eq 0 ]
