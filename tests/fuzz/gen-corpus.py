#!/usr/bin/env python3
"""gen-corpus.py — 生成 fuzz 语料（deep6 N3）。

确定性生成 tests/fuzz/corpus/<入口>/ 下的种子文件；已生成的
语料随仓库提交，make fuzz-run 直接用它们，不依赖本脚本。
改语料时改这里，重新生成并提交。

config 语料复用 deep4 审查提到的 34 个畸形配置思路：截断、
随机翻转、NUL 注入、重复拼接、10 万字符长行、去括号、空文件、
5000 字符键值、二进制字节（翻转类由 runner 的变异阶段覆盖，
这里只放确定性手写种子）。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "corpus")

BASE_CONFIG = """# base valid config (general-linux + debian12 骨架)
[core]
schema_validation = strict
allow_ambient_config = false

[profiles.general-linux]
inherits = none
fix_tier = base
detect.0.on_command = uname -s
detect.0.expect = Linux

[profiles.debian12]
inherits = general-linux
fix_tier = base
detect.0.on_file = /etc/debian_version
detect.0.expect_regex = ^12\\.

[checks.passwd_policy]
expected_values.PASS_MIN_DAYS = 7
"""

CONFIG_SEEDS = {}
CONFIG_SEEDS["001-valid"] = BASE_CONFIG
CONFIG_SEEDS["002-truncated-mid"] = BASE_CONFIG[: len(BASE_CONFIG) // 2]
CONFIG_SEEDS["003-truncated-10pct"] = BASE_CONFIG[: len(BASE_CONFIG) // 10]
CONFIG_SEEDS["004-truncated-section"] = BASE_CONFIG[: BASE_CONFIG.index("[profiles.debian12]") + 10]
CONFIG_SEEDS["005-no-final-newline"] = BASE_CONFIG.rstrip("\n")
CONFIG_SEEDS["006-empty"] = ""
CONFIG_SEEDS["007-only-comments"] = "# comment\n# another\n\n"
CONFIG_SEEDS["008-nul-injected"] = BASE_CONFIG.replace("strict", "str\x00ict", 1)
CONFIG_SEEDS["009-nul-at-start"] = "\x00" + BASE_CONFIG
CONFIG_SEEDS["010-long-line-100k"] = "[core]\nkey = " + "A" * 100000 + "\n"
CONFIG_SEEDS["011-long-key-5000"] = "[core]\n" + "k" * 5000 + " = 1\n"
CONFIG_SEEDS["012-long-value-100k"] = "[core]\nkey = " + "v" * 100000 + "\n"
CONFIG_SEEDS["013-duplicated-sections"] = BASE_CONFIG + "\n[core]\nschema_validation = lax\n"
CONFIG_SEEDS["014-duplicated-keys"] = "[core]\nkey = 1\nkey = 2\nkey = 3\n"
CONFIG_SEEDS["015-unclosed-section"] = "[core\nkey = 1\n"
CONFIG_SEEDS["016-no-bracket"] = "core]\nkey = 1\n"
CONFIG_SEEDS["017-key-no-equals"] = "[core]\nlonelykey\n"
CONFIG_SEEDS["018-equals-no-key"] = "[core]\n= value\n"
CONFIG_SEEDS["019-binary-bytes"] = bytes(range(256))
CONFIG_SEEDS["020-crlf"] = BASE_CONFIG.replace("\n", "\r\n")
CONFIG_SEEDS["021-bom"] = "\ufeff" + BASE_CONFIG
CONFIG_SEEDS["022-inherit-cycle"] = ("[profiles.a]\ninherits = b\n"
                                     "[profiles.b]\ninherits = a\n")
CONFIG_SEEDS["023-inherit-unknown"] = ("[profiles.a]\ninherits = nope-such-profile\n"
                                       "fix_tier = base\n")
CONFIG_SEEDS["024-inherit-self"] = ("[profiles.a]\ninherits = a\n"
                                    "fix_tier = base\n")
CONFIG_SEEDS["025-tabs-and-spaces"] = "[core]\n\tkey\t=\tvalue with spaces\t\n"
CONFIG_SEEDS["026-quoted-value"] = '[core]\nkey = "quoted value"\n'
CONFIG_SEEDS["027-backslashes"] = "[core]\nkey = C:\\\\Windows\\\\Path\n"
CONFIG_SEEDS["028-unicode"] = "[core]\nkey = 中文值 🎉\n[profiles.中文]\nfix_tier = base\n"
CONFIG_SEEDS["029-empty-section"] = "[core]\n[empty]\n[also-empty]\n"
CONFIG_SEEDS["030-section-weird-chars"] = "[sec tion!@#$%]\nkey = 1\n"
CONFIG_SEEDS["031-detect-empty-target"] = ("[profiles.p]\nfix_tier = base\n"
                                          "detect.0.on_command = \n")
CONFIG_SEEDS["032-detect-bad-kind"] = ("[profiles.p]\nfix_tier = base\n"
                                       "detect.0.on_magic = something\n")
CONFIG_SEEDS["033-many-sections"] = "".join(
    "[s%d]\nk = v%d\n" % (i, i) for i in range(500))
CONFIG_SEEDS["034-repeated-concat"] = BASE_CONFIG * 5
CONFIG_SEEDS["035-key-only-spaces"] = "[core]\n   \n\t\nkey = 1\n"
CONFIG_SEEDS["036-value-semicolon"] = "[core]\nkey = value ; trailing comment?\n"
CONFIG_SEEDS["037-nested-brackets"] = "[core]\nkey = [[nested]]\n"
CONFIG_SEEDS["038-detect-regex-ugly"] = ("[profiles.p]\nfix_tier = base\n"
                                         "detect.0.on_file = /etc/passwd\n"
                                         "detect.0.expect_regex = ^(a+)+$\n")
CONFIG_SEEDS["039-huge-count-keys"] = "".join(
    "[core]\nk%d = %d\n" % (i, i) for i in range(2000))

REGEX_SEEDS = {}
REGEX_SEEDS["001-literal"] = "hello\nhello world\nsay hello\nbye\n"
REGEX_SEEDS["002-star-plus"] = "a*b+\naaabbb\nb\na\nccc\n"
REGEX_SEEDS["003-alt-groups"] = "(foo|bar)+baz\nfoobarbaz\nbaz\nfoo\nbarbaz\n"
REGEX_SEEDS["004-char-class"] = "[[:alpha:]]+\nabc123\n123\nAbC\n"
REGEX_SEEDS["005-anchors"] = "^foo.*bar$\nfoobar\nxfoobar\nfoo bar\n"
REGEX_SEEDS["006-interval"] = "a{2,5}\na\naaa\naaaaaa\n"
REGEX_SEEDS["007-interval-open"] = "a{2,}\na\naaaaaaaa\n"
REGEX_SEEDS["008-interval-comma-only"] = "a{,3}\n\naaa\naaaa\n"
REGEX_SEEDS["009-unclosed-bracket"] = "[abc\nabc\n[\n"
REGEX_SEEDS["010-unclosed-paren"] = "(abc\nabc\n(\n"
REGEX_SEEDS["011-trailing-star"] = "*abc\nabc\n*\n"
REGEX_SEEDS["012-interval-inverted"] = "a{5,2}\naaaaa\naa\n"
REGEX_SEEDS["013-interval-huge"] = "a{2,32767}\naa\na\n"
REGEX_SEEDS["014-interval-huge-range"] = "a{99999}\na\n"
REGEX_SEEDS["015-nested-groups"] = "((a)(b(c)))\nabc\nab\n"
REGEX_SEEDS["016-nested-quantifier"] = "(a+)+\naaaa\nb\n"
REGEX_SEEDS["017-star-of-star"] = "(a*)*\n\naaa\n"
REGEX_SEEDS["018-word-boundary"] = "\\bword\\b\nword\nsword\nwordy\n"
REGEX_SEEDS["019-classes"] = "\\w+\\s\\d+\nabc 123\nabc\n"
REGEX_SEEDS["020-neg-class"] = "[^a-z]+\nABC123\nabc\n"
REGEX_SEEDS["021-dot-newline"] = "a.b\naab\na\nb\na b\n"
REGEX_SEEDS["022-escaped"] = "\\.\\*\\+\n.*+\nabc\n"
REGEX_SEEDS["023-long-literal"] = "x" * 5000 + "\n" + "x" * 5000 + "\nshort\n"
REGEX_SEEDS["024-empty-pattern"] = "\nanything\n\n"
REGEX_SEEDS["025-empty-subject"] = "abc\n\nabc\n"
REGEX_SEEDS["026-brace-literal"] = "a{b}\nab\na{b}\n"
REGEX_SEEDS["027-brace-empty"] = "a{}\na{}\na\n"
REGEX_SEEDS["028-quant-no-atom"] = "{2,3}abc\nabc\n"
REGEX_SEEDS["029-paren-literal"] = "a)b\nab\na)b\n"
REGEX_SEEDS["030-range-dash"] = "[a-z-0-9]+\nabc-123\nABC\n"
REGEX_SEEDS["031-caret-in-class"] = "[^]a]+\n]\n]\n"
REGEX_SEEDS["032-dollar-mid"] = "a$b\nab\na$b\n"
REGEX_SEEDS["033-backslash-end"] = "abc\\\nabc\n"
REGEX_SEEDS["034-many-alts"] = "|".join("opt%d" % i for i in range(200)) + "\nopt199\nopt0\nnone\n"
REGEX_SEEDS["035-repeated-pattern"] = ("ab" * 1000) + "\n" + ("ab" * 1000) + "\n"
# N1 回归种子：40k 层嵌套括号。ASan 下栈溢出（deep6 N1，另一分片
# 修复）；见 tests/fuzz/known-crashes.txt。原生 8MB 栈可通过。
REGEX_SEEDS["050-deep-nest-40000"] = ("(" * 40000 + "a" + ")" * 40000
                                      + "\na\n")

DETECT_SEEDS = {}
# 字段顺序：kind / target / expect / expect_regex / expect_contains /
# expect_exit / exists（空行 = 未设）。
DETECT_SEEDS["001-cmd-uname"] = "0\nuname -s\nLinux\n\n\n\n"
DETECT_SEEDS["002-cmd-uname-regex"] = "0\nuname -s\n\n^Linux$\n\n\n"
DETECT_SEEDS["003-cmd-uname-contains"] = "0\nuname -a\n\n\nLinux\n\n"
DETECT_SEEDS["004-cmd-uname-exit"] = "0\nuname -s\n\n\n\n0\n"
DETECT_SEEDS["005-cmd-not-whitelisted"] = "0\nrm -rf /\n\n\n\n\n"
DETECT_SEEDS["006-cmd-hostname-write"] = "0\nhostname newname\n\n\n\n\n"
DETECT_SEEDS["007-cmd-hostname-fqdn"] = "0\nhostname -f\n\n\n\n\n"
DETECT_SEEDS["008-cmd-too-many-args"] = "0\n" + "uname " + " ".join("a%d" % i for i in range(40)) + "\n\n\n\n\n"
DETECT_SEEDS["009-cmd-empty-target"] = "0\n\nLinux\n\n\n\n"
DETECT_SEEDS["010-cmd-no-condition"] = "0\nuname -s\n\n\n\n\n"
DETECT_SEEDS["011-file-exists"] = "1\n/etc/debian_version\n\n\n\n\n1\n"
DETECT_SEEDS["012-file-missing"] = "1\n/no/such/file/anywhere\n\n\n\n\n1\n"
DETECT_SEEDS["013-file-regex"] = "1\n/etc/os-release\n\n^ID=\n\n\n"
DETECT_SEEDS["014-file-dev-null"] = "1\n/dev/null\n\n\n\n\n1\n"
DETECT_SEEDS["015-file-dir"] = "1\n/etc\n\n\n\n\n1\n"
DETECT_SEEDS["016-fact-os-name"] = "2\nos.name\nLinux\n\n\n\n"
DETECT_SEEDS["017-fact-release-regex"] = "2\nos_release.id\n\n^(ubuntu|debian)$\n\n\n"
DETECT_SEEDS["018-fact-bad-key"] = "2\nbadkeywithoutdot\nLinux\n\n\n\n"
DETECT_SEEDS["019-fact-double-dot"] = "2\nos..name\nLinux\n\n\n\n"
DETECT_SEEDS["020-fact-empty-target"] = "2\n\nLinux\n\n\n\n"
DETECT_SEEDS["021-kind-invalid"] = "9\nos.name\nLinux\n\n\n\n"
DETECT_SEEDS["022-kind-empty"] = "\nos.name\nLinux\n\n\n\n"
DETECT_SEEDS["023-fact-missing-key"] = "2\nwindows.product_type\nServer\n\n\n\n"
DETECT_SEEDS["024-file-empty-regex"] = "1\n/etc/hostname\n\n\n\n\n"

DIFF_SEEDS = {}
DIFF_SEEDS["001-valid-small"] = (
    '[{"id":"a","sev":"PASS","msg":"ok"},{"id":"b","sev":"FAIL","msg":"x"}]'
    '[{"id":"a","sev":"PASS","msg":"ok"},{"id":"b","sev":"PASS","msg":"x"}]')
DIFF_SEEDS["002-valid-many"] = (
    "[" + ",".join('{"id":"c%d","sev":"PASS","msg":"m"}' % i for i in range(50)) + "]"
    "[" + ",".join('{"id":"c%d","sev":"FAIL","msg":"m"}' % i for i in range(50)) + "]")
DIFF_SEEDS["003-truncated"] = '[{"id":"a","sev":"PASS","msg":"ok"}'
DIFF_SEEDS["004-empty-array"] = "[][]"
DIFF_SEEDS["005-missing-id"] = ('[{"sev":"PASS","msg":"m"}]'
                               '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["006-missing-sev"] = ('[{"id":"a","msg":"m"}]'
                                '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["007-nonstring-value"] = ('[{"id":123,"sev":"PASS","msg":"m"}]'
                                    '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["008-unicode-escape"] = (
    r'[{"id":"a","sev":"PASS","msg":"\u4e2d\u6587"}]'
    r'[{"id":"a","sev":"FAIL","msg":"\ud83d\ude00"}]')
DIFF_SEEDS["009-lone-surrogate"] = (
    r'[{"id":"a","sev":"PASS","msg":"\ud800"}]'
    r'[{"id":"a","sev":"PASS","msg":"x"}]')
DIFF_SEEDS["010-trailing-garbage"] = ('[{"id":"a","sev":"PASS","msg":"m"}]xyz'
                                    '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["011-single-quotes"] = ("[{'id':'a','sev':'PASS','msg':'m'}]"
                                  '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["012-nested-object"] = ('[{"id":"a","sev":"PASS","msg":{"x":1}}]'
                                 '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["013-duplicate-ids"] = ('[{"id":"a","sev":"PASS","msg":"m"},{"id":"a","sev":"FAIL","msg":"m"}]'
                                 '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["014-huge-id"] = ('[{"id":"' + "i" * 100000 + '","sev":"PASS","msg":"m"}]'
                            '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["015-nul-bytes"] = b'[{"id":"a","sev":"PASS","msg":"m\x00"}]'
DIFF_SEEDS["016-binary-bytes"] = bytes(range(256))
DIFF_SEEDS["017-control-char"] = '[{"id":"a","sev":"PASS","msg":"line1\nline2"}]'
DIFF_SEEDS["018-unknown-sev"] = ('[{"id":"a","sev":"BOGUS","msg":"m"}]'
                               '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["019-empty-object"] = ('[{}]'
                                 '[{"id":"a","sev":"PASS","msg":"m"}]')
DIFF_SEEDS["020-whitespace"] = ('  [  {  "id"  :  "a"  ,  "sev"  :  "PASS"  ,  "msg"  :  "m"  }  ]  '
                               '[{"id":"a","sev":"PASS","msg":"m"}]')


def write_all():
    groups = [("config", CONFIG_SEEDS), ("regex", REGEX_SEEDS),
              ("detect", DETECT_SEEDS), ("diff_json", DIFF_SEEDS)]
    for group, seeds in groups:
        d = os.path.join(CORPUS, group)
        os.makedirs(d, exist_ok=True)
        for name, data in sorted(seeds.items()):
            p = os.path.join(d, name)
            if isinstance(data, bytes):
                with open(p, "wb") as f:
                    f.write(data)
            else:
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(data)
            print("wrote %s (%d bytes)" % (p, os.path.getsize(p)))


if __name__ == "__main__":
    write_all()
