#!/usr/bin/env python3
"""Build-input hash helper (deep39 B-P2).

Replaces find|xargs|sha256sum pipelines in Makefile
cp-manifest: pipeline failures were swallowed (no pipefail
in dash), symlinked inputs were silently skipped by
find -type f, unreadable inputs could hash as absent.

Usage:
  build-input-hash.py source   # src/configs *.c|h|conf + Makefile
                               # (deep50: source scope is
                               # intentionally narrow - it
                               # does NOT cover collector/
                               # tests/tools/root files;
                               # full covers those)
  build-input-hash.py full     # source + tests/tools/tool/.github
                               # *.c|h|conf|py|sh|yml|VERSION +
                               # explicit collector/ignore files

Fail-closed: symlink, non-regular, unreadable, or missing
explicit input -> exit 1, no hash printed. Hash covers
relative path + content, deterministic order.
"""
import hashlib
import os
import sys

EXPLICIT_FULL = [
    "Makefile", "Containerfile",
    "collector/vm-test-collect.sh",
    "collector/vm-test-collect.ps1",
    "collector/README.md",
    "tools/cosmocc/installed-manifest.sha256",
    "tools/cosmocc/VERSION",
    ".gitignore", ".dockerignore",
    # deep45 B-P2-13
    "README.md",
]


# deep43 B-P2-6: collect ALL files under the roots
# (extension whitelist silently left new input kinds
# outside the hash); exclusions are explicit and
# anchored - build byproducts only, never a bare
# "tools" pattern that could drop ccs-kit/tools inputs.
EXCLUDE_DIRS = {
    "tools/cosmocc",        # toolchain body (explicit
                            # VERSION/manifest still count)
    "tests/fuzz/bin", "tests/fuzz/obj", "tests/fuzz/work",
}
# deep49 B-P2-7: __pycache__/.pyc are Python bytecode
# by definition at any level - running a repo tool
# must not drift the hash. This deliberately relaxes
# the deep48 anchored-only rule for this one generated
# name (a hand-authored input cannot live in a
# __pycache__ dir or carry .pyc and stay an input).
EXCLUDE_DIR_NAMES = {"__pycache__"}
# deep48 B-P2: top-level directory classification;
# unclassified top-level dir fails closed in full mode
KNOWN_TOP_DIRS = {
    "src", "configs", "tests", "tools", "tool",
    ".github", "probe", "collector", "docs",
    "dist", "ccs-audit-out", ".git",
    "repro",  # local scratch, explicitly not an input
}
# deep44 B-P2-12: exclusions anchored to repo-root
# relative paths / named directories only; a same-named
# file under tools/ or tests/fuzz/corpus is an input
EXCLUDE_ROOT_FILES = {"ccs-audit", "ccs-audit-prod",
                      "ccs-audit.com", "ccs-audit.bsd",
                      "ccs-audit.com.dbg",
                      "ccs-audit.aarch64.elf",
                      "ccs-audit-prod.com", ".ccs-build-id",
                      ".ccs-build-id.tmp", ".ccs-cflags",
                      ".ccs-cflags.tmp"}
EXCLUDE_EXT_DIRS = {
    # ext -> directories (repo-relative prefixes) where
    # that extension is a build byproduct
    ".o": ("src/", "tests/"),
    ".d": ("src/", "tests/"),
    ".com": ("dist/",),
    ".dbg": ("dist/",),
    ".elf": ("dist/", "tests/fuzz/"),
    ".exe": ("dist/", "tests/fuzz/"),
    ".tar.gz": ("dist/",),
    ".tgz": ("dist/",),
    ".zip": ("dist/",),
    ".partial": ("tests/fuzz/",),
    ".bak": ("tests/fuzz/",),
    ".orig": ("tests/fuzz/",),
}


def _excluded_file(rel):
    if rel in EXCLUDE_ROOT_FILES:
        return True
    if rel.lower().endswith(".pyc"):
        return True
    if rel.endswith("~") and "/" not in rel:
        return True
    lower = rel.lower()
    for ext, dirs in EXCLUDE_EXT_DIRS.items():
        if lower.endswith(ext) and \
                any(rel.startswith(d) for d in dirs):
            return True
    return False


def collect(roots, exts, explicit):
    # exts kept for call-site compatibility; deep43
    # collects all non-excluded files regardless
    files = set()
    for root in roots:
        # deep47 B-P2-8: root itself a symlink must not
        # walk outside the tree
        if os.path.islink(root):
            raise SystemExit(
                "build-input-hash: symlinked root %s" % root)
        if not os.path.isdir(root):
            raise SystemExit("build-input-hash: missing root %s" % root)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for d in list(dirnames):
                full = os.path.join(dirpath, d)
                if os.path.islink(full):
                    raise SystemExit(
                        "build-input-hash: symlinked dir %s" % full)
                rel = full.replace(os.sep, "/")
                if rel in EXCLUDE_DIRS or \
                        d in EXCLUDE_DIR_NAMES:
                    dirnames.remove(d)
                else:
                    # deep45 B-P2-13: empty-dir add/remove
                    # changes the hash
                    files.add(rel + "/")
            for name in filenames:
                rel = os.path.join(dirpath, name)
                if _excluded_file(rel.replace(os.sep, "/")):
                    continue
                files.add(rel)
    for path in explicit:
        files.add(path)
    return sorted(files)


def main():
    # deep40 B-P2: anchor walk to repo root (script's
    # parent dir), fail-closed from any cwd
    repo = os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))
    os.chdir(repo)
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    # deep49 B-P2-7: top-level classification applies
    # to source mode too
    if mode in ("source", "full"):
        for n in sorted(os.listdir(".")):
            if (os.path.isdir(n) or os.path.islink(n)) \
                    and n not in KNOWN_TOP_DIRS:
                print("build-input-hash: unclassified "
                      "top-level directory %s (classify it "
                      "in KNOWN_TOP_DIRS or remove it)" % n,
                      file=sys.stderr)
                return 1
    if mode == "source":
        # deep47 B-P2-8: root *.mk/*.make includes are
        # build inputs too
        root_mk = [n for n in sorted(os.listdir("."))
                   if n.endswith(".mk") or n.endswith(".make")]
        files = collect(["src", "configs"],
                        {".c", ".h", ".conf", ".md", ".json"},
                        ["Makefile"] + root_mk)
    elif mode == "full":
        # deep42 B-P2-10: md/json/csv/txt inputs and the
        # probe/ tree were outside the hash
        files = collect(
            ["src", "configs", "tests", "tools", "tool",
             ".github", "probe", "collector", "docs"],
            {".c", ".h", ".conf", ".py", ".sh", ".yml",
             ".yaml", ".toml", ".md", ".json", ".csv",
             ".txt"},
            EXPLICIT_FULL)
        # deep47 B-P2-8: every root regular file counts
        # (anchored byproduct/tarball exclusions only);
        # root symlinks enter the list and fail closed
        for n in sorted(os.listdir(".")):
            if os.path.isdir(n) and not os.path.islink(n):
                continue
            if _excluded_file(n):
                continue
            if n.lower().endswith((".tar.gz", ".tgz", ".zip")):
                continue
            if n not in files:
                files.append(n)
        files = sorted(set(files))
    else:
        print("usage: build-input-hash.py source|full",
              file=sys.stderr)
        return 2
    h = hashlib.sha256()
    for path in files:
        if path.endswith("/"):
            h.update(path.encode("utf-8"))
            h.update(b"\0dir\n")
            continue
        if os.path.islink(path) or not os.path.isfile(path):
            print("build-input-hash: input not regular file: %s"
                  % path, file=sys.stderr)
            return 1
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as exc:
            print("build-input-hash: unreadable input %s: %s"
                  % (path, exc), file=sys.stderr)
            return 1
        h.update(path.encode("utf-8"))
        h.update(b"\0")
        # deep41 B-P2: file mode in hash (exec bit matters)
        # deep42 B-P2-10: include setuid/setgid/sticky bits
        h.update(oct(os.stat(path).st_mode & 0o7777).encode())
        h.update(b"\0")
        h.update(hashlib.sha256(data).hexdigest().encode())
        h.update(b"\n")
    print(h.hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
