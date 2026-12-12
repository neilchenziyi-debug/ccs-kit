#!/usr/bin/env python3
"""run-fuzz.py — ccs-kit fuzz runner（deep6 N3，v2 make fuzz-run 的恢复版）。

对一个 fuzz 入口二进制做两阶段运行：
  A. 语料阶段：corpus 目录下每个种子跑一次；
  B. 变异阶段：--rounds 轮确定性变异（字节翻转/截断/复制/插入/
     NUL 注入/切片拼接，变异后 ≤64 KiB），每轮单独进程跑。

判定：驱动约定“非崩溃恒返回 0”，故任何非 0 退出码（信号亦然）
即 crash；超时（--timeout，默认 10s）即 hang。crash/hang 的
输入与日志保存在 <workdir>/crashes/<入口名>/。

已知问题：--known 文件列出的语料基名（如 deep6 N1 的深嵌套
正则种子）在 A 阶段 crash 时记为 KNOWN，不计入失败；且不作
变异基底，避免已知问题刷出重复“新 crash”。变异轮里出现的
任何 crash/timeout 都算新的失败。

确定性：random.Random(--seed)，语料按文件名排序；同一 seed
下两次运行的轮次与变异完全一致。

用法：
  python3 run-fuzz.py --bin tests/fuzz/bin/fuzz_config \\
      --corpus tests/fuzz/corpus/config --rounds 500 \\
      --workdir tests/fuzz/work/fuzz_config --seed 20261208
退出码：0=无新 crash/timeout；1=有新 crash/timeout；2=用法错误。
"""
import argparse
import os
import random
import shutil
import subprocess
import sys

MAX_MUTATED_SIZE = 64 * 1024


def load_known(path):
    known = {}
    if not path:
        return known
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name = line.split("#", 1)[0].strip()
            if name:
                known[name] = line
    return known


def mutate(rng, data, other_seeds):
    """对 data 做 1-3 次变异，返回新 bytes（≤64 KiB）。"""
    buf = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        if not buf:
            buf += bytes(rng.randrange(256) for _ in range(rng.randint(1, 64)))
            continue
        op = rng.randrange(8)
        if op == 0:  # 字节翻转
            for _ in range(rng.randint(1, 8)):
                buf[rng.randrange(len(buf))] = rng.randrange(256)
        elif op == 1:  # 位翻转
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
        elif op == 2:  # 截断
            buf = buf[: rng.randrange(len(buf) + 1)]
        elif op == 3:  # 复制切片
            a = rng.randrange(len(buf))
            b = min(len(buf), a + rng.randint(1, 256))
            at = rng.randrange(len(buf) + 1)
            buf[at:at] = buf[a:b]
        elif op == 4:  # 插入随机字节
            at = rng.randrange(len(buf) + 1)
            buf[at:at] = bytes(rng.randrange(256)
                               for _ in range(rng.randint(1, 128)))
        elif op == 5:  # NUL 注入
            at = rng.randrange(len(buf) + 1)
            buf[at:at] = b"\x00" * rng.randint(1, 4)
        elif op == 6:  # 切片替换为随机字节
            a = rng.randrange(len(buf))
            b = min(len(buf), a + rng.randint(1, 128))
            buf[a:b] = bytes(rng.randrange(256) for _ in range(b - a))
        else:  # 从另一份语料拼接切片
            if other_seeds:
                src = rng.choice(other_seeds)
                if src:
                    a = rng.randrange(len(src))
                    b = min(len(src), a + rng.randint(1, 256))
                    at = rng.randrange(len(buf) + 1)
                    buf[at:at] = src[a:b]
        if len(buf) > MAX_MUTATED_SIZE:
            buf = buf[:MAX_MUTATED_SIZE]
    return bytes(buf)


def run_once(binary, input_path, workdir, timeout):
    """跑一次；返回 (status, output)：status ∈ ok/crash/timeout。"""
    try:
        r = subprocess.run([binary, input_path, workdir],
                           cwd=workdir, capture_output=True,
                           timeout=timeout)
        if r.returncode == 0:
            return "ok", b""
        out = (r.stdout or b"") + (r.stderr or b"")
        return "crash", out
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"") + (e.stderr or b"")
        return "timeout", out


def save_case(crash_dir, seq, kind, data, output):
    os.makedirs(crash_dir, exist_ok=True)
    base = os.path.join(crash_dir, "%03d-%s" % (seq, kind))
    with open(base + ".input", "wb") as f:
        f.write(data)
    with open(base + ".log", "wb") as f:
        f.write(output or b"")


def main():
    ap = argparse.ArgumentParser(description="ccs-kit fuzz runner (N3)")
    ap.add_argument("--bin", required=True)
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--rounds", type=int, default=500)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--seed", type=int, default=20261208)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--known", default=None)
    args = ap.parse_args()

    binary = os.path.abspath(args.bin)
    corpus_dir = os.path.abspath(args.corpus)
    workdir = os.path.abspath(args.workdir)
    entry = os.path.basename(binary)
    crash_dir = os.path.join(workdir, "crashes", entry)
    if not os.path.isfile(binary):
        print("run-fuzz: binary not found: %s" % binary, file=sys.stderr)
        return 2
    if not os.path.isdir(corpus_dir):
        print("run-fuzz: corpus dir not found: %s" % corpus_dir,
              file=sys.stderr)
        return 2
    os.makedirs(workdir, exist_ok=True)
    known = load_known(args.known)

    names = sorted(n for n in os.listdir(corpus_dir)
                   if os.path.isfile(os.path.join(corpus_dir, n)))
    seeds = {}
    for n in names:
        with open(os.path.join(corpus_dir, n), "rb") as f:
            seeds[n] = f.read()

    stats = {"corpus": 0, "corpus_known": 0, "rounds": 0,
             "crash": 0, "timeout": 0}
    seq = 0

    # A 阶段：语料各跑一次。
    for n in names:
        path = os.path.join(corpus_dir, n)
        status, out = run_once(binary, path, workdir, args.timeout)
        stats["corpus"] += 1
        if status == "ok":
            continue
        if n in known:
            stats["corpus_known"] += 1
            print("[KNOWN] %s: %s (see %s)" % (n, status,
                                                args.known or "known list"))
            continue
        seq += 1
        stats[status] += 1
        save_case(crash_dir, seq, status, seeds[n], out)
        print("[NEW %s] corpus %s" % (status.upper(), n))

    # B 阶段：确定性变异（已知问题种子不作变异基底）。
    bases = [n for n in names if n not in known]
    rng = random.Random(args.seed)
    for i in range(args.rounds):
        base_name = rng.choice(bases)
        others = [seeds[n] for n in bases if n != base_name]
        data = mutate(rng, seeds[base_name], others)
        tmp = os.path.join(workdir, "mutated.bin")
        with open(tmp, "wb") as f:
            f.write(data)
        status, out = run_once(binary, tmp, workdir, args.timeout)
        stats["rounds"] += 1
        if status == "ok":
            continue
        seq += 1
        stats[status] += 1
        save_case(crash_dir, seq, status, data, out)
        print("[NEW %s] round %d (base %s)" % (status.upper(), i, base_name))

    lines = [
        "entry: %s" % entry,
        "binary: %s" % binary,
        "corpus dir: %s" % corpus_dir,
        "seed: %d" % args.seed,
        "corpus runs: %d (known crashes: %d)" % (stats["corpus"],
                                                  stats["corpus_known"]),
        "mutation rounds: %d" % stats["rounds"],
        "new crashes: %d" % stats["crash"],
        "timeouts: %d" % stats["timeout"],
        "result: %s" % ("FAIL" if (stats["crash"] or stats["timeout"])
                        else "PASS"),
    ]
    summary = "\n".join(lines) + "\n"
    print(summary)
    with open(os.path.join(workdir, "summary-%s.txt" % entry), "w",
              encoding="utf-8") as f:
        f.write(summary)
    return 1 if (stats["crash"] or stats["timeout"]) else 0


if __name__ == "__main__":
    sys.exit(main())
