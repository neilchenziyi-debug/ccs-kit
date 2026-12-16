# ccs-audit 可重复构建容器（P1-5，2026-12-06）
#
# 选 Containerfile 而不是 Dockerfile 的理由：两者语法相同，但
# Containerfile 是 podman 的原生约定名，同时 `docker build -f
# Containerfile` 也能用——一份文件覆盖两种运行时，不用维护两份。
# 基础镜像用 debian:bookworm-slim（Debian 12，与 CP Debian 12 靶机同
# 大版本系；bookworm 是固定大版本 tag，不用 latest）。
#
# 构建 + 自检证明：
#   podman build -f Containerfile -t ccs-audit-repro .   # 或 docker build
# 一键复现见 tool/repro-container.sh，日志写 verify-logs/container-build.log。
#
# 注意：本容器只做原生 gcc 构建 + selftest（P1-5 要求的可重复构建证明）。
# APE 产物（make cosmo / make cp-artifact）需要锁定版 cosmocc 工具链，
# 容器内须另行按 tools/cosmocc/VERSION 安装（见 docs/container-build.md）。
# deep47 B-P2-9: base pinned by digest (queried from
# Docker Hub registry 2026-12-16); apt packages remain
# unpinned - bookworm archive drops superseded
# versions, pinning would break rebuilds (residual).
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# 构建依赖：与 .github/workflows/ci.yml linux job 的 apt 列表同口径
# （gcc make zip unzip libcrypt-dev），另加 git（仅供核对源码版本，
# 如 git rev-parse HEAD；构建本身不依赖 .git）与 python3（manifest
# JSON 生成 tools/cp-manifest-json.py 需要，U6；cp-manifest 缺
# python3 时 fail-closed）。
# 注意：本镜像无 systemd（无 systemctl、无 /run/systemd/system），
# 自检不得依赖宿主 systemd——fake systemctl 桩组经 svc 注入驱动
# （deep9 P1-18），lsb_release/hostname -f 等环境前提缺失时相关
# 断言 SKIP 而非 FAIL。
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc make zip unzip libcrypt-dev ca-certificates git python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY . /work

# 自检须在 umask 022 下跑：Makefile 的 selftest 目标内部已强制
# umask 022（基线已知：默认 umask 0007 下 test_vendor_extended 附近
# 段错误，见 docs/container-build.md），此处直接调 make 目标即可。
RUN make gcc && make selftest
