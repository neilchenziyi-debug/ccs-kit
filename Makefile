# ccs-audit Makefile
# 构建入口说明（返工 #9）：
#   make          默认：先原生 gcc 构建 ./ccs-audit；cosmocc 可用时同时构建
#                 APE 产物 ccs-audit.com（即默认走 cosmo），不可用时打印
#                 明确提示并只交付原生构建（不算失败）。
#   make gcc      仅原生 gcc 构建 ./ccs-audit。
#   make cosmo    仅 APE 构建（cosmocc 缺失时报错退出）。
#   make cp-artifact  CP artifact 一键构建（M6-A，设计 §4.3 第 7 条）：
#                 selftest 门禁 → APE build → schema validate → pack/bake →
#                 隔离空目录回读/show-config smoke → sha256/manifest
#                 （manifest 含内嵌条目清单 embedded_entries），产物进 dist/。
#                 cosmocc 缺失时诚实失败，绝不用原生 binary 冒充 universal artifact。
#   make cp-artifact-win  同上，Windows 变体（D4-P2-39）：baked 配置换
#                 configs/cp-win11-baked.conf，产物 dist/ccs-audit-cp-win11.com
#                 + dist/manifest-win11.json；Windows 侧 MinGW 构建与真机
#                 运行均未验证，见 docs/release-checklist.md A14。
#   make bsd-native  BSD 原生构建（全量 SRC + clang -static；缺 clang 时提示）。
#   make selftest 构建并运行内置自检。
#   make selftest-asan / selftest-ubsan / selftest-sanitizers
#                 sanitizer 便捷目标（deep6 N3，v2 失传后恢复）：clean 后以
#                 sanitizer 标志重建并跑全量自检（+ list-checks / cli-smoke；
#                 sanitizers 另加 scan 冒烟），口径与 CI sanitizers job 一致。
#   make fuzz     构建四个 fuzz 驱动（tests/fuzz/bin/，ASan+UBSan）。
#   make fuzz-run 每入口语料各跑一次 + FUZZ_ROUNDS 轮确定性变异
#                 （默认 500/入口，合计 2000 轮，呼应 v2“fuzz 2000 轮”口径）。
#   make fuzz-corpus  从 tests/fuzz/gen-corpus.py 重新生成语料。
# CCS_SELFTEST_BUILD（返工 #8）：正式二进制为单一产物，故默认构建即给
# tests/selftest.o 与 src/core/txn.o 注入该宏——txn 的静态串检查在带宏
# 构建中直接拒绝含 "$( " / ';' 的载荷（编译期守护，无运行时开关）。
#
# P1-3（2026-12-05 Devin 审查）：GNU Make >= 4.x 强制要求。
# macOS 自带 /usr/bin/make 是 GNU Make 3.81，在解析约 145 行的
# SCHEMA_VERSION $(shell sed ...) 行（参数内含括号）时报
# "unterminated call to function 'shell': missing ')'"。
# 本检查放在所有 $(shell ...) 展开之前：3.81 的 MAKE_VERSION 为 "3.81"，
# filter 命中 4.x/5.x 之外即 $(error) 干净退出并指引 gmake，而不是让
# 操作者去猜那行 cryptic 的解析报错。注意：本机无 macOS、无 Make 3.81，
# 此拦截未在真实 3.81 上验证过——若 3.81 在读到本检查前仍先报解析错，
# 以 docs/macos-build.md 的说明与 gmake 引导为准（文档是最终后盾）。
# macOS 原生构建不受支持（O_NOFOLLOW/flock、st_atim/st_mtim、ops.c 的
# Linux utmp 结构均不兼容，见 docs/macos-build.md）；L1（2026-12-06）：
# Darwin fail-fast 已前移到 Makefile 解析期（见下 _NATIVE_GOALS 检查，
# 目标含 all/gcc/selftest/selftest-asan/selftest-ubsan/selftest-sanitizers/
# fuzz/fuzz-run/cp-artifact/cp-artifact-win/cp-artifact-mint 且 uname 为 Darwin 时 $(error)，
# 在任何编译开始前退出）；$(BIN) 规则内仍保留运行时检查作后备。
# cosmo 交叉构建目标不受影响。注意：本检查未在 macOS 真机验证过。
ifeq ($(filter 4.% 5.%,$(MAKE_VERSION)),)
$(error ccs-audit 需要 GNU Make >= 4.x（当前 '$(MAKE_VERSION)'）：macOS 请 brew install make 后用 gmake；见 docs/macos-build.md)
endif

CC      ?= gcc
# deep28 A-P2-2：构建标识注入（git 短提交 + dirty 标记），
# --version/show-config 可见，collector 确认屏打印核对；
# 无 git 时 unknown，不编造。
CCS_BUILD_ID := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell git diff --quiet 2>/dev/null && git diff --cached --quiet 2>/dev/null || echo +dirty)
CFLAGS  ?= -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
           -Wall -Wextra -Wpedantic -O2 -g \
           -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux \
           -Isrc/vendor/windows -Isrc/vendor/bsd
LDFLAGS ?=
CFLAGS += -DCCS_BUILD_ID=\"$(CCS_BUILD_ID)\"
# deep44 B-P2-10: header deps for every object compile
CFLAGS += -MMD -MP
# crypt()（passwd_policy 的 known_passwords 比对）原生构建需 -lcrypt；
# cosmo 规则不引用 LDFLAGS（cosmopolitan libc 自带 crypt），不受影响。
# MinGW（Windows 构建）无 libcrypt：known_passwords 比对在源码侧经
# __has_include(<crypt.h>) 降级为 F_UNSUPPORTED（诚实标注），不链接。
UNAME_S := $(shell uname -s 2>/dev/null)
# MinGW 判定谓词（低-16）：三条构建路线共用，不许只看宿主 uname——
# Linux→MinGW 交叉编译时 uname 仍是 Linux，须看 $(CC) 是否含 mingw；
# 原生 MSYS2（CI windows job）的 CC 只是 cc/gcc，靠 uname 含 MINGW
# 或 MSYSTEM 环境变量识别；原生 Linux 三者皆无、非 MinGW。
# deep7 F6：本谓词须在下方 Darwin 检查之前求值——Darwin 检查按目标
# 平台而非宿主平台判断：MINGW=1（CC 含 mingw 的交叉编译）时跳过，
# 只拦原生 macOS 构建；否则 macOS 上唯一可行的 Windows 构建路径
# （make gcc CC=x86_64-w64-mingw32-gcc）会被解析期检查误杀。
MINGW := $(if $(findstring mingw,$(CC)),1,$(if $(findstring MINGW,$(UNAME_S)),1,$(if $(MSYSTEM),1,)))
# L1（2026-12-06）：macOS fail-fast 前移到解析期。原先检查只在 $(BIN)
# 链接规则内，对象文件会先编译、报 O_NOFOLLOW/flock 等晦涩错误后才
# 失败，与“优雅退出并指回 docs/macos-build.md”的设计意图不符。
# 本检查只拦需要原生 gcc 构建的目标（all/gcc/selftest/selftest-asan/
# selftest-ubsan/selftest-sanitizers/fuzz/fuzz-run/cp-artifact/cp-artifact-win/cp-artifact-mint；
# 空目标即默认 all）；cosmo/clean/check-cosmocc/bsd-native 不受影响。
# $(BIN) 规则内的运行时检查保留作后备。注意：未在 macOS 真机验证
# （本机无 macOS）；Darwin 判定仅依据解析期 $(shell uname -s)，
# 可用 `make gcc UNAME_S=Darwin` 模拟触发（见 docs/macos-build.md）。
# 跨编译例外（deep7 F6）：MINGW=1 时不触发，见上。
_NATIVE_GOALS := $(if $(MAKECMDGOALS),$(MAKECMDGOALS),all)
ifneq ($(filter all gcc selftest selftest-asan selftest-ubsan selftest-sanitizers fuzz fuzz-run cp-artifact cp-artifact-win cp-artifact-mint cp-artifact-server,$(_NATIVE_GOALS)),)
ifeq ($(UNAME_S),Darwin)
ifeq ($(MINGW),)
$(error ccs-audit: macOS 原生构建不受支持（L1）：O_NOFOLLOW/flock、st_atim/st_mtim、ops.c 的 Linux utmp 结构均不兼容；macOS 只作构建 host：见 docs/macos-build.md（容器化 Linux 构建，或 Homebrew gmake + cosmocc 交叉构建 make cosmo）。本检查未在 macOS 真机验证。)
endif
endif
endif
ifeq ($(MINGW),)
LDFLAGS += -lcrypt
endif

# M1 自检组（v3）：用 /tmp mkdtemp 沙箱，属 POSIX-only；Windows 构建暂不编入，
# selftest.c 内对应调用亦以 _WIN32 守卫（见 SKIP-GROUP）。
ifeq ($(MINGW),)
M1_TEST_SRC = tests/selftest_m1_profile.c \
      tests/selftest_m1_detect.c \
      tests/selftest_m1_fixtier.c \
      tests/selftest_m1_report.c \
      tests/selftest_m1_scenario.c \
      tests/selftest_m1_templates.c \
      tests/selftest_m1_cli.c \
      tests/selftest_m2_forensics.c \
      tests/selftest_m2_shared.c \
      tests/selftest_m2_mint.c \
      tests/selftest_m2_cp19.c \
      tests/selftest_m2_depth.c \
      tests/selftest_m3_debian.c \
      tests/selftest_m3s_server.c \
      tests/selftest_m3s_roles.c \
      tests/selftest_m4_forensics.c \
      tests/selftest_m4_guesser.c \
      tests/selftest_m4_win_a.c \
      tests/selftest_m5_win_b.c \
      tests/selftest_m5_deep_forensics.c \
      tests/selftest_m5_guesser_deep.c \
      tests/selftest_m6_bake.c \
      tests/selftest_fix20251205_crit1.c \
      tests/selftest_fix20251205_high1.c \
      tests/selftest_fix20251205_high2.c \
      tests/selftest_fix20251205_med2.c \
      tests/selftest_fix20251205b_profile.c \
      tests/selftest_fix20251205b_term.c \
      tests/selftest_fix20251205b_minor12.c \
      tests/selftest_fix20251205b_minor345.c \
      tests/selftest_fix20251205b_header.c \
      tests/selftest_fix20251205c_p01.c \
      tests/selftest_fix20251205c_schema.c \
      tests/selftest_fix20251205c_platform.c \
      tests/selftest_fix20251205c_shardd.c \
      tests/selftest_fix20251205c_sharde.c \
      tests/selftest_fix20261206d_pack.c \
      tests/selftest_fix20261206d_json.c \
      tests/selftest_fix20261206d_txn.c \
      tests/selftest_fix20261206d_forensics_budget.c \
      tests/selftest_fix20261207e_txn.c \
      tests/selftest_fix20261207e_trust.c \
      tests/selftest_fix20261207e_parse.c \
      tests/selftest_fix20261208f_env.c \
      tests/selftest_fix20261208f_txn.c \
      tests/selftest_fix20261208f_forensics.c \
      tests/selftest_fix20261208f_win.c \
      tests/selftest_fix20261208f_ape.c \
      tests/selftest_fix20261208g_n2n5.c \
      tests/selftest_fix20261208g_n4.c \
      tests/selftest_fix20261209j_f8.c \
      tests/selftest_fix20261209j_win.c \
      tests/selftest_fix20261209j_small.c \
      tests/selftest_fix20261210k_a1.c \
      tests/selftest_fix20261210k_a2a3.c \
      tests/selftest_fix20261210k_a4a10.c \
      tests/selftest_fix20261210k_a6a9.c \
      tests/selftest_fix20261210k_b5.c \
      tests/selftest_fix20261211l_a.c \
      tests/selftest_fix20261211l_b.c \
      tests/selftest_fix20261211l_shardc.c \
      tests/selftest_fix20261211l_shardd.c \
      tests/selftest_fix20261211l_sharde.c \
      tests/selftest_fix20261211l_fixture.c \
      tests/selftest_fix20261212m_a.c \
      tests/selftest_fix20261212m_b.c \
      tests/selftest_fix20261212n_a.c \
      tests/selftest_fix20261212n_b.c \
      tests/selftest_fix20261212n_c.c \
      tests/selftest_fix20261212n_d.c \
      tests/selftest_win11_c.c \
      tests/selftest_win11_d.c \
      tests/selftest_win11_e.c \
      tests/selftest_win11_f.c \
      tests/selftest_fix20261212n_e.c \
      tests/selftest_fix20261212o_e.c \
      tests/selftest_fix20261212o_a.c \
      tests/selftest_fix20261212o_b.c \
      tests/selftest_fix20261212o_c.c \
      tests/selftest_fix20261212o_d.c \
      tests/selftest_fix20261212p_a.c \
      tests/selftest_fix20261212p_b.c \
      tests/selftest_fix20261212p_c.c \
      tests/selftest_fix20261212p_d.c \
      tests/selftest_fix20261212q_a.c \
      tests/selftest_fix20261212q_b.c \
      tests/selftest_fix20261212q_c.c \
      tests/selftest_fix20261212r_a.c \
      tests/selftest_fix20261212r_c.c \
      tests/selftest_fix20261212r_d.c \
      tests/selftest_fix20261212r_e.c \
      tests/selftest_fix20261212r_f.c \
      tests/selftest_fix20261212r_g.c \
      tests/selftest_fix20261212s.c \
      tests/selftest_fix20261213t.c \
      tests/selftest_fix20261213u_a.c \
      tests/selftest_fix20261213v_a.c \
      tests/selftest_fix20261213v_b.c \
      tests/selftest_fix20261213w_b.c \
      tests/selftest_fix20261213w_a.c \
      tests/selftest_fix20261213x_a.c \
      tests/selftest_fix20261213y_a.c \
      tests/selftest_fix20261213z_a.c \
      tests/selftest_fix20261213aa_a.c \
      tests/selftest_fix20261214ab_a.c \
      tests/selftest_fix20261214ac_a.c \
      tests/selftest_fix20261214ad_a.c \
      tests/selftest_fix20261214ae_a.c \
      tests/selftest_fix20261214af_a.c \
      tests/selftest_fix20261214ag_a.c \
      tests/selftest_fix20261214ah_a.c \
      tests/selftest_fix20261214ai_a.c \
      tests/selftest_fix20261214aj_a.c \
      tests/selftest_fix20261214ak_a.c \
      tests/selftest_fix20261214al_a.c \
      tests/selftest_fix20261214am_a.c \
      tests/selftest_fix20261215an_a.c \
      tests/selftest_fix20261215ao_a.c \
      tests/selftest_fix20261215ap_a.c \
      tests/selftest_fix20261215aq_a.c \
      tests/selftest_fix20261215ar_a.c \
      tests/selftest_fix20261215as_a.c \
      tests/selftest_fix20261215at_a.c \
      tests/selftest_fix20261215au_a.c \
      tests/selftest_fix20261215av_a.c \
      tests/selftest_fix20261215aw_a.c \
      tests/selftest_fix20261216ax_a.c \
      tests/selftest_fix20261216ay_a.c \
      tests/selftest_fix20261216az_a.c \
      tests/selftest_fix20261216ba_a.c \
      tests/selftest_fix20261216bb_a.c \
      tests/selftest_fix20261216bc_a.c \
      tests/selftest_fix20261216bd_a.c
endif

SRC = src/util.c \
      src/pathutil.c \
      src/compat.c \
      src/engine/posix.c \
      src/engine/windows.c \
      src/engine/winutil.c \
      src/config.c \
      src/core/txn.c \
      src/core/registry.c \
      src/core/profile.c \
      src/core/facts.c \
      src/core/detect.c \
      src/core/fix_tier.c \
      src/core/schema.c \
      src/core/cp_categories.c \
      src/core/check_difficulty.c \
      src/core/forensics.c \
      src/core/guesser.c \
      src/vendor/linux/checks_m2.c \
      src/vendor/linux/checks_mint.c \
      src/vendor/linux/checks_debian.c \
      src/ui.c \
      src/report.c \
      src/custom.c \
      src/ops.c \
      src/diff.c \
      src/vendor/linux/checks.c \
      src/vendor/linux/checks_v1.c \
      src/vendor/linux/checks_v2s.c \
      src/vendor/bsd/checks.c \
      src/vendor/windows/checks.c \
      src/vendor/windows/checks_server.c \
      src/vendor/windows/checks_win_a.c \
      src/vendor/windows/checks_win_b.c \
      src/vendor/windows/checks_win_c.c \
      src/vendor/windows/checks_win_d.c \
      src/vendor/windows/checks_win_e.c \
      src/vendor/windows/checks_win_f.c \
      tests/selftest.c \
      tests/selftest_linux2.c \
      tests/selftest_linux3.c \
      tests/selftest_win.c \
      tests/selftest_winengine.c \
      tests/selftest_compat.c \
      $(M1_TEST_SRC) \
      src/main.c

# compat 差分自检（高-6）：非 MinGW 构建中 src/compat.o 是空 TU，
# 差分语料需要一份强制启用引擎的副本单独链接（tests/compat_engine.o，
# 仅供自检调用，产品路径不引用）。MinGW 构建的 compat.o 本身即引擎，
# 不需要副本（且同名符号会冲突）。判定与 -lcrypt 共用 $(MINGW) 谓词
# （低-16：交叉编译时按目标编译器判定，不按宿主 uname）。
ifeq ($(MINGW),)
EXTRA_OBJ = tests/compat_engine.o
endif

OBJ = $(SRC:.c=.o) $(EXTRA_OBJ)
BIN = ccs-audit

# cosmocc 版本锁定（M6-A）：锁定 4.0.2，记录见 tools/cosmocc/VERSION
# （版本 + 官方下载 URL + 实测 sha256 + 安装路径）。
# 注意：cosmocc --version 只报告内嵌 GCC 版本（14.1.0），不报告
# Cosmopolitan 发布版本，无法从二进制反查版本号；因此“版本一致”的
# 判定是“同一份锁定安装”（见 check-cosmocc）：PATH 上的 cosmocc
# 只有与锁定路径指向同一文件时才接受，否则报错，绝不静默用错版。
COSMOCC_VERSION := 4.0.2
# schema 版本（唯一来源：src/core/schema.h 的 CCS_SCHEMA_VERSION）。
SCHEMA_VERSION := $(shell sed -n 's/^#define CCS_SCHEMA_VERSION "\(.*\)"/\1/p' src/core/schema.h)
# deep37 B-P2：COSMOCC_HOME 相对树根探测（../tools/cosmocc
# 存在用其 abspath，其次树内 tools/cosmocc，最后旧 home
# 路径；环境变量覆盖保留 ?=）
COSMOCC_HOME ?= $(if $(wildcard ../tools/cosmocc/bin/cosmocc),$(abspath ../tools/cosmocc),$(if $(wildcard tools/cosmocc/bin/cosmocc),$(abspath tools/cosmocc),$(HOME)/workspace/ccs-kit-v3/tools/cosmocc))
COSMOCC_LOCKED := $(COSMOCC_HOME)/bin/cosmocc
COSMOCC_VERSION_FILE := tools/cosmocc/VERSION
# D4-P2-45：已安装树哈希复核清单（全部常规文件 + 全部符号链接，链接按
# 目标内容计哈希；由官方 release zip 生成，生成时已核对 zip sha256 与
# VERSION 一致；VERSION 升级时必须重新生成，见该文件头注释）。
COSMOCC_MANIFEST := tools/cosmocc/installed-manifest.sha256
# cosmocc 解析：PATH 优先，其次锁定路径 $(COSMOCC_HOME)/bin/cosmocc
COSMOCC_FOUND := $(shell command -v cosmocc 2>/dev/null || (test -x $(COSMOCC_LOCKED) && echo $(COSMOCC_LOCKED)))
COSMOCC ?= $(if $(COSMOCC_FOUND),$(COSMOCC_FOUND),cosmocc)

all: $(BIN)
	@if [ -n "$(COSMOCC_FOUND)" ]; then \
	  $(MAKE) --no-print-directory cosmo; \
	else \
	  echo "提示：cosmocc 不可用，本次仅完成原生 gcc 构建（./ccs-audit）。"; \
	  echo "      APE 构建：按 tools/cosmocc/VERSION 安装锁定版 cosmocc $(COSMOCC_VERSION)（见该文件官方 URL 与 sha256），"; \
	  echo "      或把 $(COSMOCC_HOME)/bin 加入 PATH 后运行 make cosmo。"; \
	fi

gcc: $(BIN)

# 外部审查 P1-4: production 二进制不含 tests/selftest 注入点。
# 一次性编译 src/ 全集（不含 tests/），selftest 子命令返回 2。
PROD_SRC = $(filter-out tests/%,$(SRC))
production:
	$(CC) $(CFLAGS) -DCCS_NO_SELFTEST -o ccs-audit-prod $(PROD_SRC) $(LDFLAGS)
	@echo "production: ccs-audit-prod（无 selftest，scan/list-checks 可用）"

# L1（2026-12-06）：本规则内的 Darwin 检查现为后备——解析期检查
# （见上 _NATIVE_GOALS）已先拦住 all/gcc/selftest/cp-artifact/cp-artifact-win/cp-artifact-mint；
# 此处保留，以防 uname 在解析后才变化或规则被其他目标直接触发。
# 与解析期检查同策（deep7 F6）：MINGW=1（CC 含 mingw 的交叉编译）
# 时不拦，只拦原生 macOS 构建。
$(BIN): $(OBJ) .ccs-cflags
	@if [ "$$(uname -s)" = "Darwin" ] && [ -z "$(MINGW)" ]; then \
	  echo "ccs-audit: macOS 原生构建不受支持（P1-3/L1）：O_NOFOLLOW/flock、st_atim/st_mtim、ops.c 的 Linux utmp 结构均不兼容；"; \
	  echo "  macOS 只作构建 host：见 docs/macos-build.md（容器化 Linux 构建，或 Homebrew gmake + cosmocc 交叉构建）。"; \
	  exit 1; \
	fi
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS)

# deep50 B-P2-7/deep51 B-P2-6: flags stamp - CC/CFLAGS/
# LDFLAGS change rebuilds all objects (explicit-rule
# objects included via $(OBJ) prerequisite) and relinks;
# $(file) avoids shell quoting of flag values
.ccs-cflags: FORCE
	$(file >$@.tmp,$(CC) $(CFLAGS) $(LDFLAGS))
	@if cmp -s $@.tmp $@ 2>/dev/null; then rm -f $@.tmp; \
	else mv $@.tmp $@; fi
%.o: %.c .ccs-cflags
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJ): .ccs-cflags

# deep28 A-P2-2/deep44 B-P2-10: build_id stamp file;
# regenerated each build, content-compared so only a
# changed commit/dirty state rebuilds main/profile
.PHONY: FORCE
.ccs-build-id: FORCE
	@printf '%s\n' '$(CCS_BUILD_ID)' > $@.tmp; \
	if cmp -s $@.tmp $@ 2>/dev/null; then rm -f $@.tmp; \
	else mv $@.tmp $@; fi
src/main.o src/core/profile.o: Makefile .ccs-build-id
-include $(OBJ:.o=.d)

# selftest 构建宏：仅这两个对象带 CCS_SELFTEST_BUILD（显式规则优先于模式规则）
tests/selftest.o: tests/selftest.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

src/core/txn.o: src/core/txn.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# src/engine/posix.o 带平台注入点（P0-4/P1-4）：eng_probe_inject_os/clear
# 仅在 CCS_SELFTEST_BUILD 下定义（见 src/engine/engine.h 注释）；自检
# 进程内模拟非 Linux 平台用，生产 CLI 无任何入口调用。cosmo/bsd-native
# 构建全局带该宏，不受本规则影响。
src/engine/posix.o: src/engine/posix.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# 平台守卫回归自检（P0-4/P1-4）调用注入点声明，需带同一宏编译。
tests/selftest_fix20251205c_platform.o: tests/selftest_fix20251205c_platform.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# deep9 分片 A 回归组调用平台注入点（P2-4），需带同一宏编译。
tests/selftest_fix20261211l_a.o: tests/selftest_fix20261211l_a.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# deep9 P1-18：windows.o 与 posix.o 同口径带注入点定义（_WIN32 构建
# 此前缺 eng_probe_inject_* 定义，platform 组链接失败）；fake
# systemctl 桩组与 fix20261211l 组调用 eng_probe_inject_svc/clear，
# 声明在 CCS_SELFTEST_BUILD 下，须带同一宏编译。
src/engine/windows.o: src/engine/windows.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

tests/selftest_m2_shared.o: tests/selftest_m2_shared.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

tests/selftest_m3s_roles.o: tests/selftest_m3s_roles.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

tests/selftest_fix20261211l_fixture.o: tests/selftest_fix20261211l_fixture.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# 2026-12-12m 分片 B 回归组（软件源解析 V2-V5）：显式规则带完整 recipe。
tests/selftest_fix20261212m_b.o: tests/selftest_fix20261212m_b.c
	$(CC) $(CFLAGS) -c -o $@ $<
tests/selftest_fix20261212n_b.o: tests/selftest_fix20261212n_b.c
	$(CC) $(CFLAGS) -c -o $@ $<

# 2026-12-12n 分片 A 回归组（deep10 pam/minlen/sshd/firewall/su）。
tests/selftest_fix20261212n_a.o: tests/selftest_fix20261212n_a.c
	$(CC) $(CFLAGS) -c -o $@ $<

# 2026-12-12o 分片 E 回归组（deep11 pam/firewall/sshd/required/Windows）：
# eng_probe_inject_* 声明在 CCS_SELFTEST_BUILD 下。
tests/selftest_fix20261212o_e.o: tests/selftest_fix20261212o_e.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# 2026-12-12n 分片 C 回归组（deep10 C 分片）：显式规则带完整 recipe。
tests/selftest_fix20261212n_c.o: tests/selftest_fix20261212n_c.c
	$(CC) $(CFLAGS) -c -o $@ $<

# 2026-12-12o 分片 C 回归组（deep11 BSD）：平台注入声明需 CCS_SELFTEST_BUILD。
tests/selftest_fix20261212o_c.o: tests/selftest_fix20261212o_c.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# 2026-12-12p 分片 C 回归组（deep12 Linux/CLI/BSD）：平台注入需 CCS_SELFTEST_BUILD。
tests/selftest_fix20261212p_c.o: tests/selftest_fix20261212p_c.c
	$(CC) $(CFLAGS) -DCCS_SELFTEST_BUILD -c -o $@ $<

# src/compat.o 带自检故障注入钩子（低-13）：MinGW 构建中自检直接
# 用本对象的引擎，钩子须在内；非 MinGW 构建本文件为（近）空 TU，
# 定义此宏无影响。产品路径从不写钩子变量（恒 -1，不干预）。
src/compat.o: src/compat.c
	$(CC) $(CFLAGS) -DCCS_COMPAT_TEST_HOOK -c -o $@ $<

# compat 差分自检组与其引擎副本：强制启用 compat 声明/实现（高-6）。
# MinGW 下宏由 compat.h 按 __has_include 自动启用，-D 为同值重定义，无害。
# CCS_COMPAT_TEST_HOOK 启用 frag OOM 故障注入用例（低-13）。
tests/selftest_compat.o: tests/selftest_compat.c
	$(CC) $(CFLAGS) -DCCS_COMPAT_REGEX -DCCS_COMPAT_FNMATCH -DCCS_COMPAT_STRCASESTR -DCCS_COMPAT_TEST_HOOK -c -o $@ $<

tests/compat_engine.o: src/compat.c
	$(CC) $(CFLAGS) -DCCS_COMPAT_REGEX -DCCS_COMPAT_FNMATCH -DCCS_COMPAT_STRCASESTR -DCCS_COMPAT_TEST_HOOK -c -o $@ $<

# cosmocc 版本核验（M6-A）：锁定安装必须存在且 VERSION 记录一致；
# PATH 上的 cosmocc 只有与锁定路径为同一文件时才接受（cosmocc
# --version 不报告 Cosmopolitan 发布版本，无法用版本号比对）。
# D4-P2-45：已安装树哈希复核——按 $(COSMOCC_MANIFEST)（2970 常规文件 +
# 38 符号链接，链接按目标内容计哈希；由官方 release zip 生成，生成时已
# 核对 zip sha256 与 VERSION 一致）逐文件比对已安装树；清单缺失、工具
# 缺失或任一文件不符即失败，绝不静默放过。信任根仍是 VERSION 里的自测
# sha256（上游未发布官方校验和），见 tools/cosmocc/VERSION。
# D4-P2-46：同一文件判定不用 readlink -f（macOS 的 readlink 无 -f，
# 输出为空、两边空串恒等会旁路判定）；改用 [ -ef ]（dash/bash 均支持，
# 按 inode 比对），判定本身不可用（返回 2）时 fail-closed 报错。
# 哈希工具：优先 sha256sum，缺失时回落 shasum -a 256（macOS）；两种均
# 无时报错，不跳过复核。macOS 分支未在 macOS 真机验证。
check-cosmocc:
	@if [ ! -x "$(COSMOCC_LOCKED)" ]; then \
	  echo "cosmocc 未安装：锁定版本 $(COSMOCC_VERSION) 未找到：$(COSMOCC_LOCKED)"; \
	  echo "安装：见 tools/cosmocc/VERSION（官方下载 URL 与实测 sha256）；"; \
	  echo "      或把锁定版 bin 目录加入 PATH 后重试。"; \
	  exit 1; \
	fi
	@if [ ! -f "$(COSMOCC_VERSION_FILE)" ] || ! grep -q "^version: $(COSMOCC_VERSION)$$" "$(COSMOCC_VERSION_FILE)"; then \
	  echo "cosmocc 版本记录缺失或与锁定版本 $(COSMOCC_VERSION) 不符：$(COSMOCC_VERSION_FILE)"; \
	  exit 1; \
	fi
	@if [ -n "$(COSMOCC_FOUND)" ]; then \
	  if [ "$(COSMOCC_FOUND)" -ef "$(COSMOCC_LOCKED)" ]; then :; \
	  else _rc=$$?; \
	    if [ "$${_rc}" = 2 ]; then \
	      echo "cosmocc 同一文件判定不可用：[ -ef ] 返回 2（$(COSMOCC_FOUND) 与 $(COSMOCC_LOCKED) 至少其一缺失，或 shell 不支持 -ef）；"; \
	      echo "请检查锁定安装与 PATH 后重试。"; \
	    else \
	      echo "cosmocc 版本无法确认：PATH 上的 $(COSMOCC_FOUND) 与锁定安装 $(COSMOCC_LOCKED) 不是同一文件；"; \
	      echo "cosmocc --version 只报告 GCC 版本，无法比对 Cosmopolitan 发布版本。"; \
	      echo "请用锁定安装（COSMOCC_HOME=$(COSMOCC_HOME)）或把锁定版 bin 目录放 PATH 最前。"; \
	    fi; \
	    exit 1; \
	  fi; \
	fi
	@if ! "$(COSMOCC_LOCKED)" --version >/dev/null 2>&1; then \
	  echo "cosmocc 无法运行：$(COSMOCC_LOCKED) --version 失败"; \
	  exit 1; \
	fi
	@if [ ! -f "$(COSMOCC_MANIFEST)" ]; then \
	  echo "cosmocc 安装清单缺失：$(COSMOCC_MANIFEST) 不存在，无法复核已安装工具链；"; \
	  echo "请按该文件头注释用官方 release zip 重新生成清单后再构建。"; \
	  exit 1; \
	fi
	@if command -v sha256sum >/dev/null 2>&1; then _sum="sha256sum"; \
	elif command -v shasum >/dev/null 2>&1; then _sum="shasum -a 256"; \
	else echo "cosmocc 哈希复核失败：本机无 sha256sum 或 shasum，无法校验已安装工具链。"; exit 1; fi; \
	( cd "$(COSMOCC_HOME)" && $${_sum} -c --status "$(abspath $(COSMOCC_MANIFEST))" ) || { \
	  echo "cosmocc 哈希复核失败：已安装树与 $(COSMOCC_MANIFEST) 不符（文件被改动、缺失或版本不对）；"; \
	  echo "定位：cd $(COSMOCC_HOME) && sha256sum -c $(abspath $(COSMOCC_MANIFEST))"; \
	  echo "修复：tool/bootstrap-cosmocc.sh --force 按 tools/cosmocc/VERSION 重新安装锁定版工具链。"; \
	  exit 1; \
	}
	@_extra=$$(cd "$(COSMOCC_HOME)" && find . \( -type f -o -type l \) | sed 's|^\./||' | LC_ALL=C sort > /tmp/.ccs-cosmo-tree.$$; grep -v '^#' "$(abspath $(COSMOCC_MANIFEST))" | awk '{print $$2}' | sed 's|^\*||' | LC_ALL=C sort > /tmp/.ccs-cosmo-manifest.$$; comm -23 /tmp/.ccs-cosmo-tree.$$ /tmp/.ccs-cosmo-manifest.$$; rm -f /tmp/.ccs-cosmo-tree.$$ /tmp/.ccs-cosmo-manifest.$$); \
	if [ -n "$$_extra" ]; then \
	  echo "cosmocc 哈希复核失败：已安装树含清单外文件（deep47 B-P2-9）："; \
	  echo "$$_extra" | head -20; \
	  exit 1; \
	fi
	@echo "cosmocc OK：锁定版本 $(COSMOCC_VERSION)（$(COSMOCC_LOCKED)），已安装树哈希复核通过"

# cosmocc 构建（APE fat binary，x86_64+aarch64）。需要 cosmopolitan 工具链。
cosmo: check-cosmocc
	@mkdir -p dist; \
	{ echo "source_commit=$$(git rev-parse HEAD 2>/dev/null || echo nogit)"; \
	  if git rev-parse --git-dir >/dev/null 2>&1 && [ -z "$$(git status --porcelain 2>/dev/null)" ]; then echo "source_dirty=clean"; elif git rev-parse --git-dir >/dev/null 2>&1; then echo "source_dirty=dirty"; else echo "source_dirty=unknown"; fi; \
	  echo "source_tree_sha256=$$(python3 tools/build-input-hash.py source)"; \
	  echo "full_build_input_sha256=$$(python3 tools/build-input-hash.py full)"; \
	} > dist/.build-provenance.env.tmp.$$$$ && \
	$(COSMOCC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_GNU_SOURCE -DCCS_SELFTEST_BUILD -DCCS_BUILD_ID=\"$(CCS_BUILD_ID)\" -Wall -Wextra -O2 \
	    -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd \
	    -o ccs-audit.com $(SRC) && mv dist/.build-provenance.env.tmp.$$$$ dist/.build-provenance.env && echo "APE built: ccs-audit.com"

# deep16 B-P1-5: production APE variant prepared, dist NOT switched
# this round (field selftest use pending user confirmation).
# PROD_SRC excludes tests/, CCS_NO_SELFTEST gates injection points,
# no CCS_SELFTEST_BUILD. Future switch: cp-artifact pack/bake/smoke
# use this, selftest summary from independent native test binary,
# smoke asserts selftest returns 2 in prod artifact.
cosmo-prod: check-cosmocc
	$(COSMOCC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_GNU_SOURCE -DCCS_NO_SELFTEST -DCCS_BUILD_ID=\"$(CCS_BUILD_ID)\" -Wall -Wextra -O2 \
	    -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd \
	    -o ccs-audit-prod.com $(PROD_SRC) && echo "APE built: ccs-audit-prod.com (production, no selftest)"

# cp-artifact（M6-A，设计 §4.3 第 7 条）：selftest 门禁 → APE build →
# schema validate → pack/bake → 隔离空目录回读/show-config smoke →
# 已交付 APE selftest-runtime 门禁（D5-P1-9：树内与树外 CWD 均为 0 FAIL）→
# sha256/manifest。任一步失败即停，不产出半成品 manifest；目标幂等、可重复。
# 默认 bake 出厂 CP Debian 模板；CP_CONFIG / CP_ARTIFACT / CP_MANIFEST 可覆写。
# G 片（2026-12-02，用户决定）：默认产物带安全分诊标记——[2/5] pack 默认
# 加 --bake-marker（零参数运行即安全分诊，绝不自动修复）；smoke 断言
# bake_marker: present 与产物内含 ccs-audit.cp。无 marker 产物须自行 pack
# （不加 --bake-marker），见 docs/v3-m6-report.md 末尾 addendum。
# M6-B2：smoke 在隔离空目录跑（产物拷进 mktemp 空目录、cwd 也切进去，
# 故 ./configs/profiles 与 exe 旁模板均不可见，只能靠 /zip 内嵌条目），
# 以此证明单文件靶机直跑；manifest 增加 embedded_entries（内嵌文件
# 的 zip 路径 + sha256，供靶机上核对）。
# Critical-1 (d)（2026-12-05）：默认 CP_CONFIG 是 configs/cp-debian-baked.conf，
# 不是 configs/profiles/cp-debian.conf——后者只是画像 overlay，几乎不含
# [core] 安全钉值，baked 层只覆盖它写出的同名键，缺失的 [core] 键会被低层
# （CWD 模板等）补写。baked 文件含完整 [core] 钉值（destructive /
# quarantine_enabled / custom_allow_cmd_empty / local_deb_dir / output_dir /
# disabled_checks / auto_fix_authorized / fix_tier / allow_ambient_config）
# 与逐字同步的 [profiles.cp-debian] 段；它绝不能放进 configs/profiles/
# （模板目录强制 profiles-only）。smoke [3/5] 会逐项核对内嵌 ccs-audit.conf
# 里的钉值，缺一项即失败。
# 复审新发现 3 之 5（2026-12-05）：SMOKE_DIR 是 mktemp 唯一目录，且
# 以 trap 做 finally 式清理（smoke 中途 exit 1 或被信号中断也不留 /tmp
# 残留）：trap 'rm -rf "$SMOKE_DIR"' EXIT，INT/TERM 的 trap 另带
# exit 130/143（否则 dash 只在等前台子命令结束后才跑 trap，跑完还会
# 继续执行脚本）；不要改回固定路径，也不要只靠文末 rm。
# P1-2（2026-12-05）：manifest 增加溯源字段 source_commit / source_dirty /
# source_tree_sha256 / build_host / compiler_version。无 .git 时优雅降级
#（commit=nogit、dirty=unknown，绝不构建失败）；source_tree_sha256 是
# 构建输入（src/**/*.c|h、configs/**/*.conf、Makefile）的哈希链摘要，
# 工具链本体（树外 1.8G）与 tests/ 不在其中——完整可复现构建输入清单
# 仍为残余（见分片 D 汇报）。
# L3（2026-12-06）：manifest 增加 ci_run_id——CI 环境读默认环境变量
# GITHUB_RUN_ID（GitHub Actions 自动提供，无需 workflow 显式传参；
# 见 .github/workflows/ci.yml 头注释），本地构建填 local，绝不编造。
CP_CONFIG ?= configs/cp-debian-baked.conf
CP_ARTIFACT ?= dist/ccs-audit-cp-debian.com
CP_MANIFEST ?= dist/manifest.json
# B6（2026-12-10 deep8）：发布 manifest 的最后一次自检复核不得吞掉非零
# 退出码。旧写法把 selftest 接入 grep|head 管道，只要求出现非空总计行；
# 前置门禁已过、最后一次复核失败时仍可写出 manifest。本目标把自检完整
# 输出写入临时日志，先查程序退出码，再查 FAIL 行与总计行断言（与 CI
# artifact job 的 manifest 字段校验同口径：总计行须含“= 0，SKIP”且
# “SKIP-GROUP 0 组”），全部通过后才把 manifest 写临时文件再原子 mv 发布；
# 复核通过的完整日志抄到 manifest 同目录的 .selftest-final.log 备查，失败
# 时保留 mktemp 日志并打印路径。cp-artifact / cp-artifact-win 的最后一步
# 改为递归调用本目标。替身验证：BIN 指一个“打印总计行但退出非零”的脚本
# 时，make cp-manifest 必须失败且不写出 manifest。
# 可覆盖变量：BIN（自检二进制）、CP_ARTIFACT、CP_CONFIG、CP_MANIFEST、
# CP_LABEL（日志前缀，默认 cp-artifact）。
CP_LABEL ?= cp-artifact
# deep52 B-P2-9: artifact/manifest paths confined to
# dist/ unless CP_ALLOW_EXTERNAL_PATH=1 (gate tests)
CP_ALLOW_EXTERNAL_PATH ?= 0
# U6（用户审查 2026-12-11）+ P2-43（deep9）：manifest 改由
# tools/cp-manifest-json.py 用 Python json 生成，字段经环境变量传入
# （export 下列变量后配方只用 shell $$VAR 引用，不再把路径文本展开
# 进 shell 引号——含 " \ 换行的路径/主机名/版本串不再产出非法 JSON
# 或 shell 语法错误）；产物/配置 sha256 与内嵌条目清单亦由脚本计算。
# A5 的 windows_runtime_engine=none 标注由脚本按 CP_LABEL 插入。
# python3 缺失即 fail-closed（CI artifact job 与 Containerfile 均已
# 安装 python3），绝不回落 printf 拼接。树内回归：tests/cp-manifest-gate.sh
# （替身 BIN 四态 + 特殊字符路径 + win 标注，fix20261211l 组调用）。
# P2-35：自检临时日志用 trap 保证清理（失败时先抄到 manifest 同目录
# .selftest-final.log 再删 mktemp 文件，不再残留 /tmp/ccs-selftest-final-*）；
# mktemp 尊重 TMPDIR。BIN 为绝对路径时不再拼 ./ 前缀（旧替身须传
# 相对路径的限制解除）。
export BIN CP_ARTIFACT CP_CONFIG CP_MANIFEST CP_LABEL
export COSMOCC_VERSION COSMOCC_LOCKED SCHEMA_VERSION
cp-manifest:
	@for _p in "$$CP_ARTIFACT" "$$CP_MANIFEST"; do case "$$_p" in dist/*) case "$$_p" in *"/../"*|*"/..") echo "$$CP_LABEL: 路径含 .. 拒绝：$$_p"; exit 1;; esac;; *) if [ "$(CP_ALLOW_EXTERNAL_PATH)" != "1" ]; then echo "$$CP_LABEL: 路径不在 dist/ 内拒绝：$$_p（树外须 CP_ALLOW_EXTERNAL_PATH=1）"; exit 1; fi;; esac; done
	@echo "$$CP_LABEL: [manifest] 最终自检复核 + 原子发布 $$CP_MANIFEST"
	@MANIFEST_DIR=$$(dirname "$$CP_MANIFEST"); \
	mkdir -p "$$MANIFEST_DIR" || { echo "$$CP_LABEL: 无法创建 manifest 目录 $$MANIFEST_DIR"; exit 1; }; \
	SELFTEST_LOG=$$(mktemp "$${TMPDIR:-/tmp}/ccs-selftest-final-XXXXXX.log") || { echo "$$CP_LABEL: mktemp 失败"; exit 1; }; \
	trap 'rm -f "$$SELFTEST_LOG"' EXIT; \
	trap 'rm -f "$$SELFTEST_LOG"; exit 130' INT; \
	trap 'rm -f "$$SELFTEST_LOG"; exit 143' TERM; \
	case "$$BIN" in /*) SELFTEST_BIN="$$BIN" ;; *) SELFTEST_BIN="./$$BIN" ;; esac; \
	(umask 022; MAKEFLAGS= "$$SELFTEST_BIN" selftest > "$$SELFTEST_LOG" 2>&1); \
	SELFTEST_RC=$$?; \
	SELFTEST_SUMMARY=$$(grep "selftest 总计" "$$SELFTEST_LOG" | head -1); \
	FAIL_REASON=""; \
	if [ "$$SELFTEST_RC" != "0" ]; then FAIL_REASON="退出 $$SELFTEST_RC"; \
	elif grep -q "^FAIL" "$$SELFTEST_LOG"; then FAIL_REASON="日志含 FAIL 行"; \
	elif [ -z "$$SELFTEST_SUMMARY" ]; then FAIL_REASON="未取到总计行"; \
	else \
	  case "$$SELFTEST_SUMMARY" in *"= 0，SKIP"*) ;; *) FAIL_REASON="总计行 FAIL 非 0：$$SELFTEST_SUMMARY" ;; esac; \
	  if [ -z "$$FAIL_REASON" ]; then \
	    case "$$SELFTEST_SUMMARY" in *"SKIP-GROUP 0 组"*) ;; *) FAIL_REASON="总计行未报 SKIP-GROUP 0 组：$$SELFTEST_SUMMARY" ;; esac; \
	  fi; \
	fi; \
	if [ -L "$$MANIFEST_DIR/.selftest-final-$$CP_LABEL.log" ]; then rm -f "$$MANIFEST_DIR/.selftest-final-$$CP_LABEL.log"; fi; \
	cp "$$SELFTEST_LOG" "$$MANIFEST_DIR/.selftest-final-$$CP_LABEL.log" 2>/dev/null || true; \
	rm -f "$$SELFTEST_LOG"; trap - EXIT INT TERM; \
	if [ -n "$$FAIL_REASON" ]; then \
	  echo "$$CP_LABEL: selftest 门禁复核失败：$$FAIL_REASON（完整日志见 $$MANIFEST_DIR/.selftest-final-$$CP_LABEL.log）"; \
	  exit 1; \
	fi; \
	if ! command -v python3 >/dev/null 2>&1; then \
	  echo "$$CP_LABEL: python3 不可用，无法生成 manifest（fail-closed，不回落 printf 拼接）"; \
	  exit 1; \
	fi; \
	CP_MF_BUILT_AT_UTC=$$(date -u +%Y-%m-%dT%H:%M:%SZ); \
	CP_MF_SOURCE_COMMIT=$$(git rev-parse HEAD 2>/dev/null || echo nogit); \
	if git rev-parse --git-dir >/dev/null 2>&1; then \
	  GIT_STATUS_OUT=$$(git status --porcelain 2>/dev/null); GIT_STATUS_RC=$$?; \
	  if [ "$$GIT_STATUS_RC" != "0" ]; then CP_MF_SOURCE_DIRTY=unknown; \
	  elif [ -n "$$GIT_STATUS_OUT" ]; then CP_MF_SOURCE_DIRTY=dirty; else CP_MF_SOURCE_DIRTY=clean; fi; \
	else CP_MF_SOURCE_DIRTY=unknown; fi; \
	CP_MF_SOURCE_TREE_SHA256=$$(python3 tools/build-input-hash.py source) || { echo "$$CP_LABEL: source_tree 哈希失败（符号链接/不可读输入 fail-closed）"; exit 1; }; \
	for f in collector/vm-test-collect.sh collector/vm-test-collect.ps1 collector/README.md tools/cosmocc/installed-manifest.sha256 .gitignore .dockerignore Makefile Containerfile; do \
	  if [ ! -f "$$f" ]; then echo "$$CP_LABEL: full_build_input 缺失 $$f，拒绝生成 manifest"; exit 1; fi; \
	done; \
	CP_MF_FULL_BUILD_INPUT_SHA256=$$(python3 tools/build-input-hash.py full) || { echo "$$CP_LABEL: full_build_input 哈希失败（符号链接/不可读/tool/*.sh 纳入，fail-closed）"; exit 1; }; \
	CP_MF_BUILD_HOST=$$(hostname 2>/dev/null || echo unknown); \
	CP_MF_COMPILER_VERSION=$$("$$COSMOCC_LOCKED" --version 2>/dev/null | head -n 1); \
	if [ -z "$$CP_MF_COMPILER_VERSION" ]; then CP_MF_COMPILER_VERSION=unknown; fi; \
	if [ "$${CP_MF_REQUIRE_PROVENANCE:-0}" = "1" ]; then \
	  _prov=dist/.build-provenance-$$CP_LABEL.env; if [ ! -f "$$_prov" ]; then _prov=dist/.build-provenance.env; fi; \
	  if [ ! -f "$$_prov" ]; then echo "$$CP_LABEL: 构建溯源冻结文件缺失，拒绝发布（deep47 B-P2-8）"; exit 1; fi; \
	  for _k in source_commit source_dirty source_tree_sha256 full_build_input_sha256; do \
	    _frozen=$$(sed -n "s/^$$_k=//p" "$$_prov" | head -1); \
	    case $$_k in \
	      source_commit) _now="$$CP_MF_SOURCE_COMMIT" ;; \
	      source_dirty) _now="$$CP_MF_SOURCE_DIRTY" ;; \
	      source_tree_sha256) _now="$$CP_MF_SOURCE_TREE_SHA256" ;; \
	      full_build_input_sha256) _now="$$CP_MF_FULL_BUILD_INPUT_SHA256" ;; \
	    esac; \
	    if [ "$$_frozen" != "$$_now" ]; then echo "$$CP_LABEL: 构建后源码已变（$$_k 冻结=$$_frozen 现算=$$_now），拒绝发布，须重建"; exit 1; fi; \
	  done; \
	fi; \
	CP_MF_CI_RUN_ID=$${GITHUB_RUN_ID:-local}; \
	CP_MF_SELFTEST_SUMMARY="$$SELFTEST_SUMMARY"; \
	CP_MF_ARTIFACT_SELFTEST_RC=$$("$$CP_ARTIFACT" selftest >/dev/null 2>&1; echo $$?); \
	export CP_MF_ARTIFACT_SELFTEST_RC; \
	export CP_MF_BUILT_AT_UTC CP_MF_SOURCE_COMMIT CP_MF_SOURCE_DIRTY \
	  CP_MF_SOURCE_TREE_SHA256 CP_MF_FULL_BUILD_INPUT_SHA256 CP_MF_BUILD_HOST CP_MF_COMPILER_VERSION \
	  CP_MF_CI_RUN_ID CP_MF_SELFTEST_SUMMARY \
	  CP_MF_ARTIFACT_SELFTEST_RC; \
	if [ -L "$$CP_MANIFEST" ]; then echo "$$CP_LABEL: manifest 是符号链接，拒绝发布 $$CP_MANIFEST"; exit 1; fi; \
	MANIFEST_TMP=$$(mktemp "$$MANIFEST_DIR/.manifest-XXXXXX.tmp") || { echo "$$CP_LABEL: mktemp manifest 临时文件失败"; exit 1; }; \
	if ! python3 tools/cp-manifest-json.py > "$$MANIFEST_TMP"; then \
	  rm -f "$$MANIFEST_TMP"; \
	  echo "$$CP_LABEL: manifest 生成失败，未发布"; \
	  exit 1; \
	fi; \
	mv "$$MANIFEST_TMP" "$$CP_MANIFEST"
	@echo "$$CP_LABEL: 完成：$$CP_ARTIFACT + $$CP_MANIFEST"
	@cat "$$CP_MANIFEST"
cp-artifact: selftest cosmo
	@for _p in "$(CP_ARTIFACT)" "$(CP_MANIFEST)"; do case "$$_p" in dist/*) case "$$_p" in *"/../"*|*"/..") echo "路径含 .. 拒绝：$$_p（deep52 B-P2-9）"; exit 1;; esac;; *) if [ "$(CP_ALLOW_EXTERNAL_PATH)" != "1" ]; then echo "产物路径不在 dist/ 内拒绝：$$_p（树外须 CP_ALLOW_EXTERNAL_PATH=1）"; exit 1; fi;; esac; done
	@cp dist/.build-provenance.env dist/.build-provenance-cp-artifact.env 2>/dev/null || true
	@rm -f "$(CP_ARTIFACT)" "$(CP_MANIFEST)"
	@mkdir -p dist
	@echo "cp-artifact: [1/5] schema validate $(CP_CONFIG)"
	./$(BIN) pack --validate-only "$(CP_CONFIG)"
	@echo "cp-artifact: [2/5] pack/bake $(CP_CONFIG) -> $(CP_ARTIFACT)"
	./ccs-audit.com pack "$(CP_CONFIG)" -o "$(CP_ARTIFACT)" --bake-marker
	@echo "cp-artifact: [3/5] smoke: 隔离空目录回读/show-config（baked 值可见且来源标注 baked）"
	@SMOKE_DIR=$$(mktemp -d "$${TMPDIR:-/tmp}/ccs-smoke-XXXXXX"); \
	trap 'rm -rf "$$SMOKE_DIR"' EXIT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 130' INT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 143' TERM; \
	cp -p "$(CP_ARTIFACT)" "$$SMOKE_DIR/"; \
	(cd "$$SMOKE_DIR" && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT)) show-config > .show-config.smoke 2> .show-config.err && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT)) show-config --profile cp-debian > .show-config.profile.smoke 2> .show-config.profile.err); \
	SMOKE_RC=$$?; \
	cp "$$SMOKE_DIR/.show-config.smoke" dist/.show-config-cp-artifact.smoke; \
	cp "$$SMOKE_DIR/.show-config.err" dist/.show-config-cp-artifact.err; \
	cp "$$SMOKE_DIR/.show-config.profile.smoke" dist/.show-config-cp-artifact.profile.smoke; \
	cp "$$SMOKE_DIR/.show-config.profile.err" dist/.show-config-cp-artifact.profile.err; \
	rm -rf "$$SMOKE_DIR"; \
	if [ "$$SMOKE_RC" != "0" ]; then echo "cp-artifact: smoke 失败：隔离空目录 show-config 退出 $$SMOKE_RC"; exit 1; fi
	@grep -Eq "^candidate: cp-debian .* source=baked( |$$)" dist/.show-config-cp-artifact.smoke || (echo "cp-artifact: smoke 失败：隔离空目录 show-config 未见 baked 来源的 cp-debian 候选"; exit 1)
	@grep -qx "selected_profile: cp-debian" dist/.show-config-cp-artifact.profile.smoke || (echo "cp-artifact: smoke 失败：隔离空目录 show-config --profile cp-debian 未选中 baked profile cp-debian"; exit 1)
	@grep -Eq "^selected_profile: (cp-debian|debian12|general-linux|generic)$$" dist/.show-config-cp-artifact.smoke || (echo "cp-artifact: smoke 失败：自动选择 selected_profile 不在 allowed_profiles 白名单内"; exit 1)
	@grep -Eq "^fix_tier: cp-core( \(source: baked\))?$$" dist/.show-config-cp-artifact.profile.smoke || (echo "cp-artifact: smoke 失败：隔离空目录 show-config --profile cp-debian 未见 baked fix_tier cp-core"; exit 1)
	@if grep -q "父 profile 未知" dist/.show-config-cp-artifact.smoke dist/.show-config-cp-artifact.err dist/.show-config-cp-artifact.profile.smoke dist/.show-config-cp-artifact.profile.err; then echo "cp-artifact: smoke 失败：隔离空目录出现“父 profile 未知”"; exit 1; fi
	@zipinfo -1 "$(CP_ARTIFACT)" | grep -Eq "^profiles/[^/]+\.conf$$" || (echo "cp-artifact: smoke 失败：artifact 内无 /zip/profiles/ 内嵌模板"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT)" | grep -qx "fix_tier_defaults.conf" || (echo "cp-artifact: smoke 失败：artifact 内无 /zip/fix_tier_defaults.conf"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT)" | grep -qx "profiles/generic.conf" || (echo "cp-artifact: smoke 失败：artifact 内无 /zip/profiles/generic.conf（零匹配回落画像，P1-1）"; exit 1)
	@grep -Eq "^bake_marker: present( |$$)" dist/.show-config-cp-artifact.smoke || (echo "cp-artifact: smoke 失败：隔离空目录 show-config 未见 bake_marker: present（默认产物须带 ccs-audit.cp 安全分诊标记）"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT)" | grep -qx "ccs-audit.cp" || (echo "cp-artifact: smoke 失败：artifact 内无 /zip/ccs-audit.cp 安全分诊标记"; exit 1)
	@test "$$(zipinfo -1 "$(CP_ARTIFACT)" | grep -cx "ccs-audit.conf")" = "1" || (echo "cp-artifact: smoke 失败：ccs-audit.conf 条目数不为 1"; exit 1)
	@echo "cp-artifact: [3/5] smoke: 画像回落链（fake uname 报 Darwin + 空 debian_version，断言 selected_profile: general-linux；2026-12-12m V1 后 general-linux 走 os.name fact 不依赖外部 uname，零匹配 generic 回落由 selftest_m1_profile 单测覆盖）"
	@if command -v unshare >/dev/null 2>&1; then \
	  ZMDIR=$$(mktemp -d "$${TMPDIR:-/tmp}/ccs-zero-XXXXXX"); \
	  trap 'rm -rf "$$ZMDIR"' EXIT; \
	  trap 'rm -rf "$$ZMDIR"; exit 130' INT; \
	  trap 'rm -rf "$$ZMDIR"; exit 143' TERM; \
	  cp -p "$(CP_ARTIFACT)" "$$ZMDIR/"; \
	  printf '#!/bin/sh\necho Darwin\n' > "$$ZMDIR/fake-uname"; \
	  chmod +x "$$ZMDIR/fake-uname"; \
	  if (cd "$$ZMDIR" && unshare -rm sh -c 'mount --bind ./fake-uname /usr/bin/uname') 2>/dev/null; then \
	    (cd "$$ZMDIR" && unshare -rm sh -c 'mount --bind ./fake-uname /usr/bin/uname && { [ ! -e /etc/debian_version ] || mount --bind /dev/null /etc/debian_version; } && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT)) show-config > .show-config.zero 2> .show-config.zero.err'); \
	    ZM_RC=$$?; \
	    cp "$$ZMDIR/.show-config.zero" dist/.show-config-cp-artifact.zero; \
	    cp "$$ZMDIR/.show-config.zero.err" dist/.show-config-cp-artifact.zero.err; \
	    rm -rf "$$ZMDIR"; \
	    trap - EXIT INT TERM; \
	    if [ "$$ZM_RC" != "0" ]; then echo "cp-artifact: smoke 失败：零匹配回落检查运行失败（退出 $$ZM_RC）"; exit 1; fi; \
	    grep -q "^selected_profile: general-linux$$" dist/.show-config-cp-artifact.zero || (echo "cp-artifact: smoke 失败：fake uname/空 debian_version 下未回落 general-linux（见 dist/.show-config-cp-artifact.zero）"; exit 1); \
	  else \
	    rm -rf "$$ZMDIR"; \
	    trap - EXIT INT TERM; \
	    echo "cp-artifact: smoke SKIP：unshare 存在但 mount 被拒（用户命名空间受限），零匹配回落动态检查跳过（P1-18）"; \
	  fi; \
	else \
	  echo "cp-artifact: smoke SKIP：无 unshare，零匹配回落动态检查跳过（本机需 unshare -rm 支持用户命名空间）"; \
	fi
	@echo "cp-artifact: [3/5] smoke: 内嵌 baked 配置含全部 [core] 安全钉值（Critical-1 (d)）"
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^fix_tier = cp-core$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 fix_tier = cp-core"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^destructive = false$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 destructive = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^quarantine_enabled = true$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 quarantine_enabled = true"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^custom_allow_cmd_empty = false$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 custom_allow_cmd_empty = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^local_deb_dir =$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 local_deb_dir（空=禁用离线 apt 源）"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^output_dir = ./ccs-audit-out$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 output_dir = ./ccs-audit-out"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^disabled_checks =$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 disabled_checks（空=全局不禁用）"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^auto_fix_authorized = false$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 auto_fix_authorized = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^allow_ambient_config = false$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 allow_ambient_config = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | grep -q "^allowed_profiles = cp-debian debian12 general-linux generic$$" || (echo "cp-artifact: smoke 失败：内嵌 baked 配置缺钉值 allowed_profiles（新发现 2 (d) 画像层白名单）"; exit 1)
	@for k in fix_tier destructive quarantine_enabled custom_allow_cmd_empty local_deb_dir output_dir disabled_checks auto_fix_authorized allow_ambient_config allowed_profiles; do c=$$(unzip -p "$(CP_ARTIFACT)" ccs-audit.conf | awk -v k="$$k" '/^\[/{core=($$0=="[core]")} core && index($$0,k" =")==1{n++} END{print n+0}'); if [ "$$c" != "1" ]; then echo "cp-artifact: smoke 失败：钉值键 $$k 出现 $$c 次（须恰 1 次，重复覆写可绕过探针）"; exit 1; fi; done
	@echo "cp-artifact: [4/5] gate: 已交付 APE selftest-runtime 树内与树外 CWD 均为 0 FAIL（D5-P1-9）"
	@RT_IN_LOG=dist/.ape-selftest-runtime-cp-artifact-in-tree.log; \
	RT_EMPTY_DIR=dist/.ape-rt-empty; \
	rm -rf "$$RT_EMPTY_DIR"; mkdir -p "$$RT_EMPTY_DIR"; \
	cp -p "$(CP_ARTIFACT)" "$$RT_EMPTY_DIR/"; \
	(umask 022; env -u CCS_AUDIT_PROFILES_DIR ./$(CP_ARTIFACT) selftest-runtime > "$$RT_IN_LOG" 2>&1); \
	RT_IN_RC=$$?; \
	(cd "$$RT_EMPTY_DIR" && umask 022; env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT)) selftest-runtime > .ape-selftest-runtime-empty.log 2>&1); \
	RT_OUT_RC=$$?; \
	cp "$$RT_EMPTY_DIR/.ape-selftest-runtime-empty.log" dist/.ape-selftest-runtime-cp-artifact-empty.log; \
	rm -rf "$$RT_EMPTY_DIR"; \
	if [ "$$RT_IN_RC" != "0" ]; then echo "cp-artifact: gate 失败：树内 selftest-runtime 退出 $$RT_IN_RC（见 $$RT_IN_LOG）"; exit 1; fi; \
	if [ "$$RT_OUT_RC" != "0" ]; then echo "cp-artifact: gate 失败：树外空目录 selftest-runtime 退出 $$RT_OUT_RC（见 dist/.ape-selftest-runtime-cp-artifact-empty.log）"; exit 1; fi; \
	for _l in "$$RT_IN_LOG" dist/.ape-selftest-runtime-cp-artifact-empty.log; do \
	  if grep -q "^FAIL" "$$_l"; then echo "cp-artifact: gate 失败：$$_l 含 FAIL 行"; exit 1; fi; \
	  if ! grep -q "selftest 总计" "$$_l"; then echo "cp-artifact: gate 失败：$$_l 无总计行"; exit 1; fi; \
	  if ! grep -q "^PASS" "$$_l"; then echo "cp-artifact: gate 失败：$$_l 无 PASS 行（空跑不算通过）"; exit 1; fi; \
	done; \
	echo "cp-artifact: [4/5] gate 通过：树内 rc=$$RT_IN_RC、树外空目录 rc=$$RT_OUT_RC，FAIL 均为 0（SKIP/SKIP-GROUP 不计入 PASS）"
	@echo "cp-artifact: [5/5] sha256/manifest"
	@$(MAKE) --no-print-directory cp-manifest CP_MF_REQUIRE_PROVENANCE=1

# cp-artifact-win（D4-P2-39，2026-12-06）：Windows 变体，与 cp-artifact
# 同结构（selftest 门禁 → APE build → schema validate → pack/bake →
# 隔离空目录回读/show-config smoke → sha256/manifest），只换 baked 配置
# （configs/cp-win11-baked.conf）与画像名（cp-win11）及产物/manifest/
# smoke 输出文件名；零匹配回落检查是画像通用逻辑，已由 cp-artifact 覆盖，
# 此处不重复。
# A5（deep8）：本变体产出的仍是同一 POSIX-only APE（Windows 引擎只在
# _WIN32 原生构建中提供，APE 里没有），只换了 baked 配置——它不是原生
# Windows 画像，在 Windows 宿主上运行 scan/list-checks 会明确拒绝
# （“检测到 Windows 宿主，但本构建不含原生 Windows 引擎”），绝不静默
# 按 Linux 扫描。产物不得以“Windows 画像”名义交付：构建时打印横幅警告，
# manifest 写 windows_runtime_engine=none（缺失即构建失败），目标平台为
# Windows Server 2022 / Mint 21 / Debian 12（baked 画像名 cp-win11 沿用
# 训练期命名，非目标平台）。真正的 Windows 画像须用 MinGW 原生构建，
# Windows 侧的 MinGW 构建与真机运行均未验证（本机无 MinGW、无 Windows；
# CI windows job 从未跑过），见 docs/release-checklist.md A14；
# 不要解除 --experimental-windows-fix 门。
CP_CONFIG_WIN ?= configs/cp-win11-baked.conf
CP_ARTIFACT_WIN ?= dist/ccs-audit-cp-win11.com
CP_MANIFEST_WIN ?= dist/manifest-win11.json
cp-artifact-win: selftest cosmo
	@for _p in "$(CP_ARTIFACT_WIN)" "$(CP_MANIFEST_WIN)"; do case "$$_p" in dist/*) case "$$_p" in *"/../"*|*"/..") echo "路径含 .. 拒绝：$$_p（deep52 B-P2-9）"; exit 1;; esac;; *) if [ "$(CP_ALLOW_EXTERNAL_PATH)" != "1" ]; then echo "产物路径不在 dist/ 内拒绝：$$_p（树外须 CP_ALLOW_EXTERNAL_PATH=1）"; exit 1; fi;; esac; done
	@cp dist/.build-provenance.env dist/.build-provenance-cp-artifact-win.env 2>/dev/null || true
	@rm -f "$(CP_ARTIFACT_WIN)" "$(CP_MANIFEST_WIN)"
	@mkdir -p dist
	@echo "cp-artifact-win: 注意：本产物是含 Windows baked 配置的 POSIX-only APE，不含原生 Windows 引擎；"
	@echo "cp-artifact-win: 注意：它不能在 Windows 上执行 Windows 检查（会明确拒绝），真正的 Windows 画像须用 MinGW 原生构建（未在本机验证）。"
	@echo "cp-artifact-win: 警告：Windows Server 2022 目标目前没有可运行产物；本 .com 不得作为 Windows 构建交付（deep9 P0-1，最大残余，需用户决定路线）。"
	@echo "cp-artifact-win: [1/4] schema validate $(CP_CONFIG_WIN)"
	./$(BIN) pack --validate-only "$(CP_CONFIG_WIN)"
	@echo "cp-artifact-win: [2/4] pack/bake $(CP_CONFIG_WIN) -> $(CP_ARTIFACT_WIN)"
	./ccs-audit.com pack "$(CP_CONFIG_WIN)" -o "$(CP_ARTIFACT_WIN)" --bake-marker
	@echo "cp-artifact-win: [3/4] smoke: 隔离空目录回读/show-config（baked 值可见且来源标注 baked）"
	@SMOKE_DIR=$$(mktemp -d "$${TMPDIR:-/tmp}/ccs-smoke-win-XXXXXX"); \
	trap 'rm -rf "$$SMOKE_DIR"' EXIT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 130' INT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 143' TERM; \
	cp -p "$(CP_ARTIFACT_WIN)" "$$SMOKE_DIR/"; \
	(cd "$$SMOKE_DIR" && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_WIN)) show-config > .show-config.smoke 2> .show-config.err && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_WIN)) show-config --profile cp-win11 > .show-config.profile.smoke 2> .show-config.profile.err); \
	SMOKE_RC=$$?; \
	cp "$$SMOKE_DIR/.show-config.smoke" dist/.show-config-win11.smoke; \
	cp "$$SMOKE_DIR/.show-config.err" dist/.show-config-win11.err; \
	cp "$$SMOKE_DIR/.show-config.profile.smoke" dist/.show-config-win11.profile.smoke; \
	cp "$$SMOKE_DIR/.show-config.profile.err" dist/.show-config-win11.profile.err; \
	rm -rf "$$SMOKE_DIR"; \
	if [ "$$SMOKE_RC" != "0" ]; then echo "cp-artifact-win: smoke 失败：隔离空目录 show-config 退出 $$SMOKE_RC"; exit 1; fi
	@grep -Eq "^candidate: cp-win11 .* source=baked( |$$)" dist/.show-config-win11.smoke || (echo "cp-artifact-win: smoke 失败：隔离空目录 show-config 未见 baked 来源的 cp-win11 候选"; exit 1)
	@grep -qx "selected_profile: cp-win11" dist/.show-config-win11.profile.smoke || (echo "cp-artifact-win: smoke 失败：隔离空目录 show-config --profile cp-win11 未选中 baked profile cp-win11"; exit 1)
	@grep -Eq "^selected_profile: (cp-win11|win11)$$" dist/.show-config-win11.smoke || (echo "cp-artifact-win: smoke 失败：自动选择 selected_profile 不在 allowed_profiles 白名单内"; exit 1)
	@grep -Eq "^fix_tier: cp-core( \(source: baked\))?$$" dist/.show-config-win11.profile.smoke || (echo "cp-artifact-win: smoke 失败：隔离空目录 show-config --profile cp-win11 未见 baked fix_tier cp-core"; exit 1)
	@if grep -q "父 profile 未知" dist/.show-config-win11.smoke dist/.show-config-win11.err dist/.show-config-win11.profile.smoke dist/.show-config-win11.profile.err; then echo "cp-artifact-win: smoke 失败：隔离空目录出现“父 profile 未知”"; exit 1; fi
	@zipinfo -1 "$(CP_ARTIFACT_WIN)" | grep -Eq "^profiles/[^/]+\.conf$$" || (echo "cp-artifact-win: smoke 失败：artifact 内无 /zip/profiles/ 内嵌模板"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_WIN)" | grep -qx "fix_tier_defaults.conf" || (echo "cp-artifact-win: smoke 失败：artifact 内无 /zip/fix_tier_defaults.conf"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_WIN)" | grep -qx "profiles/generic.conf" || (echo "cp-artifact-win: smoke 失败：artifact 内无 /zip/profiles/generic.conf（零匹配回落画像，P1-1）"; exit 1)
	@grep -Eq "^bake_marker: present( |$$)" dist/.show-config-win11.smoke || (echo "cp-artifact-win: smoke 失败：隔离空目录 show-config 未见 bake_marker: present（默认产物须带 ccs-audit.cp 安全分诊标记）"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_WIN)" | grep -qx "ccs-audit.cp" || (echo "cp-artifact-win: smoke 失败：artifact 内无 /zip/ccs-audit.cp 安全分诊标记"; exit 1)
	@test "$$(zipinfo -1 "$(CP_ARTIFACT_WIN)" | grep -cx "ccs-audit.conf")" = "1" || (echo "cp-artifact-win: smoke 失败：ccs-audit.conf 条目数不为 1"; exit 1)
	@echo "cp-artifact-win: [3/4] smoke: 内嵌 baked 配置含全部 [core] 安全钉值（Critical-1 (d)）"
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^fix_tier = cp-core$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 fix_tier = cp-core"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^destructive = false$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 destructive = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^quarantine_enabled = true$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 quarantine_enabled = true"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^custom_allow_cmd_empty = false$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 custom_allow_cmd_empty = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^local_deb_dir =$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 local_deb_dir（空=禁用离线 apt 源）"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^output_dir = ./ccs-audit-out$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 output_dir = ./ccs-audit-out"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^disabled_checks =$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 disabled_checks（空=全局不禁用）"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^auto_fix_authorized = false$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 auto_fix_authorized = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^allow_ambient_config = false$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 allow_ambient_config = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | grep -q "^allowed_profiles = cp-win11 win11$$" || (echo "cp-artifact-win: smoke 失败：内嵌 baked 配置缺钉值 allowed_profiles"; exit 1)
	@for k in fix_tier destructive quarantine_enabled custom_allow_cmd_empty local_deb_dir output_dir disabled_checks auto_fix_authorized allow_ambient_config allowed_profiles; do c=$$(unzip -p "$(CP_ARTIFACT_WIN)" ccs-audit.conf | awk -v k="$$k" '/^\[/{core=($$0=="[core]")} core && index($$0,k" =")==1{n++} END{print n+0}'); if [ "$$c" != "1" ]; then echo "cp-artifact-win: smoke 失败：钉值键 $$k 出现 $$c 次（须恰 1 次）"; exit 1; fi; done
	@echo "cp-artifact-win: [4/5] gate: APE selftest-runtime 树外空目录 0 FAIL（deep11 A-P2-8，与 cp-artifact 同门禁；POSIX APE 在构建宿主运行，非 Windows 真机验证）"
	@RT_EMPTY_DIR=dist/.ape-rt-win-empty; \
	rm -rf "$$RT_EMPTY_DIR"; mkdir -p "$$RT_EMPTY_DIR"; \
	cp -p "$(CP_ARTIFACT_WIN)" "$$RT_EMPTY_DIR/"; \
	(cd "$$RT_EMPTY_DIR" && umask 022; env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_WIN)) selftest-runtime > .ape-selftest-runtime-win.log 2>&1); \
	RT_RC=$$?; \
	cp "$$RT_EMPTY_DIR/.ape-selftest-runtime-win.log" dist/.ape-selftest-runtime-win.log; \
	rm -rf "$$RT_EMPTY_DIR"; \
	if [ "$$RT_RC" != "0" ]; then echo "cp-artifact-win: gate 失败：selftest-runtime 退出 $$RT_RC（见 dist/.ape-selftest-runtime-win.log）"; exit 1; fi; \
	if grep -q "^FAIL" dist/.ape-selftest-runtime-win.log; then echo "cp-artifact-win: gate 失败：日志含 FAIL 行"; exit 1; fi; \
	grep -q "selftest 总计" dist/.ape-selftest-runtime-win.log || { echo "cp-artifact-win: gate 失败：无总计行"; exit 1; }; \
	grep -q "^PASS" dist/.ape-selftest-runtime-win.log || { echo "cp-artifact-win: gate 失败：无 PASS 行（空跑不算通过）"; exit 1; }; \
	echo "cp-artifact-win: [4/5] gate 通过：selftest-runtime rc=$$RT_RC，FAIL 0"
	@echo "cp-artifact-win: [5/5] sha256/manifest"
	@$(MAKE) --no-print-directory cp-manifest CP_MF_REQUIRE_PROVENANCE=1 CP_CONFIG="$(CP_CONFIG_WIN)" CP_ARTIFACT="$(CP_ARTIFACT_WIN)" CP_MANIFEST="$(CP_MANIFEST_WIN)" CP_LABEL="cp-artifact-win"
	@grep -q '"windows_runtime_engine": "none' "$(CP_MANIFEST_WIN)" || (echo "cp-artifact-win: manifest 缺 windows_runtime_engine=none 标注（A5，deep8）"; exit 1)
	@grep -q '"windows_runnable_on_windows": false' "$(CP_MANIFEST_WIN)" || (echo "cp-artifact-win: manifest 缺 windows_runnable_on_windows=false 标注（deep9 P0-1）"; exit 1)
	@grep -q '"windows_artifact_status": "NOT a runnable Windows artifact' "$(CP_MANIFEST_WIN)" || (echo "cp-artifact-win: manifest 缺 windows_artifact_status 无歧义标注（deep9 P0-1）"; exit 1)

# cp-artifact-server（deep14 P0-3）：Windows Server 2022 专属
# artifact，与 cp-artifact-win（Win11 工作站）分开维护不串台。
# baked 配置 configs/cp-server2022-baked.conf，allowed_profiles
# 只含 Server 链（cp-server2022 cp-winsrv windows-server
# generic），Server 2022 上自动选择 cp-server2022、不落
# generic。产物仍是 POSIX-only APE、不含原生 Windows 引擎
# （原生构建 vs 排除路线归用户决定；CI windows job 与真机均
# 未验证），横幅与 manifest 标注同 cp-artifact-win 口径。
CP_CONFIG_SERVER ?= configs/cp-server2022-baked.conf
CP_ARTIFACT_SERVER ?= dist/ccs-audit-cp-server2022.com
CP_MANIFEST_SERVER ?= dist/manifest-server2022.json
cp-artifact-server: selftest cosmo
	@for _p in "$(CP_ARTIFACT_SERVER)" "$(CP_MANIFEST_SERVER)"; do case "$$_p" in dist/*) case "$$_p" in *"/../"*|*"/..") echo "路径含 .. 拒绝：$$_p（deep52 B-P2-9）"; exit 1;; esac;; *) if [ "$(CP_ALLOW_EXTERNAL_PATH)" != "1" ]; then echo "产物路径不在 dist/ 内拒绝：$$_p（树外须 CP_ALLOW_EXTERNAL_PATH=1）"; exit 1; fi;; esac; done
	@cp dist/.build-provenance.env dist/.build-provenance-cp-artifact-server.env 2>/dev/null || true
	@rm -f "$(CP_ARTIFACT_SERVER)" "$(CP_MANIFEST_SERVER)"
	@mkdir -p dist
	@echo "cp-artifact-server: 注意：本产物是含 Server 2022 baked 配置的 POSIX-only APE，不含原生 Windows 引擎；"
	@echo "cp-artifact-server: 警告：它不能在 Windows 上执行 Windows 检查（会明确拒绝），不得作为可运行 Windows 构建交付（deep9 P0-1，路线待用户决定）。"
	@echo "cp-artifact-server: [1/5] schema validate $(CP_CONFIG_SERVER)"
	./$(BIN) pack --validate-only "$(CP_CONFIG_SERVER)"
	@echo "cp-artifact-server: [2/5] pack/bake $(CP_CONFIG_SERVER) -> $(CP_ARTIFACT_SERVER)"
	./ccs-audit.com pack "$(CP_CONFIG_SERVER)" -o "$(CP_ARTIFACT_SERVER)" --bake-marker
	@echo "cp-artifact-server: [3/5] smoke: 隔离空目录回读/show-config"
	@SMOKE_DIR=$$(mktemp -d "$${TMPDIR:-/tmp}/ccs-smoke-server-XXXXXX"); \
	trap 'rm -rf "$$SMOKE_DIR"' EXIT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 130' INT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 143' TERM; \
	cp -p "$(CP_ARTIFACT_SERVER)" "$$SMOKE_DIR/"; \
	(cd "$$SMOKE_DIR" && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_SERVER)) show-config > .show-config.smoke 2> .show-config.err && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_SERVER)) show-config --profile cp-server2022 > .show-config.profile.smoke 2> .show-config.profile.err); \
	SMOKE_RC=$$?; \
	cp "$$SMOKE_DIR/.show-config.smoke" dist/.show-config-server.smoke; \
	cp "$$SMOKE_DIR/.show-config.err" dist/.show-config-server.err; \
	cp "$$SMOKE_DIR/.show-config.profile.smoke" dist/.show-config-server.profile.smoke; \
	cp "$$SMOKE_DIR/.show-config.profile.err" dist/.show-config-server.profile.err; \
	rm -rf "$$SMOKE_DIR"; \
	if [ "$$SMOKE_RC" != "0" ]; then echo "cp-artifact-server: smoke 失败：隔离空目录 show-config 退出 $$SMOKE_RC"; exit 1; fi
	@grep -Eq "^candidate: cp-server2022 .* source=baked( |$$)" dist/.show-config-server.smoke || (echo "cp-artifact-server: smoke 失败：未见 baked 来源的 cp-server2022 候选"; exit 1)
	@grep -qx "selected_profile: cp-server2022" dist/.show-config-server.profile.smoke || (echo "cp-artifact-server: smoke 失败：--profile cp-server2022 未选中 baked 画像"; exit 1)
	@grep -Eq "^selected_profile: (cp-server2022|cp-winsrv|windows-server)$$" dist/.show-config-server.smoke || (echo "cp-artifact-server: smoke 失败：自动选择不在 Server 白名单内（串台）"; exit 1)
	@if grep -q "父 profile 未知" dist/.show-config-server.smoke dist/.show-config-server.err dist/.show-config-server.profile.smoke dist/.show-config-server.profile.err; then echo "cp-artifact-server: smoke 失败：出现父 profile 未知"; exit 1; fi
	@unzip -p "$(CP_ARTIFACT_SERVER)" ccs-audit.conf | grep -qx "\[profiles.cp-server2022\]" || (echo "cp-artifact-server: smoke 失败：内嵌 baked 配置无 [profiles.cp-server2022] 段"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_SERVER)" | grep -qx "profiles/cp-winsrv.conf" || (echo "cp-artifact-server: smoke 失败：artifact 内无 profiles/cp-winsrv.conf"; exit 1)
	@unzip -p "$(CP_ARTIFACT_SERVER)" ccs-audit.conf | grep -q "^allowed_profiles = cp-server2022 cp-winsrv windows-server$$" || (echo "cp-artifact-server: smoke 失败：内嵌 baked 配置缺 Server 白名单钉值"; exit 1)
	@unzip -p "$(CP_ARTIFACT_SERVER)" ccs-audit.conf | grep -q "^destructive = false$$" || (echo "cp-artifact-server: smoke 失败：内嵌 baked 配置缺 destructive 钉值"; exit 1)
	@echo "cp-artifact-server: [4/5] gate: APE selftest-runtime 树外空目录 0 FAIL（deep37 补门与 win/mint 同口径；POSIX APE 在构建宿主运行，非 Windows 真机验证）"
	@RT_EMPTY_DIR=dist/.ape-rt-server-empty; \
	rm -rf "$$RT_EMPTY_DIR"; mkdir -p "$$RT_EMPTY_DIR"; \
	cp -p "$(CP_ARTIFACT_SERVER)" "$$RT_EMPTY_DIR/"; \
	(cd "$$RT_EMPTY_DIR" && umask 022; env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_SERVER)) selftest-runtime > .ape-selftest-runtime-server.log 2>&1); \
	RT_RC=$$?; \
	cp "$$RT_EMPTY_DIR/.ape-selftest-runtime-server.log" dist/.ape-selftest-runtime-server.log; \
	rm -rf "$$RT_EMPTY_DIR"; \
	if [ "$$RT_RC" != "0" ]; then echo "cp-artifact-server: gate 失败：selftest-runtime 退出 $$RT_RC（见 dist/.ape-selftest-runtime-server.log）"; exit 1; fi; \
	if grep -q "^FAIL" dist/.ape-selftest-runtime-server.log; then echo "cp-artifact-server: gate 失败：日志含 FAIL 行"; exit 1; fi; \
	grep -q "selftest 总计" dist/.ape-selftest-runtime-server.log || { echo "cp-artifact-server: gate 失败：无总计行"; exit 1; }; \
	grep -q "^PASS" dist/.ape-selftest-runtime-server.log || { echo "cp-artifact-server: gate 失败：无 PASS 行（空跑不算通过）"; exit 1; }; \
	echo "cp-artifact-server: [4/5] gate 通过：selftest-runtime rc=$$RT_RC，FAIL 0"
	@echo "cp-artifact-server: [5/5] sha256/manifest"
	@$(MAKE) --no-print-directory cp-manifest CP_MF_REQUIRE_PROVENANCE=1 CP_CONFIG="$(CP_CONFIG_SERVER)" CP_ARTIFACT="$(CP_ARTIFACT_SERVER)" CP_MANIFEST="$(CP_MANIFEST_SERVER)" CP_LABEL="cp-artifact-server"
	@grep -q '"windows_runtime_engine": "none' "$(CP_MANIFEST_SERVER)" || (echo "cp-artifact-server: manifest 缺 windows_runtime_engine=none 标注"; exit 1)
	@grep -q '"windows_runnable_on_windows": false' "$(CP_MANIFEST_SERVER)" || (echo "cp-artifact-server: manifest 缺 windows_runnable_on_windows=false 标注"; exit 1)

CP_CONFIG_MINT ?= configs/cp-mint-baked.conf
CP_ARTIFACT_MINT ?= dist/ccs-audit-cp-mint.com
CP_MANIFEST_MINT ?= dist/manifest-mint.json
cp-artifact-mint: selftest cosmo
	@for _p in "$(CP_ARTIFACT_MINT)" "$(CP_MANIFEST_MINT)"; do case "$$_p" in dist/*) case "$$_p" in *"/../"*|*"/..") echo "路径含 .. 拒绝：$$_p（deep52 B-P2-9）"; exit 1;; esac;; *) if [ "$(CP_ALLOW_EXTERNAL_PATH)" != "1" ]; then echo "产物路径不在 dist/ 内拒绝：$$_p（树外须 CP_ALLOW_EXTERNAL_PATH=1）"; exit 1; fi;; esac; done
	@cp dist/.build-provenance.env dist/.build-provenance-cp-artifact-mint.env 2>/dev/null || true
	@rm -f "$(CP_ARTIFACT_MINT)" "$(CP_MANIFEST_MINT)"
	@mkdir -p dist
	@echo "cp-artifact-mint: [1/5] schema validate $(CP_CONFIG_MINT)"
	./$(BIN) pack --validate-only "$(CP_CONFIG_MINT)"
	@echo "cp-artifact-mint: [2/5] pack/bake $(CP_CONFIG_MINT) -> $(CP_ARTIFACT_MINT)"
	./ccs-audit.com pack "$(CP_CONFIG_MINT)" -o "$(CP_ARTIFACT_MINT)" --bake-marker
	@echo "cp-artifact-mint: [3/5] smoke: 隔离空目录回读/show-config（baked 值可见且来源标注 baked）"
	@SMOKE_DIR=$$(mktemp -d "$${TMPDIR:-/tmp}/ccs-smoke-mint-XXXXXX"); \
	trap 'rm -rf "$$SMOKE_DIR"' EXIT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 130' INT; \
	trap 'rm -rf "$$SMOKE_DIR"; exit 143' TERM; \
	cp -p "$(CP_ARTIFACT_MINT)" "$$SMOKE_DIR/"; \
	(cd "$$SMOKE_DIR" && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_MINT)) show-config > .show-config.smoke 2> .show-config.err && env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_MINT)) show-config --profile cp-mint > .show-config.profile.smoke 2> .show-config.profile.err); \
	SMOKE_RC=$$?; \
	cp "$$SMOKE_DIR/.show-config.smoke" dist/.show-config-mint.smoke; \
	cp "$$SMOKE_DIR/.show-config.err" dist/.show-config-mint.err; \
	cp "$$SMOKE_DIR/.show-config.profile.smoke" dist/.show-config-mint.profile.smoke; \
	cp "$$SMOKE_DIR/.show-config.profile.err" dist/.show-config-mint.profile.err; \
	rm -rf "$$SMOKE_DIR"; \
	if [ "$$SMOKE_RC" != "0" ]; then echo "cp-artifact-mint: smoke 失败：隔离空目录 show-config 退出 $$SMOKE_RC"; exit 1; fi
	@grep -Eq "^candidate: cp-mint .* source=baked( |$$)" dist/.show-config-mint.smoke || (echo "cp-artifact-mint: smoke 失败：隔离空目录 show-config 未见 baked 来源的 cp-mint 候选"; exit 1)
	@grep -qx "selected_profile: cp-mint" dist/.show-config-mint.profile.smoke || (echo "cp-artifact-mint: smoke 失败：隔离空目录 show-config --profile cp-mint 未选中 baked profile cp-mint"; exit 1)
	@grep -Eq "^selected_profile: (cp-mint|mint21|debian12|general-linux|generic)$$" dist/.show-config-mint.smoke || (echo "cp-artifact-mint: smoke 失败：自动选择 selected_profile 不在 allowed_profiles 白名单内"; exit 1)
	@grep -Eq "^fix_tier: cp-core( \(source: baked\))?$$" dist/.show-config-mint.profile.smoke || (echo "cp-artifact-mint: smoke 失败：隔离空目录 show-config --profile cp-mint 未见 baked fix_tier cp-core"; exit 1)
	@if grep -q "父 profile 未知" dist/.show-config-mint.smoke dist/.show-config-mint.err dist/.show-config-mint.profile.smoke dist/.show-config-mint.profile.err; then echo "cp-artifact-mint: smoke 失败：隔离空目录出现“父 profile 未知”"; exit 1; fi
	@zipinfo -1 "$(CP_ARTIFACT_MINT)" | grep -Eq "^profiles/[^/]+\.conf$$" || (echo "cp-artifact-mint: smoke 失败：artifact 内无 /zip/profiles/ 内嵌模板"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_MINT)" | grep -qx "fix_tier_defaults.conf" || (echo "cp-artifact-mint: smoke 失败：artifact 内无 /zip/fix_tier_defaults.conf"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_MINT)" | grep -qx "profiles/generic.conf" || (echo "cp-artifact-mint: smoke 失败：artifact 内无 /zip/profiles/generic.conf（零匹配回落画像，P1-1）"; exit 1)
	@grep -Eq "^bake_marker: present( |$$)" dist/.show-config-mint.smoke || (echo "cp-artifact-mint: smoke 失败：隔离空目录 show-config 未见 bake_marker: present（默认产物须带 ccs-audit.cp 安全分诊标记）"; exit 1)
	@zipinfo -1 "$(CP_ARTIFACT_MINT)" | grep -qx "ccs-audit.cp" || (echo "cp-artifact-mint: smoke 失败：artifact 内无 /zip/ccs-audit.cp 安全分诊标记"; exit 1)
	@test "$$(zipinfo -1 "$(CP_ARTIFACT_MINT)" | grep -cx "ccs-audit.conf")" = "1" || (echo "cp-artifact-mint: smoke 失败：ccs-audit.conf 条目数不为 1"; exit 1)
	@echo "cp-artifact-mint: [3/5] smoke: 内嵌 baked 配置含全部 [core] 安全钉值（Critical-1 (d)）"
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^fix_tier = cp-core$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 fix_tier = cp-core"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^destructive = false$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 destructive = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^quarantine_enabled = true$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 quarantine_enabled = true"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^custom_allow_cmd_empty = false$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 custom_allow_cmd_empty = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^local_deb_dir =$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 local_deb_dir（空=禁用离线 apt 源）"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^output_dir = ./ccs-audit-out$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 output_dir = ./ccs-audit-out"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^disabled_checks =$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 disabled_checks（空=全局不禁用）"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^auto_fix_authorized = false$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 auto_fix_authorized = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^allow_ambient_config = false$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 allow_ambient_config = false"; exit 1)
	@unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | grep -q "^allowed_profiles = cp-mint mint21 debian12 general-linux generic$$" || (echo "cp-artifact-mint: smoke 失败：内嵌 baked 配置缺钉值 allowed_profiles"; exit 1)
	@for k in fix_tier destructive quarantine_enabled custom_allow_cmd_empty local_deb_dir output_dir disabled_checks auto_fix_authorized allow_ambient_config allowed_profiles; do c=$$(unzip -p "$(CP_ARTIFACT_MINT)" ccs-audit.conf | awk -v k="$$k" '/^\[/{core=($$0=="[core]")} core && index($$0,k" =")==1{n++} END{print n+0}'); if [ "$$c" != "1" ]; then echo "cp-artifact-mint: smoke 失败：钉值键 $$k 出现 $$c 次（须恰 1 次）"; exit 1; fi; done
	@echo "cp-artifact-mint: [4/5] gate: APE selftest-runtime 树外空目录 0 FAIL（deep37 日志名 mint 化不覆 win）"
	@RT_EMPTY_DIR=dist/.ape-rt-mint-empty; \
	rm -rf "$$RT_EMPTY_DIR"; mkdir -p "$$RT_EMPTY_DIR"; \
	cp -p "$(CP_ARTIFACT_MINT)" "$$RT_EMPTY_DIR/"; \
	(cd "$$RT_EMPTY_DIR" && umask 022; env -u CCS_AUDIT_PROFILES_DIR ./$(notdir $(CP_ARTIFACT_MINT)) selftest-runtime > .ape-selftest-runtime-mint.log 2>&1); \
	RT_RC=$$?; \
	cp "$$RT_EMPTY_DIR/.ape-selftest-runtime-mint.log" dist/.ape-selftest-runtime-mint.log; \
	rm -rf "$$RT_EMPTY_DIR"; \
	if [ "$$RT_RC" != "0" ]; then echo "cp-artifact-mint: gate 失败：selftest-runtime 退出 $$RT_RC（见 dist/.ape-selftest-runtime-mint.log）"; exit 1; fi; \
	if grep -q "^FAIL" dist/.ape-selftest-runtime-mint.log; then echo "cp-artifact-mint: gate 失败：日志含 FAIL 行"; exit 1; fi; \
	grep -q "selftest 总计" dist/.ape-selftest-runtime-mint.log || { echo "cp-artifact-mint: gate 失败：无总计行"; exit 1; }; \
	grep -q "^PASS" dist/.ape-selftest-runtime-mint.log || { echo "cp-artifact-mint: gate 失败：无 PASS 行（空跑不算通过）"; exit 1; }; \
	echo "cp-artifact-mint: [4/5] gate 通过：selftest-runtime rc=$$RT_RC，FAIL 0"
	@echo "cp-artifact-mint: [5/5] sha256/manifest"
	@$(MAKE) --no-print-directory cp-manifest CP_MF_REQUIRE_PROVENANCE=1 CP_CONFIG="$(CP_CONFIG_MINT)" CP_ARTIFACT="$(CP_ARTIFACT_MINT)" CP_MANIFEST="$(CP_MANIFEST_MINT)" CP_LABEL="cp-artifact-mint"
# BSD 原生构建（设计文档 §8：OpenBSD 主路径）。全量 SRC + clang 静态编译。
bsd-native:
	@if command -v clang >/dev/null 2>&1; then \
	  clang -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -DCCS_SELFTEST_BUILD \
	    -Wall -Wextra -Wpedantic -O2 -static \
	    -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd \
	    -o ccs-audit.bsd $(SRC) -lcrypt 2>/dev/null || \
	  clang -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -DCCS_SELFTEST_BUILD \
	    -Wall -Wextra -Wpedantic -O2 -static \
	    -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd \
	    -o ccs-audit.bsd $(SRC) || exit 1; \
	  echo "BSD native built: ccs-audit.bsd"; \
	else \
	  echo "clang 未安装：bsd-native 目标需在 BSD 主机上构建（或先安装 clang）。"; \
	  exit 1; \
	fi

# 自检须在 umask 022 下跑（任务基线）：本机默认 umask 0007 时 test_config
# 的信任校验路径会段错误（前置已知缺陷，见 v2 修复报告；与本次改动无关），
# 故此处强制 umask 022，不依赖调用方环境。
selftest: $(BIN)
	(umask 022; ./$(BIN) selftest)

# N3（2026-12-08 deep6）：sanitizer 便捷目标（v2 失传后恢复）。
# 口径与 CI sanitizers job（.github/workflows/ci.yml）一致：-O1 +
# -fsanitize=address,undefined，ASAN_OPTIONS=detect_leaks=0（小规模
# 已知泄漏不阻断）、UBSAN_OPTIONS=halt_on_error=1。
# selftest-asan / selftest-ubsan 各跑单 sanitizer；selftest-sanitizers
# 跑 CI 同款双 sanitizer，并补 CI 的 scan 端到端冒烟（rc 只接受 0/2）。
# 三者都先 make clean 再重建（sanitizer 对象与普通对象不可混用）；
# 跑完后树内是 sanitizer 构建，恢复普通构建请 make clean && make gcc。
SAN_CFLAGS_BASE := -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -O1 -g -fno-omit-frame-pointer -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd
SAN_CFLAGS_ASAN := $(SAN_CFLAGS_BASE) -fsanitize=address
SAN_CFLAGS_UBSAN := $(SAN_CFLAGS_BASE) -fsanitize=undefined
SAN_CFLAGS_BOTH := $(SAN_CFLAGS_BASE) -fsanitize=address,undefined
SAN_LDFLAGS_ASAN := -fsanitize=address -lcrypt
SAN_LDFLAGS_UBSAN := -fsanitize=undefined -lcrypt
SAN_LDFLAGS_BOTH := -fsanitize=address,undefined -lcrypt

selftest-asan:
	$(MAKE) --no-print-directory clean
	$(MAKE) --no-print-directory gcc CFLAGS="$(SAN_CFLAGS_ASAN)" LDFLAGS="$(SAN_LDFLAGS_ASAN)"
	(umask 022; ASAN_OPTIONS=detect_leaks=0 ./$(BIN) selftest)
	ASAN_OPTIONS=detect_leaks=0 tests/ci-list-checks.sh ./$(BIN)
	ASAN_OPTIONS=detect_leaks=0 tests/cli-smoke.sh ./$(BIN)
	@echo "提示：树内现为 ASan 构建，恢复普通构建请 make clean && make gcc"

selftest-ubsan:
	$(MAKE) --no-print-directory clean
	$(MAKE) --no-print-directory gcc CFLAGS="$(SAN_CFLAGS_UBSAN)" LDFLAGS="$(SAN_LDFLAGS_UBSAN)"
	(umask 022; UBSAN_OPTIONS=halt_on_error=1 ./$(BIN) selftest)
	UBSAN_OPTIONS=halt_on_error=1 tests/ci-list-checks.sh ./$(BIN)
	UBSAN_OPTIONS=halt_on_error=1 tests/cli-smoke.sh ./$(BIN)
	@echo "提示：树内现为 UBSan 构建，恢复普通构建请 make clean && make gcc"

selftest-sanitizers:
	$(MAKE) --no-print-directory clean
	$(MAKE) --no-print-directory gcc CFLAGS="$(SAN_CFLAGS_BOTH)" LDFLAGS="$(SAN_LDFLAGS_BOTH)"
	(umask 022; ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./$(BIN) selftest)
	ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 tests/ci-list-checks.sh ./$(BIN)
	ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 tests/cli-smoke.sh ./$(BIN)
	@mkdir -p tests/fuzz/work
	@set +e; \
	ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./$(BIN) scan --json --quiet > tests/fuzz/work/scan-sanitizers.json 2> tests/fuzz/work/scan-sanitizers.err; \
	rc=$$?; set -e; \
	[ "$$rc" -eq 0 ] || [ "$$rc" -eq 2 ] || { echo "scan 异常退出 rc=$$rc："; cat tests/fuzz/work/scan-sanitizers.err; exit 1; }; \
	python3 -c "import json; d=json.load(open('tests/fuzz/work/scan-sanitizers.json')); assert isinstance(d,list) and all(set(x)=={'id','sev','msg'} for x in d)"
	@echo "提示：树内现为 ASan+UBSan 构建，恢复普通构建请 make clean && make gcc"

# N3（2026-12-08 deep6）：fuzz 基础设施（v2 make fuzz-run 失传后恢复）。
# 本机无 clang（无 libFuzzer）也无 AFL++，故用 standalone 驱动 +
# 确定性变异 runner（tests/fuzz/run-fuzz.py，纯标准库）；驱动按
# “读输入→调入口→恒返回 0”的结构写，有 clang/AFL++ 的环境可直接
# 把 main 换成 LLVMFuzzerTestOneInput。
# fuzz 驱动与普通对象隔离构建（tests/fuzz/obj/，ASan+UBSan），不污染
# 树内 .o；compat 引擎驱动另链强制启用实现（见 compat_engine.o，
# 与自检差分用的 tests/compat_engine.o 同口径）。
FUZZ_CFLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc -Isrc/core -Isrc/engine -Isrc/vendor/linux -Isrc/vendor/windows -Isrc/vendor/bsd
FUZZ_LDFLAGS := -fsanitize=address,undefined -lcrypt
FUZZ_OBJDIR := tests/fuzz/obj
FUZZ_SRCS := $(filter-out src/main.c src/compat.c tests/selftest%.c,$(SRC))
FUZZ_OBJS := $(addprefix $(FUZZ_OBJDIR)/,$(FUZZ_SRCS:.c=.o))
FUZZ_BIN := tests/fuzz/bin/fuzz_config tests/fuzz/bin/fuzz_regex tests/fuzz/bin/fuzz_detect tests/fuzz/bin/fuzz_diff_json
FUZZ_ROUNDS ?= 500
FUZZ_SEED ?= 20261208

$(FUZZ_OBJDIR)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(FUZZ_CFLAGS) -c -o $@ $<

$(FUZZ_OBJDIR)/compat_engine.o: src/compat.c
	@mkdir -p $(@D)
	$(CC) $(FUZZ_CFLAGS) -DCCS_COMPAT_REGEX -DCCS_COMPAT_FNMATCH -DCCS_COMPAT_STRCASESTR -DCCS_COMPAT_TEST_HOOK -c -o $@ $<

fuzz: $(FUZZ_BIN)

tests/fuzz/bin/fuzz_config: tests/fuzz/fuzz_config.c $(FUZZ_OBJS)
	@mkdir -p $(@D)
	$(CC) $(FUZZ_CFLAGS) -o $@ tests/fuzz/fuzz_config.c $(FUZZ_OBJS) $(FUZZ_LDFLAGS)

tests/fuzz/bin/fuzz_regex: tests/fuzz/fuzz_regex.c $(FUZZ_OBJS) $(FUZZ_OBJDIR)/compat_engine.o
	@mkdir -p $(@D)
	$(CC) $(FUZZ_CFLAGS) -DCCS_COMPAT_REGEX -DCCS_COMPAT_FNMATCH -o $@ tests/fuzz/fuzz_regex.c $(FUZZ_OBJS) $(FUZZ_OBJDIR)/compat_engine.o $(FUZZ_LDFLAGS)

tests/fuzz/bin/fuzz_detect: tests/fuzz/fuzz_detect.c $(FUZZ_OBJS)
	@mkdir -p $(@D)
	$(CC) $(FUZZ_CFLAGS) -o $@ tests/fuzz/fuzz_detect.c $(FUZZ_OBJS) $(FUZZ_LDFLAGS)

tests/fuzz/bin/fuzz_diff_json: tests/fuzz/fuzz_diff_json.c $(FUZZ_OBJS)
	@mkdir -p $(@D)
	$(CC) $(FUZZ_CFLAGS) -o $@ tests/fuzz/fuzz_diff_json.c $(FUZZ_OBJS) $(FUZZ_LDFLAGS)

# 每入口：语料各跑一次 + FUZZ_ROUNDS 轮确定性变异（默认 500/入口，
# 合计 2000 轮，呼应 v2“fuzz 2000 轮 0 crash”口径）；日志与 crash
# 用例留在 tests/fuzz/work/（见 tests/fuzz/README.md）。
fuzz-run: fuzz
	@for e in config regex detect diff_json; do \
	  python3 tests/fuzz/run-fuzz.py --bin tests/fuzz/bin/fuzz_$${e} --corpus tests/fuzz/corpus/$${e} --rounds $(FUZZ_ROUNDS) --seed $(FUZZ_SEED) --workdir tests/fuzz/work/fuzz_$${e} --known tests/fuzz/known-crashes.txt || exit 1; \
	done

fuzz-corpus:
	python3 tests/fuzz/gen-corpus.py

# D5-P1-6：_WIN32 形态语法检查（Linux 本机桩头，见 tests/win32-syntax-check.sh）。
# main.c 固定在门禁文件表内；只验语法/类型，不代表 MinGW/真机验证通过。
win32-syntax-check:
	sh tests/win32-syntax-check.sh

# deep44 B-P2-11: clean never touches dist (delivered
# artifacts); distclean is the explicit dist removal
clean:
	rm -f $(OBJ) $(OBJ:.o=.d) $(BIN) ccs-audit.com ccs-audit.bsd ccs-audit.com.dbg ccs-audit.aarch64.elf ccs-audit-prod ccs-audit-prod.com ccs-audit.d ccs-audit-prod.d .ccs-build-id .ccs-build-id.tmp
	rm -rf tests/fuzz/bin tests/fuzz/obj tests/fuzz/work

distclean: clean
	rm -rf dist

.PHONY: all gcc cosmo production cosmo-prod check-cosmocc cp-artifact cp-artifact-win cp-artifact-mint cp-artifact-server cp-manifest bsd-native selftest selftest-asan selftest-ubsan selftest-sanitizers fuzz fuzz-run fuzz-corpus win32-syntax-check clean distclean
