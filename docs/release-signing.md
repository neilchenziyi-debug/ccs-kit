# Release 签名与 Attestation（L3，2026-12-06）

## 现状（先说清楚）

- **本次本地构建未签名。**`dist/` 下的 artifact 与 `manifest.json`
  只有 sha256 自测值，没有 Sigstore/cosign 签名、没有 GPG 签名、没有
  GitHub artifact attestation。
- `tools/cosmocc/VERSION` 已注明：上游 Cosmopolitan 未发布官方校验和
  或签名，本文件里的 sha256 是 2026-12-02 从 GitHub 官方 release 下载
  后的实测值（“自测哈希”），下载者未知、无独立复核记录。信任根仍是
  “自测哈希”，不是上游签名——这是一项已知残余风险，见
  `docs/release-checklist.md`。
- 本文件只写步骤，不生成任何密钥或签名。密钥只能由 release 负责人
  在自己的机器/硬件上生成，绝不进仓库。
- D4-P2-47（2026-12-07，worker E）：GitHub artifact attestation 已接
  入 CI（`.github/workflows/ci.yml` 的 artifact job，
  `actions/attest-build-provenance@v2`，pin 到 2026-12-07 经 API 核实
  的 commit e8998f94…），但 CI 从未跑过，attestation 是否真能生成须
  等首次 CI 运行验证，不要声称已接入并跑通。本地构建仍未签名：本机
  无 cosign、无 release 密钥，未生成任何签名文件（没有密钥就不要生
  成假签名）。

## manifest 溯源字段口径（D4-P2-47）

`dist/manifest.json` 的 `source_tree_sha256` 只覆盖 `src/` +
`configs/` 下的 `*.c`/`*.h`/`*.conf` 文件加 `Makefile` 本身
（`Makefile` 的 manifest 生成行）。**不含** `tests/`、`tool/`、
`.github/`、`tools/cosmocc/VERSION`。因此：

- 改 CI workflow（`.github/workflows/ci.yml`）或工具链记录
  （`tools/cosmocc/VERSION`、安装清单）不会改变该哈希；
- 改测试用例不会改变该哈希——测试改坏了由 `make selftest` 门禁
  发现，不由 manifest 发现；
- 该哈希只能证明“源码 + 配置 + Makefile”未变，不能证明“构建
  方式、CI 配置、工具链记录”未变；后三者靠 CI 本身与
  `check-cosmocc` 的安装树哈希复核（见 `Makefile` 与
  `tools/cosmocc/installed-manifest.sha256`）。

同理，`source_commit` / `source_dirty` / `ci_run_id` 均为构建时
填入的明文字段，无签名、无防伪，可手工改写；不要把它们当作防
篡改证据。防伪靠本文件所述的 cosign 签名或 GitHub attestation。

## 推荐方案：Sigstore/cosign（首选，无需长期密钥管理）

cosign 用短期证书 + 透明日志（Rekor）签名，验证方不需要事先拿到
公钥文件，适合本项目这种无固定发布密钥的场景。

### 1. 安装 cosign（release 机器上一次）

```sh
# 二进制 release（以官方文档为准；安装后核对版本）
cosign version
```

### 2. 生成签名（release 时，对每个交付文件）

```sh
cd dist
# 对 artifact 与 manifest 各签一份（--yes 跳过交互确认；首次使用会
# 弹浏览器做 OIDC 身份认证，身份即签名者）
cosign sign-blob --yes --output-signature ccs-audit-cp-debian.com.sig \
  --output-certificate ccs-audit-cp-debian.com.pem \
  ccs-audit-cp-debian.com
cosign sign-blob --yes --output-signature manifest.json.sig \
  --output-certificate manifest.json.pem \
  manifest.json
# 同时把源码 bundle（tool/make-source-bundle.sh 产物）一起签了：
cosign sign-blob --yes --output-signature ccs-kit-source-<short>.bundle.sig \
  --output-certificate ccs-kit-source-<short>.bundle.pem \
  ccs-kit-source-<short>.bundle
```

### 3. 验证签名（收到方，任意机器）

```sh
cosign verify-blob \
  --certificate ccs-audit-cp-debian.com.pem \
  --signature ccs-audit-cp-debian.com.sig \
  --certificate-identity "<签名者的 GitHub 账号或邮箱>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ccs-audit-cp-debian.com
sha256sum -c <(python3 -c "import json; m=json.load(open('manifest.json')); print(m['artifact_sha256']+'  '+m['artifact'])")
```

注意：`--certificate-identity` 必须填真实签名者身份，验证前与
release 负责人当面/在任务板上核对，不要照抄本文占位符。

## 备选方案：GPG 签名（已有 GPG 密钥时）

```sh
# 签名（detached，ASCII armor，便于随 release 一起贴出）
gpg --armor --detach-sign --output ccs-audit-cp-debian.com.asc \
  ccs-audit-cp-debian.com
gpg --armor --detach-sign --output manifest.json.asc manifest.json
# 验证（先从可信渠道拿到签名者公钥指纹并核对，再导入）
gpg --verify ccs-audit-cp-debian.com.asc ccs-audit-cp-debian.com
```

GPG 方案要求事先分发并核对公钥指纹；没有现成密钥管理流程时优先用
cosign，不要为了一次 release 现造一个无人保管的 GPG 密钥。

## GitHub Artifact Attestation（与 CI 联动，推荐）

把签名放进 CI，让每次 release 构建自动产生可验证的 provenance：

```yaml
# .github/workflows/ci.yml（或新建 release workflow）中，构建产物后加：
- name: 生成 artifact attestation
  uses: actions/attest-build-provenance@v2
  with:
    subject-path: dist/ccs-audit-cp-debian.com
```

前提：workflow 须有 `permissions: id-token: write`（签发 OIDC token
用）与 `contents: read`；2026-12-07 已按此接在 `ci.yml` 的 artifact
job 上（job 级权限，不放宽顶层 CI 权限——顶层仍只有 `contents: read`）。
注意：这只是 YAML 接入，CI 从未跑过，首次运行后须验证 attestation
真能生成（见“未完成事项”）。

验证：

```sh
gh attestation verify dist/ccs-audit-cp-debian.com --repo <owner>/<repo>
```

## Release 检查单（签名部分）

1. `make cp-artifact` 产物 + `manifest.json` + source bundle 三件齐全。
2. 三件各有签名文件（cosign `.sig` + `.pem`，或 GPG `.asc`）。
3. `manifest.json` 的 `source_commit` 与 bundle 内 HEAD 一致
   （`tool/make-source-bundle.sh` 第 4 步已自动核对）。
4. `manifest.json` 的 `ci_run_id` 与本次 CI run 对得上（本地构建为
   `local`，见 Makefile 注释；本地构建的签名只能证明“某台机器签过”，
   不能证明“CI 跑过”——不要混淆）。
5. 签名验证命令在干净机器上重跑一遍通过，再发布。

## 未完成事项

- 本地构建未签名（见上文“现状”）。
- GitHub artifact attestation 已写入 CI（artifact job，见上文），
  但 CI 从未跑过（D4-P1-13），attestation 未实际生成过、未验证过；
  首次 CI 运行后须核对 attestation 能否生成与验证（`gh attestation
  verify`），再改本节状态。
- cosign/GPG 均未在本机实测（本机无 cosign、无 release 密钥）；
  首次 release 前按上文命令在 release 机器上实测一遍。
