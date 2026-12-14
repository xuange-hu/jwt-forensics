# jwt-forensics
[![ci](https://github.com/xuange-hu/jwt-forensics/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/jwt-forensics/actions/workflows/ci.yml)

**离线拆解 JWT，静态揪出 alg=none、RS256→HS256 密钥混淆、嵌入 jwk、恶意 kid 等取证信号。**

零依赖手写 base64url + JSON，不用 PyJWT——不验签，只做结构检查，避免"验签库替你做决定"。每个 finding 带原始 header/claim 值。

## 安装

```bash
pip install "git+https://github.com/xuange-hu/jwt-forensics.git"
jwt-forensics --help  # 装完直接可用；不想装就用 python -m jwt_forensics
```

## 3 步跑通

```bash
TOKEN='eyJhbGciOiAibm9uZSJ9.eyJzdWIiOiJhZG1pbiIsImV4cCI6MX0.'
python -m jwt_forensics "$TOKEN" --now 2000
python -m jwt_forensics "$TOKEN" --format json
```

真实输出：

```
jwt-forensics: eyJhbGciOiAibm9u... -> 2 finding(s)
  header: {"alg": "none"}
  payload: {"exp": 1, "sub": "admin"}
  critical JW001: alg=none: signature is absent
  medium   JW010: exp=1 is in the past (now=2000)
note: scope: offline structural inspection only — signature verification and key secrecy are out of scope; use a crypto library for those
```

## 为什么不一样

- **零依赖手写解析**：base64url 无 padding 解码、JSON 对象校验，打印完整 header/payload 供复核。
- **覆盖经典攻击面**：`none` 算法、对称算法密钥混淆、`jwk/jku/x5u` 嵌入密钥、`kid` 路径/URL 注入、时间 claim 异常、敏感命名 claim。
- **时间可控**：`--now` 固定时钟，取证时能重现"当时是否过期"，不受当前时间影响。
- **诚实边界**：明确声明"不验签、密钥保密性不在范围"，避免把结构检查当完整验证。

## 验证

```bash
PYTHONPATH=src python -m pytest -q
```

## 扩展方向

- 加 JWE 解密支持（需要密钥，作为可选 extra）
- 接 JWT 密钥字典做离线弱密钥爆破（高权限操作，需明确授权）
- 与 secgraph 打通：JWT finding 作为身份类证据节点

## 同一支舰队

这九个工具共用一套写法：零依赖、确定性、每条结论都带能自己复核的位置（偏移 / 行号 / 指针）。
它们各管一件事，也可以串起来用——报告都是 JSON，喂给下一步不需要适配层。

- [entropy-lens](https://github.com/xuange-hu/entropy-lens) — 字节级香农熵 + HTML 热力图
- [jwt-forensics](https://github.com/xuange-hu/jwt-forensics) — JWT 结构取证（就是本仓库）
- [constant-time-audit](https://github.com/xuange-hu/constant-time-audit) — 时序侧信道候选点
- [canary-config-diff](https://github.com/xuange-hu/canary-config-diff) — 配置漂移只报改变行为的差异
- [blast-radius](https://github.com/xuange-hu/blast-radius) — 凭据泄露的可达范围
- [attest-chain](https://github.com/xuange-hu/attest-chain) — 声明与产物一致性
- [policy-ce-engine](https://github.com/xuange-hu/policy-ce-engine) — agent 工具调用的序列策略
- [prompt-inject-lint](https://github.com/xuange-hu/prompt-inject-lint) — prompt 注入模式静态检查
- [sbom-poison-diff](https://github.com/xuange-hu/sbom-poison-diff) — SBOM 投毒信号对比

要一次性把仓库里所有配置类问题扫成一份 SARIF（含跨引擎互证），用 [seclint](https://github.com/xuange-hu/seclint)。
