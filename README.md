# CrossCheck — Gno.land Interrealm Phase-3 Security Verifier & Trust Registry

> **Static AST + Call-Graph Verifier (`GNO-01..GNO-08`), Stateful Invariant Fuzzer, SARIF 2.1.0 Attestor, and Live `onyx-1` On-Chain Security Ledger with Embeddable `gnoweb` SVG Trust Badges.**

## Judge-Ready Proof Table

| Artifact / Live Proof | Verified Link / Reference | Measured Status |
| :--- | :--- | :--- |
| **1080p Narrated Demo Video** | https://youtu.be/deMA5EMHlt8 ([`docs/crosscheck_demo_1080p.mp4`](docs/crosscheck_demo_1080p.mp4)) | **PUBLIC LIVE** (`90.6s`, `1080p30`, `-14.0 LUFS`, `12.65 MB`) |
| **Live Onyx-1 Registry Realm (`gnoweb`)** | https://onyx.testnets.gno.land/r/g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4/crosscheck | **HTTP 200 LIVE** (Block `#1713944`, 3 audited realms) |
| **Live Onyx-1 RPC Endpoint** | https://rpc.onyx.testnets.gno.land:443/status | **Chain `onyx-1`** (CORS enabled, `vm/qrender` + `vm/qeval` live) |
| **Interactive Static Web Explorer** | https://jesseforex42-a11y.github.io/crosscheck/ ([`docs/index.html`](docs/index.html)) | **4/4 E2E verified** + live `onyx-1` RPC queries |
| **Deployer Address & Realm Deploy TX** | `g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4` (`WADy1hCnFNQGu/CZi7GLhBdFYb9vO13MlqMUJ6u0PiY=`) | **Committed** (`31,651,781` gas, `0` errors) |
| **On-Chain `BLOCK` Sample Audit** | `gno.land/r/demo/vulnerable_vault` (`YLLec5FiaM2AE69crSUlO/JTjB5KQW/m2FRLg5takMs=`) | **Block `#1713969`** (`BLOCK 0/100`, 19 findings, 6/6 invariants failed) |
| **On-Chain `VERIFIED` Sample Audit** | `gno.land/r/demo/hardened_vault` (`tgDiIQnA+s0piiDLmv/43oFpGnAFlDsusukdXFtWHJY=`) | **Block `#1713970`** (`VERIFIED 100/100`, 0 findings, 4/4 `gno test`) |
| **On-Chain Self-Audit Attestation** | `gno.land/r/g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4/crosscheck` (`KurcEcrKX4F9VYMK8VW3Pf4qn5JpK4TXB7a+zXZUK2c=`) | **Block `#1713971`** (`VERIFIED 100/100`, 12/12 `gno test`) |
| **Go & Python Automated Test Suites** | `go test -count=1 ./...` & `python3 -m unittest discover -s tests` | **4/4 Go pkgs PASS**, **18/18 GnoVM tests PASS**, **4/4 E2E PASS** |

---

## Architecture Overview

```mermaid
flowchart LR
    GNO[".gno Realm Source\n(Phase-3 cur realm / cross)"] --> AST["pkg/gnoast\nPhase-3 Preprocessor\n(line-preserving)"]
    AST --> ANA["pkg/analyzer\n8 Detectors (GNO-01..GNO-08)\nCall Graph + SARIF 2.1.0"]
    ANA --> FUZZ["pkg/fuzzer\nStateful Invariant Fuzzer\n+ GnoVM Runner"]
    ANA --> CLI["cmd/crosscheck\nscan | fuzz | badge | onyx-query"]
    FUZZ --> CLI
    CLI -->|"gnokey maketx call\nRegisterAudit"| ONYX["onyx-1 Realm Ledger\nr/.../crosscheck"]
    ONYX -->|"gnoweb SVG Data-URI\nGetBadgeMarkdown()"| GNOWEB["gnoweb Consumer Realms"]
    ONYX -->|"Tendermint2 JSON-RPC\n/abci_query vm/qrender"| UI["docs/ Static Explorer\n1-Click Demo & Diffs"]
    CLI -->|"demo-data.json"| UI
```

---

## Quantified Before / After Benchmark (`vulnerable_vault` vs `hardened_vault`)

| Security Dimension | `examples/vulnerable_vault` | `examples/hardened_vault` |
| :--- | :---: | :---: |
| **CrossCheck Score & Verdict** | **0 / 100 (`BLOCK`)** | **100 / 100 (`VERIFIED`)** |
| **Total Findings (C / H / M / L)** | **19** (`3 / 10 / 5 / 1`) | **0** (`0 / 0 / 0 / 0`) |
| **GNO-01 Interrealm Auth** | `unsafe.OriginCaller()` confused-deputy phish | `cur.Previous().Address()` + `assertOwner` |
| **GNO-02 Entrypoint Guards** | Unchecked `SetFee(cur realm, ...)` | Owner + `[0, 500]` bps bounds guard |
| **GNO-03 Reentrancy / CEI** | `b.SendCoins` before balance debit | Effects before `banker.SendCoins` (CEI) |
| **GNO-04 Bounded Iteration** | Unbounded `notes.Iterate` gas-bomb | Capped `maxRenderRows = 25` / sanitized output |
| **GNO-05 Banker Safety** | Persisted `cachedBanker` + unguarded `OriginSend()` | Scoped `NewBanker` + `runtime.AssertOriginCall()` + `IsUserCall()` |
| **GNO-06 Arithmetic Guards** | Unchecked `(assets * 10000) / shares` | `safeMul` overflow check + `shares <= 0` guard |
| **GNO-07 Governance** | Hardcoded Bech32 admin + single-step `SetAdmin` | `init(cur realm)` + `ProposeOwner` -> `AcceptOwnership` |
| **GNO-08 `gnoweb` Sanitization** | Raw `path` & user note Markdown interpolation | `gno.land/p/nt/markdown/sanitize/v0` |
| **Stateful Fuzzer (250 steps, seed 42)** | **FAIL (`6 / 6` invariants broken)** | **PASS (`0 / 6` failures)** |
| **Attestation SHA-256 Digest** | `sha256:7f8895457409...281f00` | `sha256:523a0abe3041...75f9282` |

---

## 1-Command Quickstart

```bash
# Build & run all Go unit tests, E2E checks, and live CLI scans
go test -count=1 ./... && \
  go build -o ./bin/crosscheck ./cmd/crosscheck && \
  ./bin/crosscheck scan examples/vulnerable_vault || true && \
  ./bin/crosscheck scan -strict examples/hardened_vault && \
  ./bin/crosscheck fuzz -seed 42 -iters 250 examples/hardened_vault && \
  ./bin/crosscheck onyx-query gno.land/r/g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4/crosscheck
```

### Run GnoVM Realm Tests & Static Explorer Locally

```bash
# Run GnoVM tests (requires gno binary on PATH)
(cd realm/crosscheck && gno test -v .)
(cd examples/hardened_vault && gno test -v .)
(cd examples/vulnerable_vault && gno test -v .)

# Serve the static explorer locally
python3 -m http.server 8080 --directory docs
```

### Configuration

Copy `.env.example` to `.env` before running custom `gnokey` deployments:

```bash
cp .env.example .env
```

Never commit `.env`, private keys, mnemonics, or compiled binaries.

---

## Repository Layout

- `cmd/crosscheck/` — CLI entrypoint (`scan`, `fuzz`, `badge`, `onyx-query`, `rules`)
- `pkg/gnoast/` — Line-preserving Gno Interrealm Phase-3 (`cur realm`, `cross(cur)`) AST preprocessor
- `pkg/analyzer/` — 8 Phase-3 security detectors (`GNO-01..GNO-08`), call-graph builder, SARIF 2.1.0 & SVG badge generator
- `pkg/fuzzer/` — Deterministic PRNG Phase-3 attack-model simulator (seeded by static AST posture) + real GnoVM `gno test` property harness (`-gno-bin`)
- `pkg/onyx/` — Zero-dependency Tendermint2 JSON-RPC client (`vm/qrender`, `vm/qpaths`, `/status`)
- `realm/crosscheck/` — On-chain Gno.land attestation registry, community challenge protocol & SVG badge emitter
- `examples/vulnerable_vault/` & `examples/hardened_vault/` — Before/after benchmark realms
- `docs/` — Static GitHub Pages interactive explorer (`index.html`, `app.js`, `styles.css`, `demo-data.json`)
- `tests/` & `scripts/` — Portable E2E verification suite (auto-builds CLI via `go build`) and reproducible `demo-data.json` generator

> **Fuzzer Transparency Note:** `crosscheck fuzz` runs a deterministic Go-native Phase-3 attack-model simulator seeded by the realm's static AST findings (producing reproducible counterexample traces for `GNO-01..GNO-08` without requiring a local GnoVM binary). Pass `-gno-bin $(which gno)` (or run `gno test -v .` directly inside `realm/crosscheck` and `examples/*`) to execute real GnoVM property and unit tests.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 AlphaRail Studio.
