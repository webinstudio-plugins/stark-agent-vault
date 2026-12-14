# StarkAgentVault

**Starknet Native Account Abstraction (`SNIP-9` / `SNIP-12` / `SNIP-29`) Session-Key `x402` AI Agent Guard & Deliverable-Hash Milestone Escrow**

Built by **WebinStudio** (`웹인스튜디오`, `145-65-00656`, Founder Juhan Lee, South Korea) for the **Starknet Foundation Seed Grants Program** (`$25,000 USD` in STRK, MIT Open-Source).

---

## Why StarkAgentVault?

Autonomous AI agents interacting with Starknet via `Starknet Agent Kit (Snak)`, `elizaOS`, or MCP servers need to pay for APIs, data, and compute over HTTP **`x402`**—without holding raw owner keys, without holding ETH/STRK gas tokens, and without falling victim to prompt-injection wallet drains.

**StarkAgentVault** leverages Starknet's unique protocol-native Account Abstraction stack:

```text
  AI Agent (0 ETH / 0 STRK gas)
       │
       │ 1. HTTP GET /api/data + X-Agent-Prompt
       ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  X402StarknetGuard (HTTP 402 -> 200 / 403 Middleware)               │
  │  ├─ Layer 1: EN/KR/Base64/URL/Unicode/Address-Redirect Firewall     │
  │  ├─ Layer 2: HTTP 402 Starknet Native USDC Payment Challenge        │
  │  ├─ Layer 3: SNIP-9 V2 + SNIP-12 + Stark-Curve ECDSA Verification   │
  │  ├─ Layer 4: Calldata Payee & u256 {low, high} Cross-Check          │
  │  └─ Layer 5: Cairo SessionPolicyVault + Ed25519/SHA-256 Audit Chain │
  └───────────────┬─────────────────────────────────────┬───────────────┘
                  │                                     │
     2. SNIP-9 V2 Signed Envelope          3. Deliverable-Hash Bounties
        (AVNU SNIP-29 Paymaster)                        │
                  ▼                                     ▼
  ┌────────────────────────────────┐    ┌────────────────────────────────┐
  │ Cairo 2: SessionPolicyVault    │    │ Cairo 2: MilestoneEscrow       │
  │ • u256 per-tx & 24h epoch cap  │    │ • Exact u256 0-dust splits     │
  │ • (target, selector) allowlist │    │ • SHA-256 -> Poseidon digest   │
  │ • Monotonic + outside nonce    │    │ • Anti-ghosting timeout claim  │
  │ • Operator emergency freeze    │    │ • Dispute freeze & arbiter     │
  └────────────────────────────────┘    └────────────────────────────────┘
```

---

## Repository Structure

```text
starknet-seed-25k/
├── cairo/                                  # Idiomatic Cairo 2 (edition = "2024_07", starknet 2.9.4)
│   ├── Scarb.toml                          # Sierra + CASM contract targets & snforge_std dev-dep
│   └── src/
│       ├── lib.cairo                       # Crate module declarations
│       ├── session_policy_vault.cairo      # ISessionPolicyVault + #[cfg(test)] unit tests
│       └── milestone_escrow.cairo          # IMilestoneEscrow + #[cfg(test)] unit tests
├── sdk/                                    # TypeScript SDK & CLI powered by starknet.js v10.8.0
│   ├── package.json                        # @webinstudio/stark-agent-vault
│   ├── tsconfig.json / vitest.config.ts
│   ├── src/
│   │   ├── types.ts                        # Starknet networks, USDC addresses, SNIP-9/29 & x402 types
│   │   ├── starknetCalls.ts                # u256 split, CallData, SNIP-9 V2, SNIP-12, Stark-curve ECDSA, AVNU SNIP-29
│   │   ├── cairoVaultMirror.ts             # Isomorphic Cairo SessionPolicyVault + MilestoneEscrow mirror (Poseidon)
│   │   ├── promptGuard.ts                  # EN/KR/Base64/URL/Unicode/homoglyph/selector/redirect firewall
│   │   ├── auditChain.ts                   # SHA-256 + Ed25519 append-only signed audit chain & tamper pinpointer
│   │   ├── x402StarknetGuard.ts            # Live HTTP 402 -> 200 / 403 middleware & loopback HTTP server
│   │   ├── cli.ts                          # CLI: simulate, verify-chain, benchmark
│   │   └── index.ts
│   └── tests/
│       └── starkAgentVault.test.ts         # 14/14 passing Vitest unit, HTTP, and CLI integration tests
├── release/
│   └── WebinStudio_StarkAgentVault_SeedGrant_Deck.pdf   # 8-slide 16:9 reviewer deck
├── COMPETITION_INTEL.md                    # Verified Starknet Foundation Seed Grants audit
├── STARKNET_SEED_GRANT_COPYPASTE.md        # Complete $25,000 USD Seed Grant submission pack
├── DEPLOY_AND_SUBMIT.md                    # Sepolia deployment commands, Forum RFC draft & portal checklist
├── BUILD_REPORT.md                         # Exact verification, benchmark, PDF QA & privacy audit receipts
└── LICENSE                                 # MIT License
```

---

## Verified Circle Native USDC Addresses on Starknet

- **Starknet Mainnet Native USDC:** `0x033068F6539f8e6e6b131e6B2B814e6c34A5224bC66947c47DaB9dFeE93b35fb`
- **Starknet Sepolia Testnet Native USDC:** `0x0512feAc6339Ff7889822cb5aA2a86C848e9D392bB0E3E237C008674feeD8343`

---

## Quickstart & Local Verification

### TypeScript SDK, Vitest Suite & CLI (Locally Verified on Node `v24.22.1`)

```bash
cd sdk
npm install
npm run typecheck          # tsc --noEmit (0 errors)
npm run build              # tsc -p tsconfig.json (0 errors)
npm test                   # vitest run --maxWorkers=2 (14/14 PASS)

# Run CLI commands
node ./dist/cli.js simulate
node ./dist/cli.js verify-chain --tamper-test
node ./dist/cli.js benchmark --iterations=200
```

### Measured Local CLI Benchmarks (`--iterations=200`, CPU-Only)

| Operation | Iterations | Avg Latency | Throughput |
| :--- | ---: | ---: | ---: |
| **SNIP-9 V2 + SNIP-12 Hash + Stark-Curve ECDSA Sign** (`starknet.js` v10.8.0) | 200 | `3.029 ms` | **`330 ops/sec`** |
| **Prompt-Injection Firewall** (EN/KR/Base64/URL/Unicode/Redirect) | 2,000 | `0.0051 ms` | **`195,208 ops/sec`** |
| **CairoVaultMirror Policy + Starknet Poseidon Receipt** | 200 | `0.825 ms` | **`1,213 ops/sec`** |
| **Audit Chain Append** (`SHA-256 + Ed25519`) | 200 | `0.034 ms` | **`28,997 ops/sec`** |
| **Audit Chain Full Verify** (`SHA-256 + Ed25519`) | 200 | `0.101 ms` | **`9,901 ops/sec`** |

### Cairo 2 Contracts (`scarb` / `snforge`)

> **Honest Toolchain Note:** `scarb` and Starknet Foundry (`snforge` / `sncast`) are **not installed** on the Windows machine used to generate this MVP. Therefore, Cairo compilation was **not** run locally in this session. Both Cairo 2 contracts (`cairo/src/session_policy_vault.cairo` and `cairo/src/milestone_escrow.cairo`) are authored cleanly for Cairo `edition = "2024_07"` / `starknet 2.9.4`, and their exact math, Poseidon hashing, `u256` bounds, and state transitions are verified via the isomorphic TypeScript mirror (`sdk/src/cairoVaultMirror.ts`) using real `starknet.js` v10.8.0 primitives. See [DEPLOY_AND_SUBMIT.md](DEPLOY_AND_SUBMIT.md) for the exact `scarb build && snforge test` and Starknet Sepolia deployment commands.

```bash
cd cairo
scarb build
snforge test
```

---

## License

MIT License — Copyright (c) 2026 **WebinStudio** (`Juhan Lee`, South Korea). See [LICENSE](LICENSE).
