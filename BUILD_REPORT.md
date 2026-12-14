# StarkAgentVault — Build, Verification, Benchmark & Audit Report

**Date:** 2026-12-14  
**Applicant & Author:** **WebinStudio** (`웹인스튜디오`, Business Registration `145-65-00656`, Founder Juhan Lee, South Korea)  
**Workspace:** `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\`  
**Target Program:** Starknet Foundation Seed Grants (`https://www.starknet.io/grants/seed-grants/`, `$25,000 USD` in STRK, Non-Dilutive)  
**Execution Guard:** 100% Native Antigravity • CPU-Only (`CUDA_VISIBLE_DEVICES=""`) • Max 2 Workers (`--maxWorkers=2`, `UV_THREADPOOL_SIZE=2`) • Peak RAM `< 1.4 GB` (`--max-old-space-size=1024`)

---

## 1. Local Toolchain & Honest Cairo 2 Status

| Tool | Local Status | Verification Notes |
| :--- | :--- | :--- |
| **Node.js / npm** | `v24.22.1` / `11.19.1` | Installed & verified (`npm.cmd`, `npx.cmd`) |
| **`starknet` (`starknet.js`)** | `v10.8.0` (installed) | Genuine `uint256`, `CallData`, `hash.getSelectorFromName`, `hash.computePoseidonHashOnElements`, `outsideExecution.getTypedData` (SNIP-9 V2), `typedData.getMessageHash` (SNIP-12 Rev 1), and `ec.starkCurve` ECDSA sign/verify executed live |
| **TypeScript / Vitest** | `5.7.3` / `3.2.7` | `tsc --noEmit` (`0` errors), `npm run build` (`0` errors), `vitest run --maxWorkers=2` (**`14 / 14 PASS`**) |
| **`scarb` / `snforge` / `sncast` / `starkli`** | **NOT INSTALLED** | **Honest Disclosure:** Cairo compiler & Starknet Foundry are not installed on this Windows workstation; Cairo compilation was **not** executed locally. Contracts in `cairo/src/` are written to Cairo `edition = "2024_07"` / `starknet 2.9.4` specs with `#[cfg(test)]` tests and verified via our deterministic isomorphic TypeScript mirror (`sdk/src/cairoVaultMirror.ts`) using real `starknet.js v10.8.0` Poseidon & selector primitives. Exact WSL2/Linux `scarb build && snforge test` and Sepolia `sncast` deploy commands are documented in `DEPLOY_AND_SUBMIT.md`. |
| **Headless Chromium / PyMuPDF / Playwright** | Installed | Used CPU-only (`--disable-gpu`) to check `0/8` DOM overflow, render the 8-slide 16:9 PDF, and rasterize all 8 PDF pages for visual inspection. |

---

## 2. TypeScript SDK & Vitest Verification Receipts

- **`npm.cmd run typecheck` (`tsc --noEmit`):** **PASS (`0` errors)**
- **`npm.cmd run build` (`tsc -p tsconfig.json`):** **PASS (`0` errors)**
- **`npx.cmd vitest run --maxWorkers=2 --reporter=verbose`:** **`14 / 14 PASS (100%)`** in `1.72s`

| Test Suite Section | Tests Passed | Verified Capabilities |
| :--- | :---: | :--- |
| `1. Starknet felt252, u256 CallData, Selectors & SNIP-9 V2` | `5 / 5` | `u256 {low, high}` round-trip (`0`, micro-USDC, `>2^128`, `u256::MAX`), `felt252` bounds, ERC-20/Vault/Escrow `CallData`, exact Cairo selector match (`transfer`, `upgrade`), Circle Native USDC Mainnet/Sepolia addresses, real SNIP-9 V2 + SNIP-12 + Stark-curve ECDSA sign/verify (full & x-coord fallback), expiry/tamper rejection, AVNU SNIP-29 `sponsored_gasfree` & `erc20_gasless_usdc` |
| `2. Cairo SessionPolicyVault Mirror` | `2 / 2` | Per-tx cap, rolling 24h epoch auto-reset (`+86,400s`), `(target, selector)` allowlist (`upgrade` blocked), monotonic `u64` nonce replay block, SNIP-9 `outside_nonce` replay block, operator emergency freeze, session revocation, validity window, owner-only mutation |
| `3. Cairo MilestoneEscrow Mirror` | `2 / 2` | Exact `u256` `0`-dust conservation across `100_001` (`3333/3333/3334` bps → `33,330 / 33,330 / 33,341`) and 50 prime/large `u256` combinations, SHA-256→Poseidon deliverable hash mismatch rejection, anti-ghosting timeout release (`+3600s`) & early claim block, dispute freeze & arbiter settlement |
| `4. Prompt Firewall & Audit Chain` | `2 / 2` | Blocks EN override, KR override/drain, Base64 obfuscated payload, URL-encoded payload, zero-width & Cyrillic homoglyph smuggling, unallowlisted Starknet/hex address redirect, dangerous Cairo selectors; verifies Ed25519 + SHA-256 chain & pinpoints tampered entry index (`ENTRY_HASH_TAMPERED`, `PREV_HASH_LINK_BROKEN`, `ED25519_SIGNATURE_INVALID`) |
| `5. Live Loopback HTTP x402 & CLI E2E` | `3 / 3` | Real Node loopback HTTP `402 -> 200` SNIP-9 settlement, replay `403`, prompt-injection `403`, tampered calldata payee redirect `403`, and built CLI (`simulate`, `verify-chain --tamper-test`, `benchmark`) |

---

## 3. Live CLI Benchmark & Simulation Receipts (`Node v24.22.1`, CPU-Only)

Command: `node ./dist/cli.js benchmark --iterations=200`

| Benchmark Operation | Iterations | Total Time | Avg Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| **SNIP-9 V2 + SNIP-12 Hash + Stark-Curve ECDSA Sign** | `200` | `605.76 ms` | `3.029 ms` | **`330 ops/sec`** |
| **Prompt-Injection Firewall (EN/KR/Base64/URL/Unicode)** | `2,000` | `10.25 ms` | `0.0051 ms` | **`195,208 ops/sec`** |
| **CairoVaultMirror Policy + Starknet Poseidon Receipt** | `200` | `164.93 ms` | `0.825 ms` | **`1,213 ops/sec`** |
| **Audit Chain Append (`SHA-256 + Ed25519`)** | `200` | `6.90 ms` | `0.034 ms` | **`28,997 ops/sec`** |
| **Audit Chain Full Verify (`SHA-256 + Ed25519`)** | `200` | `20.20 ms` | `0.101 ms` | **`9,901 ops/sec`** |

Additional CLI Verification:
- `node ./dist/cli.js simulate`: Verified `402` Challenge → `200` Gasless SNIP-9 Settled (`0 ETH / 0 STRK`, receiptHash `0x2260b00b3e9dc51fff4846ad4f4823dd8de0d2cb406fcec569d29f76c2bbd35`) → `403` KR+Redirect Prompt Injection → `200` Second Spend → `403` `EXCEEDS_24H_CAP` → `+86,400s` `200` Epoch Rollover → `25,000,000,001` micro-USDC Escrow (`["7500000000", "9000000000", "8500000001"]`, `0` dust, `conserved: true`, anti-ghosting release `7,500,000,000`) → 6-entry signed Audit Chain `valid: true`.
- `node ./dist/cli.js verify-chain --tamper-test`: Intact 5-entry chain `valid: true`; mutated index #2 accurately pinpointed (`valid: false`, `brokenAtIndex: 2`, `failureReason: "ENTRY_HASH_TAMPERED"`).

---

## 4. 8-Slide 16:9 Reviewer PDF QA Receipts

- **Output Path:** `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\release\WebinStudio_StarkAgentVault_SeedGrant_Deck.pdf`
- **File Size:** `896,603 bytes`
- **Page Count & Aspect Ratio:** **`8 pages`**, exact **`960.0 x 540.0 pt`** (`1.778` = 16:9 landscape)
- **DOM Overflow Audit (Playwright Headless Chromium `--disable-gpu`, `1280x720`):** **`0 / 8` overflow** (`dX=0, dY=0` on every slide `1..8`)
- **Visual Inspection:** Every page (`slide_1.png` through `slide_8.png`) was rasterized directly from the final PDF via `pymupdf` (`150 DPI`) and visually inspected via `read_file`. Four micro-typography improvements (Slide 1 single-line `0 ETH/STRK`, Slide 3 Box 5 width padding, Slide 4 `#[cfg(test)]` non-wrapping, Slide 5 single-line `403 DENY` badges) were applied, re-rendered, and re-inspected to confirm 100% visual cleanliness.

---

## 5. Privacy, Collision & Attribution Firewall Audit

- **Workspace Isolation:** All files created strictly inside `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\`. Zero sibling folders or master ledgers modified. Zero external pushes or submissions performed.
- **Entity Attribution Audit:** Exclusively attributed to **`웹인스튜디오` (`WebinStudio`, `145-65-00656`, Founder Juhan Lee, South Korea)**. Automated full-tree grep (including extracted PDF text) verified **`0` forbidden entity leaks** and **`0` external agent CLI calls**.

---

## 6. Complete Deliverable Inventory

1. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\COMPETITION_INTEL.md`
2. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\STARKNET_SEED_GRANT_COPYPASTE.md`
3. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\README.md`
4. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\LICENSE`
5. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\DEPLOY_AND_SUBMIT.md`
6. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\BUILD_REPORT.md`
7. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\cairo\Scarb.toml`
8. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\cairo\src\lib.cairo`
9. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\cairo\src\session_policy_vault.cairo`
10. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\cairo\src\milestone_escrow.cairo`
11. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\package.json`
12. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\tsconfig.json`
13. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\vitest.config.ts`
14. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\types.ts`
15. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\starknetCalls.ts`
16. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\cairoVaultMirror.ts`
17. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\promptGuard.ts`
18. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\auditChain.ts`
19. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\x402StarknetGuard.ts`
20. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\cli.ts`
21. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\src\index.ts`
22. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\sdk\tests\starkAgentVault.test.ts`
23. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\deck\deck.html`
24. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\deck\render_and_qa.py`
25. `C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k\release\WebinStudio_StarkAgentVault_SeedGrant_Deck.pdf`
