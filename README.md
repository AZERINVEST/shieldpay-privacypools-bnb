# ShieldPay v1.3 — Private DAO & AI-Agent Payroll on BNB Chain

> **BNB Chain Privacy Hackathon — Privacy Pools v2 Track (`$2,500`, powered by 0xbow)**  
> Compliant shielded payroll & contributor payouts on BNB Smart Chain using the official `@0xbow/privacy-pools-v2-sdk@1.1.0`.

## Problem
On-chain DAOs, startups, and autonomous AI-agent treasuries on BNB Chain face a direct privacy leak when paying contributors: every payout publicly links the treasury wallet to each recipient's personal address, salary, and payout cadence on BscScan. Meanwhile, naive mixers break institutional compliance.

## Solution
**ShieldPay** integrates official **0xbow Privacy Pools v2** primitives to deliver private, ASP-compliant batch payroll on BNB Chain:

1. **Shielded Treasury Deposit (`NoteComputationService` + `CryptoService` + `MerkleService`):**
   - Uses official Privacy Pools v2 `NoteComputationService` formulas (`computeNoteAddressHash`, `computePrecommitment`, `computeLabel` with CSPRNG `depositSecret`, `computeFullCommitment`).
   - Encrypts ASP compliance metadata using **X25519 ECDH + XChaCha20-Poly1305 AEAD** (0xbow `encodeASPCipherText` wire format) against 0xbow's live ASP public key (`https://api-v2.0xbow.io/public-key`).
   - Encodes RLP v2 encrypted `NoteData` via `NoteComputationService.generateNoteData()` (separate ephemeral keypair) and verifies LeanIMT Merkle inclusion proofs (`verifyMerkleProof() === true`).
   - Enforces the live on-chain native BNB `minAmount` (`0.02 BNB`) queried from BSC Mainnet `Entrypoint`.
2. **ASP Association Set Compliance & Self-Custodial Ragequit:**
   - Approved treasury labels are proven against a LeanIMT Association Set root.
   - Deposits marked via the simulated flagged-source toggle are excluded from shielded withdrawals (`NoApprovedShieldedFunds`), while self-custodial **Ragequit** simulation marks funds returned to the original depositor without relayer permission (and without touching pending clean notes).
3. **Batch ERC-5564 Stealth Payroll (`@0xbow/privacy-pools-v2-sdk/stealth` + `/batch-fee`):**
   - Enforces `MAX_BATCH = 10` and computes anti-cherry-pick per-item relay fees via `computeBatchFees()` honoring the live `Entrypoint` `maxRelayFee`.
   - Generates CSPRNG secp256k1 ephemeral keypairs (`generateEphemeralKeyPair(SCHEME_CANONICAL)`), derives one-time stealth addresses (`deriveStealthAddress`), and encodes real ERC-5564 `announce()` calldata targeting `0x55649e01b5df198d18d95b5cc5051630cfd45564`.
4. **Recipient View-Tag Scanning & Key Recovery:**
   - Recipients scan ERC-5564 announcements (`scanAnnouncement`) with a 1-byte view-tag fast filter and verify exclusive stealth ownership (`deriveStealthPrivateKey` → exact address match, zero private keys exposed in API responses).

## Verified Live BSC Mainnet (Chain ID 56) Contracts
- **Queried live via RPC on `/proof`:**
  - **Entrypoint:** `0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3`
  - **PoolVault:** `0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed`
  - **ASPRegistry:** `0x259C0BEa1d783c202509BD3b2688d23b8AEf58B0`
- **Verified static companion deployment references:**
  - **AccessRouter:** `0x40a6bC296D87f71Ab31Ca3Bfb50513441fBD5160`
  - **PrivacyPoolRelay:** `0x01a8Fa4dbb60187aD8d3c3d08E7Fb8C14198A461`
  - **RelaySwaps:** `0xd0395c08DD8eA7671a7A65bDca8E473e8E8260a8`
  - **ERC-5564 Canonical Announcer:** `0x55649e01b5df198d18d95b5cc5051630cfd45564`

## Honest Disclosure (Real vs. Simulated)
- **Live on-chain & real SDK cryptography:** BSC Mainnet `ASPRegistry` root/CID reads, `Entrypoint` native BNB config reads (`minAmount`, `maxRelayFee`, `vettingFeeBPS`), live 0xbow ASP X25519 public key fetch, `NoteComputationService` BN254 Poseidon hashing, full-schema XChaCha20-Poly1305 AEAD ASP encryption (compatible with `decodeASPCipherText`), RLP v2 `NoteData`, LeanIMT Merkle verification, secp256k1 ERC-5564 stealth derivation/scanning/recovery, and `computeBatchFees()`.
- **Simulated in zero-gas `#DEMO`:** The interactive web studio is a zero-gas sandbox — no mainnet BNB transactions are broadcast and no funds move on-chain. Shielded payroll withdrawals, ASP approval, and Ragequit are simulated in session state (no on-chain `relay()`, `ragequit()`, Groth16 SNARK proof, or nullifier spend). `depositCall.data` carries zeroed placeholder Groth16 proof structs (`groth16ProofPlaceholder: true`) for ABI inspection only. Demo recipient keys live ephemerally in isolated session memory solely to verify `scanAnnouncement()` and `deriveStealthPrivateKey()`.

## Quickstart & Tests
```bash
npm install
npm test
npm start
```
Open `http://localhost:3000` (`#DEMO`) or `http://localhost:3000/proof` (live BSC Mainnet verification).
