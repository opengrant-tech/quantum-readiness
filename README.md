# Solana Quantum Readiness Challenges — 10/10

![challenges](https://img.shields.io/badge/challenges-10%2F10-d81f2a)
![cluster](https://img.shields.io/badge/cluster-devnet-3b82f6)
![player](https://img.shields.io/badge/player-opengrant-111111)

All ten [Solana Quantum Readiness Challenges](https://solana.com/quantum/readiness-challenges)
passed on devnet with one builder key (a keypair, no account), 2026-12-22, 18:45:48 → 19:05:23 UTC
(19 min 35 s end to end, including deploys).

- Player: **opengrant**
- Builder key: `7ah38Sgu6SGryxhk48webdNvStbMTAwQzrSQbx2CZYit`
- Profile: <https://solana.com/quantum/readiness-challenges/u/7ah38Sgu6SGryxhk48webdNvStbMTAwQzrSQbx2CZYit>
- Boards: <https://solana.com/quantum/readiness-challenges/boards>

> Devnet only. Vector, the post-quantum verifier crates and the starter code are unaudited.
> This repo is a record of solved challenges (spoilers) — do not reuse any of it on mainnet.

## Results

| # | Challenge | What was built | Score | Board |
|---|-----------|----------------|------:|------:|
| 1 | Harvest Now, Decrypt Later | first v1 (SIMD-0385) tx: memo `quantum-ready:join:opengrant` | — | — |
| 2 | First Vector | Falcon-512 wallet on Vector + first transfer | 177,754 CU | #4 |
| 3 | One-Time Vault | vault program opened by a Winternitz OTS | 35,400 CU | #4 |
| 4 | Falcon Gate | Falcon-512 signed-intent verifier program | 173,245 CU | #2 |
| 5 | The Heavy Key | ML-DSA-44 verifier + 20,544-byte prepared key | **263,617 CU** | **#1** |
| 6 | Quantum Swap | Raydium AMM v4 swap from an XMSS Vector wallet on our own 3-decimal pool (salt grinded, 13 fifteens) | 56,641 CU | #3 |
| 7 | Airlock | 2-of-2 Squads v4 multisig: Falcon-512 + XMSS Vector wallets | 2,669 B | #2 |
| 8 | Crypto Agility | XMSS → ML-DSA-44 migration on the live multisig | 1,158,216 CU | #2 |
| 9 | SPHINCS+ the Hard Way | SLH-DSA-SHA2-128s verifier from FIPS 205 | 373,277 CU | #2 |
| 10 | Q-Day Audit | every authority behind a post-quantum key | — | — |

Board ranks are as of the submission (2026-12-22 UTC). Machine-readable: [`results.json`](results.json).

The boards moved as more players submitted — current standing (2026-12-23): **#7** on 3 and 5, **#8** on 4, 7, 8 and 9,
**#9** on 6, **#13** on 2. The README keeps the submission-time numbers; `results.json` carries both.

Deployed programs (all devnet):

| Challenge | Program id |
|-----------|------------|
| 3 — One-Time Vault | `89bKmJrJ4zXysLcP8dYSb23sUmAAyehr7miL1wmj7pvA` |
| 4 — Falcon Gate | `5Db3aAmNcXpqQio9XvssJs5aBdufwNMiZBffJY2ufAZt` |
| 5 — The Heavy Key | `2e63CUrx5Dreqhr8t3m98cALFSw3LMGxmPbxGCPmTW4h` |
| 9 — SPHINCS+ the Hard Way | `CYoJpeLT2VTc7jBnRYWyQ14q8hZgM82HpM79v5vRLT2c` |

Programs are upgradeable; the two scheme verifiers (5, 9) keep their authority, and Challenge 10
moved the One-Time Vault's upgrade authority to the Challenge 2 PQ wallet.

## What each solution does

`solutions/` holds the files that were changed from the starters (everything else — setup scripts,
keygen, tx helpers — is the starter code from the challenge pages).

### 02 — First Vector
`solutions/02-first-vector/first-vector.ts`
- `createVectorWallet({ rpc, payer, key, fundLamports, programId })` — the Vector `Initialize`
  instruction creates the Vector account (PDA `["vector", sha256(verifier ‖ prepared key)]`) and a
  System transfer funds its system PDA, the wallet.
- `sendVectorTransaction({ rpc, payer, signers: [{ key, ref }], instructions: [getSystemTransferInstruction(ref.system, target, lamports)], programId })`
  — one v1 transaction: `Verify` (Falcon-512 verifier, ~170k CU), `Advance` (Vector), `Passthrough`
  (Vector signs as the system PDA). Score is the whole transaction's CU.

### 03 — One-Time Vault
`solutions/03-one-time-vault/lib.rs` → `spend()`
- `d[0] != STATE_OPEN` → `AlreadySpent`
- message: `hashv(&[MESSAGE_PREFIX, vault.address().as_ref(), recipient.address().as_ref()])`
- `VerifyingKey::ref_from_bytes(pk)?.verify(&digest, Signature::ref_from_bytes(args)?)` — 35,400 CU
- `vault.set_lamports(vault.lamports() - amount); recipient.set_lamports(recipient.lamports() + amount);`
- burn: `borrow_unchecked_mut()[0] = STATE_SPENT` (the account stays — a closed vault could be re-opened)

### 04 — Falcon Gate
`solutions/04-falcon-gate/lib.rs` → `transfer()`
- nonce at `d[0..8]` (u64 LE); digest = `sha256("quantum-ready:gate:" ‖ gate ‖ recipient ‖ amount_le ‖ nonce_le)`
- prepared key is at `d[16..1040]`: `Falcon512PreparedPubkey::<false>::try_from_slice(..)?`
- `Falcon512Signature::from_ref(sig).verify_with_prepared(digest.as_ref(), prepared)`; false → `BadSignature`
- nonce += 1, then move lamports with checked maths — 173,245 CU

### 05 — The Heavy Key (board #1)
`solutions/05-the-heavy-key/lib.rs` → `verify()`
- owner == program, data_len == 21,864, state byte == READY
- `Prepared::ref_from_bytes(&data[1320..])` (the 20,544-byte prepared key: 4 rows × 5,120 B + 64 B tr)
- `Signature::ref_from_bytes(sig)` → `.verify(message, sig)` — **263,617 CU**
- The trap is doing it with the compact key: `VerifyingKey::decode` alone is > 1.4M CU in SBF
  (measured in [opengrant-tech/pq-verify-sbf](https://github.com/opengrant-tech/pq-verify-sbf)) and
  its stack frame is ~60 KB against the 4,096-byte SBF limit. Prepare the key once on chain, then
  every verify fits a normal transaction.

### 06 — Quantum Swap
`solutions/06-quantum-swap/swap.ts`
- `pre` (builder-paid, top level): two ATA `CreateIdempotent` (wSOL + output mint), so the wallet's
  token accounts exist before the wallet signs.
- `instructions` (inside the Passthrough): `System transfer` wallet → wSOL ATA, `SyncNative`,
  `swap_base_input` (Raydium CPMM, owner = the wallet PDA), `CloseAccount` (wSOL → wallet).
- **Gotcha:** fund the wallet in a *separate, earlier* transaction. If the same tx tops the wallet up
  (builder → wallet) the judge sees the SOL leg go **up**, and fails one of its nine checks.

### 07 — Airlock
`solutions/07-airlock/squads.ts` (`v4ProposeApproveExecute`), `solutions/07-airlock/airlock.ts` (`buildAirlockTransfer`)
- One v1 transaction: `Verify` × 2 (one per scheme), one `Advance` listing both signers, one
  `Passthrough` (signs as both system PDAs) wrapping:
  `vaultTransactionCreate` → `proposalCreate` → `proposalApprove` × 2 → `vaultTransactionExecute`.
- `buildAirlockTransfer` resolves each key to its `VectorRef`, builds the Squads instructions with the
  wallets as members and calls `buildVectorInstructions({ ..., asSystem: true })` (it checks the
  4,096-byte limit before any key signs, so no XMSS leaf is wasted).
- 2,669 bytes.

### 08 — Crypto Agility
`solutions/08-crypto-agility/agility.ts` → `buildMigration()`
- `migrationTarget(member.ref, newKey)` keeps the address, swaps the verifier.
- `buildVectorInstructions({ signers: [{ key: oldKey, ref, asSystem: false }], instructions: [migrate], post: later, ... })`
  — `Verify` (old key) → `Advance` → `Passthrough{Migrate}` → `Initialize` × 2 (ML-DSA-44 only).
- XMSS → ML-DSA-44: migration 2,823 B / 1,158,216 CU; the proof after is 4,007 bytes of the 4,096 limit
  (Falcon-512 + ML-DSA-44 on Squads v4).

### 09 — SPHINCS+ the Hard Way
`solutions/09-sphincs-the-hard-way/slh.rs` — a full SLH-DSA-SHA2-128s verifier (FIPS 205) in 7 functions:
- `thash`: `Trunc_16(SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ input))`, one `sol_sha256` syscall (`hashv`)
- `h_msg`: `MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ 0x00 ‖ 0x00 ‖ M), 30)`;
  with a 30-byte output MGF1 is one block: `SHA-256(R ‖ PK.seed ‖ D ‖ 0x00000000)` — the seed is the
  concatenation, not a hash of it
- `split_digest`: 21 bytes md, 54-bit tree (`digest[21..28]`), 9-bit leaf (`digest[28..30]`)
- `fors_pk_from_sig`: 14 trees, 12-bit indices (`base_2b`), leaf = `F(sk)` at `(i << 12) | idx`, 12 levels
  up the auth path, then `T_14` over the 14 roots (`FORS_ROOTS`, key pair re-set after `setTypeAndClear`)
- `wots_digits`: 32 nibbles + 3-nibble checksum (`csum >> 8`, `>> 4`, `& 0xf`)
- `xmss_root_from_sig`: 35 chains hashed from `digits[i]` to step 14, `T_35`, then 9 tree levels
- `verify`: 7 layers, after each layer `leaf = tree & 0x1ff`, `tree >>= 9`; top root == `PK.root`
- ~2,100 SHA-256 calls; on-chain verify **373,277 CU**. `cargo test` (in the starter) has one
  known-answer test per stage.

### 10 — Q-Day Audit
`solutions/10-q-day/qday.ts`
- `handOverMint`: `setAuthorityInstruction` for mint (and freeze) authority, one transaction
- `mintThroughAuthority`: `mintToCheckedInstruction` with `authority = wallet`, sent through Vector
  (`sendVectorTransaction`) for the wallet authority, or wrapped in Squads instructions for the vault
- `setProgramUpgradeAuthority`: loader `SetAuthority` (`setUpgradeAuthorityInstruction`)

The proof: mint `C5W6nQUZNxsXmdkdLFkYz2VTf5JPi6EU88a59N69JhQ2` — mint + freeze authority = the
Challenge 2 Vector wallet `8rb52jnxwpfb1nneR2DvQvmmR2aWhqExRQZSWzAsmqmb`, supply 1 (minted through it),
and the Challenge 3 program's upgrade authority handed to the same PQ wallet.

## Layout

```
solutions/
  02-first-vector/first-vector.ts
  03-one-time-vault/lib.rs
  04-falcon-gate/lib.rs
  05-the-heavy-key/lib.rs
  06-quantum-swap/swap.ts
  07-airlock/{squads.ts, airlock.ts}
  08-crypto-agility/agility.ts
  09-sphincs-the-hard-way/slh.rs
  10-q-day/qday.ts
results.json
```

Only the changed files are kept: drop them over the corresponding challenge starter (the starters
are downloadable from each challenge page) and run it.

## Pitfalls worth remembering

- **v1 transactions**: `computeUnitLimit` and `loadedAccountsDataSizeLimit` live in the message
  header; unset means zero (the transaction gets 0 CU / can load no account data).
- **Judge checks are literal**: challenge 6 fails if the wallet's lamports rise instead of fall in the
  swap transaction — a builder→wallet top-up in the same transaction breaks it.
- Challenge 9 values are valid 30 minutes and must be issued after the program deployment; after a
  redeploy run `bun run reissue`.
- `solana program deploy` needs the rent twice for a moment (program + buffer), so keep ~2× rent free.
- XMSS is stateful — never copy `xmss-key.json` and sign from two machines.
