/**
 * Swap SOL from your Falcon Vector wallet on Raydium CPMM, signed by Falcon-512 through Vector.
 *
 *   bun run swap                 # 0.01 SOL on the recommended pool
 *   bun run swap 0.02 <pool>     # amount in SOL, any CPMM pool with a wSOL side
 *
 * The pool wiring is done (src/pool.ts): this script reads the pool, derives the wallet's token
 * accounts and quotes the swap. Building and sending the Vector transaction is yours: the TODO below.
 * Paste the printed signature into the challenge page.
 */
import { address } from '@solana/kit';
import { createRetryingRpc, vectorRefFor, sendVectorTransaction, getSystemTransferInstruction } from '@quantum-ready/vector-kit';
import { RECOMMENDED_POOLS, WSOL_MINT, fetchCpmmPool, findAta, quoteMinimumOut, createAtaIdempotent, syncNative, closeAccount, getSwapBaseInputInstruction } from './pool';
import { FALCON_KEYPAIR, RPC_URL, SOL, VECTOR_PROGRAM_ID, loadFalconKey, loadKeypair } from './env';

const sol = Number(process.argv[2] ?? '0.01');
const amountIn = BigInt(Math.round(sol * Number(SOL)));
const poolAddress = address(process.argv[3] ?? process.env.POOL ?? RECOMMENDED_POOLS.qagrv);

const rpc = createRetryingRpc(RPC_URL);
const builder = await loadKeypair();
const key = await loadFalconKey(FALCON_KEYPAIR);
if (!key) throw new Error(`No Falcon key at ${FALCON_KEYPAIR}. Run bun run wallet first.`);
const ref = await vectorRefFor(key, VECTOR_PROGRAM_ID);
const wallet = ref.system; // the system PDA: owns the token accounts and is the swap's user

// ── The pool (done for you) ──────────────────────────────────────────
const pool = await fetchCpmmPool(rpc, poolAddress);
if (pool.mint0 !== WSOL_MINT && pool.mint1 !== WSOL_MINT) throw new Error(`Pool ${pool.address} has no wSOL side`);
const outputMint = pool.mint0 === WSOL_MINT ? pool.mint1 : pool.mint0;
const outputProgram = pool.mint0 === WSOL_MINT ? pool.tokenProgram1 : pool.tokenProgram0;
const wsolAccount = await findAta(wallet, WSOL_MINT);
const outputAccount = await findAta(wallet, outputMint, outputProgram);
const { expectedOut, minimumOut } = await quoteMinimumOut(rpc, pool, WSOL_MINT, amountIn);

console.log(`Pool:            ${pool.address}  (${pool.mint0} / ${pool.mint1})`);
console.log(`Wallet:          ${wallet}  balance ${(await rpc.getBalance(wallet).send()).value} lamports`);
console.log(`wSOL account:    ${wsolAccount}`);
console.log(`Output account:  ${outputAccount}  (mint ${outputMint})`);
console.log(`Selling ${amountIn} lamports, expecting about ${expectedOut} base units, accepting no less than ${minimumOut}.`);

// ── TODO: the Vector transaction ─────────────────────────────────────
// Land one v1 transaction, paid by `builder`, in which the wallet sells `amountIn` lamports of SOL for
// `outputMint` on this pool. What it must contain, and why:
//
// - The wallet's two token accounts (wSOL, and `outputMint`) must exist before the swap. Creating an
//   associated token account needs a funder's signature, not the owner's, so this can sit at the top
//   level, outside anything the wallet signs. The output account lives on the output mint's token
//   program (`outputProgram`).
// - The pool trades wrapped SOL, not lamports: the wallet's SOL has to become a wSOL balance in its
//   wSOL account before the swap, and should be SOL again after it (an unwrapped wSOL account left
//   open holds the rent and the leftovers).
// - The swap's user (the signer that owns the input account) must be the wallet, the system PDA. Your
//   builder key swapping, with the wallet merely listed as an account, does not pass.
// - The wallet has no private key. Everything it signs must run inside one Vector Passthrough that
//   signs as the system PDA, after a Verify (your Falcon-512 signature, checked by the verifier
//   program) and Vector's Advance. The signature covers every other instruction of the transaction,
//   so build all of them before the key signs.
//
// src/pool.ts builds the CPMM swap and the token instructions; '@quantum-ready/vector-kit' has the
// System transfer, the Vector instructions and a v1 sender. Print the signature.
const pre = [
  createAtaIdempotent(builder, wsolAccount, wallet, WSOL_MINT),
  createAtaIdempotent(builder, outputAccount, wallet, outputMint, outputProgram),
];
const inner = [
  getSystemTransferInstruction(wallet, wsolAccount, amountIn),
  syncNative(wsolAccount),
  getSwapBaseInputInstruction({
    pool,
    owner: wallet,
    inputMint: WSOL_MINT,
    inputAccount: wsolAccount,
    outputAccount,
    amountIn,
    minimumAmountOut: minimumOut,
  }),
  closeAccount(wsolAccount, wallet, wallet),
];
const { signature, sizeBytes } = await sendVectorTransaction({
  rpc,
  payer: builder,
  signers: [{ key, ref }],
  instructions: inner,
  pre,
  programId: VECTOR_PROGRAM_ID,
});
console.log(`Swap landed: ${signature}`);
console.log(`Transaction size: ${sizeBytes} bytes`);
process.exit(0);
