/**
 * Challenge 2: the two transactions. Fill in the two TODOs.
 *
 *   1. createFalconWallet: Vector `Initialize` (the Falcon-512 verifier program, and your key in the
 *      1,024-byte form that verifier stores) creates the Vector account, and a System transfer from
 *      your builder key funds its system PDA: the wallet.
 *   2. sendFirstTransfer: one v1 transaction of three instructions. `Verify` (the Falcon-512 verifier
 *      program: your signature), `Advance` (Vector: accepts it for this whole transaction and moves
 *      the account's nonce), `Passthrough` (Vector: runs a System transfer with the system PDA as signer).
 *
 * Your builder key (Ed25519) pays the fees of both: there is no post-quantum fee payer on Solana yet.
 *
 * Everything you need is in the vendored kit, `@quantum-ready/vector-kit` (see vendor/vector-kit/README.md
 * and src/vector.ts there). Useful: createVectorWallet, sendVectorTransaction,
 * getSystemTransferInstruction, vectorRefFor, fetchVector.
 */
import { type Address, type KeyPairSigner, type Signature } from '@solana/kit';
import {
  createRetryingRpc, fetchVector, type VectorRef,
  createVectorWallet, sendVectorTransaction, getSystemTransferInstruction,
} from '@quantum-ready/vector-kit';
import { falconRef, type FalconKey } from './falcon';

export interface WalletOpts {
  rpcUrl: string;
  /** Your builder key: pays the fees and the account's rent. */
  payer: KeyPairSigner;
  key: FalconKey;
  programId: Address;
  /** Lamports to move from the builder key into the wallet (the system PDA). */
  fundLamports: bigint;
}

/**
 * Create the Falcon Vector account and fund its wallet, in one v1 transaction.
 * Returns the addresses and the signature.
 */
export async function createFalconWallet(opts: WalletOpts): Promise<{ ref: VectorRef; signature: Signature; created: boolean }> {
  const rpc = createRetryingRpc(opts.rpcUrl);
  const ref = await falconRef(opts.key, opts.programId);
  const existing = await fetchVector(rpc, ref.vector, { programIds: [opts.programId] });
  if (existing) throw new Error(`${ref.vector} already exists (verifier ${existing.verifier}). Fund ${ref.system} with any transfer if it needs more SOL.`);

  // TODO 1: create the Vector account for opts.key and fund ref.system with opts.fundLamports, paid
  // by opts.payer, on opts.programId. One kit call does both; return { ref, signature, created: true }.
  const created = await createVectorWallet({
    rpc,
    payer: opts.payer,
    key: opts.key,
    fundLamports: opts.fundLamports,
    programId: opts.programId,
  });
  return { ref, signature: created.signature, created: true };
}

export interface TransferOpts {
  rpcUrl: string;
  payer: KeyPairSigner;
  key: FalconKey;
  programId: Address;
  target: Address;
  lamports: bigint;
}

/**
 * Move `lamports` from the Falcon wallet (the system PDA) to `target`: Verify, Advance and Passthrough
 * in one v1 transaction, fee paid by the builder key. Returns the signature and the exact wire size in bytes.
 */
export async function sendFirstTransfer(opts: TransferOpts): Promise<{ signature: Signature; sizeBytes: number; ref: VectorRef }> {
  const rpc = createRetryingRpc(opts.rpcUrl);
  const ref = await falconRef(opts.key, opts.programId);

  // TODO 2: a System transfer whose `from` is the wallet (ref.system), not your builder key: nobody
  // can sign for a PDA, so Vector's Passthrough will, once the Falcon verifier has checked your
  // signature (Verify) and Vector has accepted it for this transaction (Advance). One kit call builds
  // Verify + Advance + Passthrough around it, signed by opts.key, paid by opts.payer, and sends it.
  // Return { signature, sizeBytes, ref }.
  const { signature, sizeBytes } = await sendVectorTransaction({
    rpc,
    payer: opts.payer,
    signers: [{ key: opts.key, ref }],
    instructions: [getSystemTransferInstruction(ref.system, opts.target, opts.lamports)],
    programId: opts.programId,
  });
  return { signature, sizeBytes, ref };
}
