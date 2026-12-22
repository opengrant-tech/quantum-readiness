/**
 * Challenge 8 as a library: give a multisig member's Vector account a key of another scheme, without
 * touching the multisig.
 *
 *   [ Verify (the OLD key's signature, in the old scheme's verifier program),
 *     Advance,
 *     Passthrough (signs as the Vector account itself) { Migrate (new verifier, new key) },
 *     Initialize × 2   (only when the new key is ML-DSA-44: its verifier expands the key on chain) ]
 *
 * `Migrate` replaces the verifier and the key in the account. The account's address stays, so its
 * system PDA (the wallet the Squads multisig lists as a member) stays, and so does the vault.
 *
 * What to know before you send one:
 * - The OLD key signs, the NEW key does not. Nothing on chain checks that anyone can sign with the
 *   new key: prove it yourself first (`proveKeySigns` in keys.ts), or the account is lost.
 * - Afterwards the old key signs nothing for this account. The account's nonce is replaced too, so
 *   nothing the old key signed earlier can land.
 * - Migrate while the old scheme still holds: whoever can forge the old key can migrate the account
 *   to a key of their own.
 * - The program refuses a `Migrate` in the slot the account was created or last migrated in.
 * - The address is still the one the FIRST key derives. Keep it (state.ts `vectors`): the new key
 *   cannot find it again.
 */
import type { Address, GetSlotApi, Instruction, Rpc, Signature, TransactionSigner } from '@solana/kit';
import {
  VECTOR_PROGRAM_ID,
  buildVectorInstructions,
  estimateVectorTransactionSize,
  fetchVector,
  getInitializeInstructions,
  getMigrateInstructions,
  sendV1Transaction,
  vectorKeyIdentity,
  vectorRefAt,
  xmssNextKey,
  type V1Config,
  type VectorKey,
  type VectorRef,
} from '@quantum-ready/vector-kit';
import type { FullRpc } from './airlock.ts';

export type MigrationRpc = FullRpc & Rpc<GetSlotApi>;

export interface Migration {
  rpc: MigrationRpc;
  payer: TransactionSigner;
  /** The member as it is now: the key that still signs for the account, and the account. */
  member: { key: VectorKey; ref: VectorRef };
  /** The key the account holds afterwards. */
  newKey: VectorKey;
  vectorProgramId?: Address;
  config?: V1Config;
}

/**
 * The account of `current` as it will be under `newKey`: same Vector account and wallet, the new
 * scheme's verifier, and the key `Migrate` stores. For XMSS that is the 41-byte key followed by the
 * first leaf that may sign: the key's next unused leaf, so a leaf already spent (by the signing test)
 * is never accepted.
 */
export async function migrationTarget(current: VectorRef, newKey: VectorKey): Promise<VectorRef> {
  const identity = newKey.scheme === 'xmss' ? xmssNextKey(newKey.identity, newKey.signer.nextLeaf?.() ?? 0) : vectorKeyIdentity(newKey);
  return vectorRefAt(current.vector, newKey.scheme, identity, current.programId);
}

/** The instructions of a migration to `target`: the `Migrate` for the passthrough, and the `Initialize` calls after it. */
function migrationInstructions(target: VectorRef, payer: TransactionSigner | Address): { migrate: Instruction; later: Instruction[] } {
  const [migrate, ...later] = getMigrateInstructions(target, payer);
  return { migrate: migrate!, later };
}

/**
 * The exact size of the migration transaction, from placeholder signatures: nothing signs, nothing
 * is sent. `target` only needs the new scheme and a key of the right length.
 */
export function migrationSize(p: { payer: Address; current: VectorRef; target: VectorRef; config?: V1Config }): number {
  const { migrate, later } = migrationInstructions(p.target, p.payer);
  return estimateVectorTransactionSize({
    feePayer: p.payer,
    signers: [{ ref: p.current, asSystem: false }],
    instructions: [migrate],
    post: later,
    programId: p.current.programId,
    config: p.config,
  });
}

/**
 * TODO: build the migration, signed by the member's CURRENT key:
 * `[Verify, Advance, Passthrough{Migrate}, ...Initialize]`.
 *
 * - `migrationTarget(p.member.ref, p.newKey)` is the account under its new key: same address, new
 *   verifier. Return it as `target`.
 * - `migrationInstructions(target, p.payer)` gives `migrate` (Vector instruction 7: data
 *   `7 ‖ new key`, accounts payer, the Vector account as signer, System Program, the new verifier)
 *   and `later` (the `Initialize` calls that finish an ML-DSA-44 key; empty for the other schemes).
 * - `buildVectorInstructions` from @quantum-ready/vector-kit wraps them. Its one signer is the OLD
 *   key with the account's ref: `{ key: p.member.key, ref: p.member.ref, asSystem: false }`. The
 *   passthrough must sign as the Vector account itself, not as its wallet: `Migrate` requires the
 *   account as a signer. `instructions: [migrate]` go below the Passthrough, `post: later` after it,
 *   at the top level. `feePayer` must be the key that will pay the fee.
 * - The new key signs nothing here. `bun run rotate` has already checked that it can sign.
 * - The kit computes the exact size first and throws before the key signs, so no XMSS leaf is spent
 *   on a transaction that cannot land.
 */
export async function buildMigration(p: Migration): Promise<{ instructions: Instruction[]; target: VectorRef }> {
  const programId = p.vectorProgramId ?? VECTOR_PROGRAM_ID;
  const target = await migrationTarget(p.member.ref, p.newKey);
  const { migrate, later } = migrationInstructions(target, p.payer);
  const built = await buildVectorInstructions({
    rpc: p.rpc,
    feePayer: p.payer.address,
    signers: [{ key: p.member.key, ref: p.member.ref, asSystem: false }],
    instructions: [migrate],
    post: later,
    programId,
    config: p.config,
  });
  return { instructions: built.instructions, target };
}

/** Wait until the confirmed slot is past `slot`. */
export async function waitPastSlot(rpc: MigrationRpc, slot: bigint): Promise<void> {
  for (let i = 0; i < 150; i++) {
    if ((await rpc.getSlot({ commitment: 'confirmed' }).send()) > slot) return;
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`The cluster did not move past slot ${slot}`);
}

/**
 * Build, sign, send and confirm the migration. Returns the account's ref under the new key: sign
 * with `{ key: newKey, ref }` from now on. Waits first if the account was created or migrated in the
 * current slot, which the program refuses.
 */
export async function sendMigration(p: Migration): Promise<{ signature: Signature; sizeBytes: number; ref: VectorRef }> {
  const programId = p.vectorProgramId ?? VECTOR_PROGRAM_ID;
  const account = await fetchVector(p.rpc, p.member.ref.vector, { programIds: [programId] });
  if (!account) throw new Error(`Vector account ${p.member.ref.vector} does not exist under ${programId}`);
  if (account.verifier !== p.member.ref.verifier) {
    throw new Error(`Vector account ${p.member.ref.vector} names verifier ${account.verifier} (${account.scheme ?? 'unknown'}), not ${p.member.ref.scheme.label}: the key given is not the one that signs for it now.`);
  }
  await waitPastSlot(p.rpc, account.created);
  const { instructions, target } = await buildMigration(p);
  const { signature, sizeBytes } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions, config: p.config });
  return { signature, sizeBytes, ref: target };
}

/** Where a migration to `target` stands, read from the account's header. */
export async function migrationStatus(rpc: MigrationRpc, target: VectorRef): Promise<'not-migrated' | 'unfinished' | 'done'> {
  const account = await fetchVector(rpc, target.vector, { programIds: [target.programId] });
  if (!account) throw new Error(`Vector account ${target.vector} does not exist under ${target.programId}`);
  if (account.verifier !== target.verifier) return 'not-migrated';
  return account.initialized ? 'done' : 'unfinished';
}

/**
 * Finish a migration whose `Migrate` landed without all of its `Initialize` calls (only possible for
 * ML-DSA-44, and only if you split them up). Until they land the account's nonce is zero and nothing
 * acts for it. Anyone can send them, and one too many changes nothing.
 */
export async function finishMigration(p: { rpc: MigrationRpc; payer: TransactionSigner; target: VectorRef; config?: V1Config }): Promise<Signature | null> {
  const later = getInitializeInstructions(p.target, p.payer).slice(1);
  if (later.length === 0) return null;
  const { signature } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: later, config: p.config });
  return signature;
}
