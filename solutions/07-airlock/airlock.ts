/**
 * The Airlock flow as a library: Vector wallets of different schemes as the only members of a Squads
 * multisig, and one v1 transaction that moves funds out of its vault.
 *
 *   [ Verify × members (each member's PQ signature, checked by its scheme's verifier program),
 *     Advance (Vector: every Verify signed this transaction; moves every member's nonce),
 *     Passthrough (Vector: signs as every member's wallet) {
 *       v4:    vaultTransactionCreate, proposalCreate, proposalApprove × members, vaultTransactionExecute
 *       smart: executeTransactionSync
 *   } ]
 *
 * The scripts in this folder (setup.ts, transfer.ts) are thin wrappers around these functions, and
 * the API's tests call them directly.
 */
import {
  AccountRole,
  generateKeyPairSigner,
  type Address,
  type GetAccountInfoApi,
  type GetLatestBlockhashApi,
  type GetSignatureStatusesApi,
  type Instruction,
  type Rpc,
  type SendTransactionApi,
  type Signature,
  type TransactionSigner,
} from '@solana/kit';
import {
  VECTOR_PROGRAM_ID,
  buildVectorInstructions,
  createVectorWallet,
  estimateVectorTransactionSize,
  fetchVector,
  getSystemTransferInstruction,
  sendV1Transaction,
  vectorRefFor,
  type V1Config,
  type VectorKey,
  type VectorRef,
} from '@quantum-ready/vector-kit';
import {
  ALL_PERMISSIONS,
  SQUADS_SMART,
  SQUADS_V4,
  SYSTEM_PROGRAM,
  programConfigAddress,
  readProgramConfig,
  readV4TransactionIndex,
  smartAccountCreateInstruction,
  smartExecuteSync,
  smartSettingsAddress,
  v4MultisigAddress,
  v4MultisigCreateInstruction,
  v4ProposeApproveExecute,
  vaultAddress,
  type SquadsProgram,
} from './squads.ts';

type FullRpc = Rpc<GetAccountInfoApi & SendTransactionApi & GetSignatureStatusesApi & GetLatestBlockhashApi>;

/**
 * Create the Vector account for `key` unless it exists and is finished. Members need no SOL of their
 * own. (An ML-DSA-44 account takes three `Initialize` calls, which the kit sends in one transaction;
 * `Initialize` is idempotent, so finishing a half-made account is the same call.)
 */
export async function ensureVectorWallet(p: { rpc: FullRpc; payer: TransactionSigner; key: VectorKey; programId?: Address }): Promise<VectorRef> {
  const programId = p.programId ?? VECTOR_PROGRAM_ID;
  const ref = await vectorRefFor(p.key, programId);
  const account = await fetchVector(p.rpc, ref.vector, { programIds: [programId] });
  if (!account?.initialized) await createVectorWallet({ rpc: p.rpc, payer: p.payer, key: p.key, programId });
  return ref;
}

/**
 * A lower bound on the size of any transaction in which `members` all sign and a Squads program
 * moves funds: their `Verify`s, the `Advance`, and a `Passthrough` around one instruction that names
 * only what every Squads execution must name (the multisig, one signing member, the vault, the
 * recipient, the System Program), with no data. Computed by the kit with placeholder signatures:
 * nothing signs, nothing is sent, no account or key needs to exist. If even this is over 4,096
 * bytes, these members can never move the vault's funds in a transaction they all sign.
 */
export async function smallestSquadsTransferSize(p: { payer: Address; program: SquadsProgram; members: VectorRef[]; vectorProgramId?: Address }): Promise<number> {
  const multisig = (await generateKeyPairSigner()).address; // any address: the size does not depend on which
  const target = (await generateKeyPairSigner()).address;
  const vault = await vaultAddress(p.program, multisig, 0);
  const smallest: Instruction = {
    programAddress: p.program === 'v4' ? SQUADS_V4 : SQUADS_SMART,
    accounts: [
      { address: multisig, role: AccountRole.READONLY },
      { address: p.members[0]!.system, role: AccountRole.READONLY_SIGNER },
      { address: vault, role: AccountRole.WRITABLE },
      { address: target, role: AccountRole.WRITABLE },
      { address: SYSTEM_PROGRAM, role: AccountRole.READONLY },
    ],
    data: new Uint8Array(),
  };
  return estimateVectorTransactionSize({
    feePayer: p.payer,
    signers: p.members.map((ref) => ({ ref })),
    instructions: [smallest],
    asSystem: true,
    programId: p.vectorProgramId ?? VECTOR_PROGRAM_ID,
  });
}

/**
 * Create an autonomous multisig (no config/settings authority, no time lock) whose only members are
 * `members` (the Vector wallets' system PDAs), each with every permission. The members sign nothing:
 * `payer` creates it (and on v4 a throwaway create key co-signs once).
 */
export async function createMultisig(p: {
  rpc: FullRpc;
  payer: TransactionSigner;
  program: SquadsProgram;
  members: Address[];
  threshold: number;
}): Promise<{ multisig: Address; vault: Address; signature: Signature }> {
  const config = await readProgramConfig(p.rpc, p.program);
  const programConfig = await programConfigAddress(p.program);
  const members = p.members.map((key) => ({ key, permissions: ALL_PERMISSIONS }));
  let multisig: Address;
  let ix: Instruction;
  if (p.program === 'v4') {
    const createKey = await generateKeyPairSigner();
    multisig = await v4MultisigAddress(createKey.address);
    ix = v4MultisigCreateInstruction({ programConfig, treasury: config.treasury, multisig, createKey, creator: p.payer, threshold: p.threshold, members });
  } else {
    // The settings account is numbered by the program's counter: if someone else creates one first,
    // this fails and has to be rebuilt.
    multisig = await smartSettingsAddress(config.smartAccountIndex + 1n);
    ix = smartAccountCreateInstruction({ programConfig, treasury: config.treasury, settings: multisig, creator: p.payer, threshold: p.threshold, members });
  }
  const { signature } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: [ix] });
  return { multisig, vault: await vaultAddress(p.program, multisig, 0), signature };
}

/** Send `lamports` from `payer` to the vault. */
export async function fundVault(p: { rpc: FullRpc; payer: TransactionSigner; vault: Address; lamports: bigint }): Promise<Signature> {
  const { signature } = await sendV1Transaction({
    rpc: p.rpc,
    feePayer: p.payer,
    instructions: [getSystemTransferInstruction(p.payer, p.vault, p.lamports)],
  });
  return signature;
}

export interface AirlockTransfer {
  rpc: FullRpc;
  payer: TransactionSigner;
  program: SquadsProgram;
  multisig: Address;
  /** Every member's key: each signs the one Advance. */
  keys: VectorKey[];
  target: Address;
  lamports: bigint;
  vectorProgramId?: Address;
  config?: V1Config;
}

/** The Squads instructions the Passthrough wraps, signed for by the members' system PDAs. */
export async function squadsInstructions(p: AirlockTransfer, members: Address[]): Promise<Instruction[]> {
  const vault = await vaultAddress(p.program, p.multisig, 0);
  const transfer = getSystemTransferInstruction(vault, p.target, p.lamports);
  if (p.program === 'smart') {
    return [await smartExecuteSync({ settings: p.multisig, signers: members, instructions: [transfer] })];
  }
  const transactionIndex = (await readV4TransactionIndex(p.rpc, p.multisig)) + 1n;
  return v4ProposeApproveExecute({
    multisig: p.multisig,
    transactionIndex,
    instructions: [transfer],
    creator: members[0]!,
    approvers: members,
    executor: members[0]!,
    rentPayer: p.payer,
  });
}

/**
 * TODO: build `[Verify × keys, Advance, Passthrough{squads…}]`, signed by every key.
 *
 * - Derive each key's Vector account and wallet: `vectorRefFor(key, programId)`.
 * - The Squads instructions name the wallets (`ref.system`) as their member signers:
 *   `squadsInstructions(p, refs.map((r) => r.system))`.
 * - `buildVectorInstructions` from @quantum-ready/vector-kit reads every signer's nonce, wraps the
 *   instructions in ONE Passthrough that signs as every wallet (`asSystem: true`), and puts in front
 *   of it one `Verify` per key (an instruction of that scheme's verifier program, carrying the
 *   signature) and ONE `Advance` that lists every signer. Every key signs the same 32-byte message,
 *   which covers the whole instruction list. Its `feePayer` must be the key that will pay the fee.
 * - It computes the exact size first and throws `TransactionTooLargeError` before any key signs, so
 *   no XMSS leaf is spent on a transaction that cannot land.
 */
export async function buildAirlockTransfer(p: AirlockTransfer): Promise<Instruction[]> {
  const programId = p.vectorProgramId ?? VECTOR_PROGRAM_ID;
  const refs = await Promise.all(p.keys.map((key) => vectorRefFor(key, programId)));
  const members = refs.map((r) => r.system);
  const instructions = await squadsInstructions(p, members);
  const built = await buildVectorInstructions({
    rpc: p.rpc,
    feePayer: p.payer.address,
    signers: p.keys.map((key, i) => ({ key, ref: refs[i]! })),
    instructions,
    asSystem: true,
    programId,
    config: p.config,
  });
  return built.instructions;
}

/** Build, sign, send and confirm the one-transaction transfer. */
export async function sendAirlockTransfer(p: AirlockTransfer): Promise<{ signature: Signature; sizeBytes: number }> {
  const instructions = await buildAirlockTransfer(p);
  return sendV1Transaction({
    rpc: p.rpc,
    feePayer: p.payer,
    instructions,
    config: p.config,
  });
}
