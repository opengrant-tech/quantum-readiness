/**
 * The Q-Day migration. Every authority you own moves behind a post-quantum key:
 *
 *   1. a mint whose mint (and freeze) authority is a PQ authority: your Challenge 2 wallet or your
 *      Challenge 7 multisig vault;
 *   2. one token minted THROUGH that authority: the proof that the PQ key really controls it;
 *   3. your Challenge 3 program's upgrade authority handed to a PQ authority.
 *
 * The reading side is done (audit.ts, inspect.ts) and so is the plumbing below. The three steps
 * marked TODO are yours. Your builder key (Ed25519) still pays every fee: there is no post-quantum
 * fee payer on Solana yet.
 */
import {
  generateKeyPairSigner,
  type Address,
  type GetAccountInfoApi,
  type GetLatestBlockhashApi,
  type GetMinimumBalanceForRentExemptionApi,
  type GetSignatureStatusesApi,
  type Instruction,
  type Rpc,
  type SendTransactionApi,
  type Signature,
  type TransactionSigner,
} from '@solana/kit';
import { VECTOR_PROGRAM_ID, sendV1Transaction, sendVectorTransaction, buildVectorInstructions, vectorKeyIdentity, vectorRefAt, vectorRefFor, type VectorKey, type VectorRef } from '@quantum-ready/vector-kit';
import { vaultAddress, readV4TransactionIndex, v4ProposeApproveExecute, smartExecuteSync, type SquadsProgram } from './squads.ts';
import { setUpgradeAuthorityInstruction } from './loader.ts';
import {
  createAccountInstruction,
  createAtaIdempotentInstruction,
  setAuthorityInstruction,
  AUTHORITY,
  initializeMint2Instruction,
  mintSize,
  mintToCheckedInstruction,
  tokenProgramOf,
  readMint,
  type TokenFlavor,
} from './token.ts';

export type FullRpc = Rpc<GetAccountInfoApi & SendTransactionApi & GetSignatureStatusesApi & GetLatestBlockhashApi & GetMinimumBalanceForRentExemptionApi>;

/**
 * A key and the Vector account it signs for. `vector` is needed only for an account that migrated
 * (Challenge 8): it keeps the address its FIRST key derived, so the address cannot be worked out from
 * the key it holds now. Without `vector`, the account is the one the key derives.
 */
export interface KeyAt {
  key: VectorKey;
  vector?: Address;
}

/** A post-quantum authority and the keys that sign for it. */
export type PqAuthority =
  | ({ kind: 'wallet'; vectorProgramId?: Address } & KeyAt)
  | { kind: 'vault'; program: SquadsProgram; multisig: Address; members: KeyAt[]; vectorProgramId?: Address };

/** Where a key's Vector account and wallet (system PDA) are. */
export function refOf(s: KeyAt, programId: Address = VECTOR_PROGRAM_ID): Promise<VectorRef> {
  return s.vector ? vectorRefAt(s.vector, s.key.scheme, vectorKeyIdentity(s.key), programId) : vectorRefFor(s.key, programId);
}

/** The address that becomes the mint authority / upgrade authority. */
export async function authorityAddress(a: PqAuthority): Promise<Address> {
  if (a.kind === 'wallet') return (await refOf(a, a.vectorProgramId ?? VECTOR_PROGRAM_ID)).system;
  return vaultAddress(a.program, a.multisig, 0);
}

/** Create a mint with the given authorities (done for you). */
export async function createMint(p: {
  rpc: FullRpc;
  payer: TransactionSigner;
  flavor: TokenFlavor;
  decimals?: number;
  mintAuthority: Address;
  freezeAuthority: Address | null;
  /** The new mint's keypair (default: a fresh one). Pass it to know the address before sending. */
  mint?: TransactionSigner;
}): Promise<{ mint: Address; signature: Signature }> {
  const mint = p.mint ?? (await generateKeyPairSigner());
  const program = tokenProgramOf(p.flavor);
  const space = mintSize();
  const rent = await p.rpc.getMinimumBalanceForRentExemption(BigInt(space)).send();
  const ixs: Instruction[] = [
    createAccountInstruction(p.payer, mint, rent, space, program),
    initializeMint2Instruction({ program, mint: mint.address, decimals: p.decimals ?? 0, mintAuthority: p.mintAuthority, freezeAuthority: p.freezeAuthority }),
  ];
  const { signature } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: ixs });
  return { mint: mint.address, signature };
}

/** Create `owner`'s associated token account for the mint (done for you; works for PDA owners). */
export async function ensureTokenAccount(p: { rpc: FullRpc; payer: TransactionSigner; flavor: TokenFlavor; mint: Address; owner: Address }): Promise<Address> {
  const { ata, instruction } = await createAtaIdempotentInstruction(p.payer, p.owner, p.mint, tokenProgramOf(p.flavor));
  await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: [instruction] });
  return ata;
}

/**
 * TODO 1: hand the mint authority (and the freeze authority, if `freeze`) from `current` to `to`.
 * One transaction, one or two `setAuthorityInstruction`s (token.ts; AUTHORITY.mint, AUTHORITY.freeze).
 * CLI equivalent: `spl-token authorize <MINT> mint <TO>` and `spl-token authorize <MINT> freeze <TO>`.
 */
export async function handOverMint(p: { rpc: FullRpc; payer: TransactionSigner; current: TransactionSigner; flavor: TokenFlavor; mint: Address; to: Address; freeze: boolean }): Promise<Signature> {
  const program = tokenProgramOf(p.flavor);
  const ixs: Instruction[] = [
    setAuthorityInstruction({ program, account: p.mint, type: AUTHORITY.mint, current: p.current, newAuthority: p.to }),
  ];
  if (p.freeze) {
    ixs.push(setAuthorityInstruction({ program, account: p.mint, type: AUTHORITY.freeze, current: p.current, newAuthority: p.to }));
  }
  const { signature } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: ixs });
  return signature;
}

/**
 * TODO 2: the proof. Mint `amount` to the authority's own token account, signed by the PQ keys.
 *
 *   const who = await authorityAddress(p.authority);
 *   const destination = await ensureTokenAccount({ ..., owner: who });
 *   const mintTo = mintToCheckedInstruction({ program: tokenProgramOf(p.flavor), mint, destination, authority: who, amount, decimals });
 *
 *   Every signer is `{ key, ref: await refOf(keyAt, programId) }`: `refOf` (above) finds the Vector account
 *   of a key, also for a member that migrated on Challenge 8.
 *
 *   wallet: sendVectorTransaction({ rpc, payer, signers: [signer], instructions: [mintTo] })    (as on Challenge 2)
 *           = [Verify (Falcon-512 verifier), Advance, Passthrough { MintToChecked }]
 *   vault:  the Challenge 7 transaction with `mintTo` as the vault's instruction: v4ProposeApproveExecute(...) or
 *           smartExecuteSync(...) from squads.ts (the members are the signers' `ref.system`), wrapped by
 *           buildVectorInstructions({ signers: every member, asSystem: true }) and sent with
 *           sendV1Transaction                                                                    (as on Challenge 7)
 *           = [Verify per member, Advance, Passthrough { the Squads instructions }]
 *   `buildVectorInstructions` checks the size before any key signs, so no XMSS leaf is wasted.
 */
export async function mintThroughAuthority(p: {
  rpc: FullRpc;
  payer: TransactionSigner;
  authority: PqAuthority;
  flavor: TokenFlavor;
  mint: Address;
  decimals: number;
  amount: bigint;
}): Promise<{ signature: Signature; sizeBytes: number }> {
  const program = tokenProgramOf(p.flavor);
  const who = await authorityAddress(p.authority);
  const destination = await ensureTokenAccount({ rpc: p.rpc, payer: p.payer, flavor: p.flavor, mint: p.mint, owner: who });
  const mintTo = mintToCheckedInstruction({ program, mint: p.mint, destination, authority: who, amount: p.amount, decimals: p.decimals });

  const a = p.authority;
  if (a.kind === 'wallet') {
    const programId = a.vectorProgramId ?? VECTOR_PROGRAM_ID;
    const ref = await refOf(a, programId);
    const { signature, sizeBytes } = await sendVectorTransaction({
      rpc: p.rpc,
      payer: p.payer,
      signers: [{ key: a.key, ref }],
      instructions: [mintTo],
      programId,
    });
    return { signature, sizeBytes };
  }

  // vault: the Challenge 7 flow with mintTo as the vault's instruction
  const programId = a.vectorProgramId ?? VECTOR_PROGRAM_ID;
  const refs = await Promise.all(a.members.map((m) => refOf(m, programId)));
  const members = refs.map((r) => r.system);
  let squadsIxs: Instruction[];
  if (a.program === 'smart') {
    squadsIxs = [await smartExecuteSync({ settings: a.multisig, signers: members, instructions: [mintTo] })];
  } else {
    const transactionIndex = (await readV4TransactionIndex(p.rpc, a.multisig)) + 1n;
    squadsIxs = await v4ProposeApproveExecute({
      multisig: a.multisig,
      transactionIndex,
      instructions: [mintTo],
      creator: members[0]!,
      approvers: members,
      executor: members[0]!,
      rentPayer: p.payer,
    });
  }
  const built = await buildVectorInstructions({
    rpc: p.rpc,
    feePayer: p.payer.address,
    signers: a.members.map((m, i) => ({ key: m.key, ref: refs[i]! })),
    instructions: squadsIxs,
    asSystem: true,
    programId,
  });
  const { signature, sizeBytes } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: built.instructions });
  return { signature, sizeBytes };
}

/**
 * TODO 3: hand the program's upgrade authority to `to`. `setUpgradeAuthorityInstruction` (loader.ts)
 * builds it, or use the CLI:
 *   solana program set-upgrade-authority <PROGRAM_ID> --new-upgrade-authority <TO> \
 *     --skip-new-upgrade-authority-signer-check --keypair <builder> --url devnet
 * Do it last, and check `to` twice: there is no undo.
 */
export async function setProgramUpgradeAuthority(p: { rpc: FullRpc; payer: TransactionSigner; current: TransactionSigner; programId: Address; to: Address }): Promise<Signature> {
  const ix = await setUpgradeAuthorityInstruction(p.programId, p.current, p.to);
  const { signature } = await sendV1Transaction({ rpc: p.rpc, feePayer: p.payer, instructions: [ix] });
  return signature;
}

/** What `migrate` has done so far (saved by the script in qday-state/mint.json). */
export interface MigrationProgress {
  mint: Address;
  flavor: TokenFlavor;
  authority: Address;
  /** The mint-through transaction, once sent. */
  signature?: string;
}

/**
 * The whole migration: a new mint created by the builder (as most tokens start), both its authorities
 * handed to the PQ authority, one token minted through it, and, only if `programId` is given, the
 * program's upgrade authority moved (irreversible; the migrate script leaves that to
 * `bun run hand-over-program`). Returns what to submit: `mint` and `signature` (the mint-through
 * transaction).
 *
 * Resumable: `save` is called with the mint's address before the mint is created and after every step,
 * and a rerun given that record (`resume`) continues with the same mint, skipping what is already done
 * on chain, instead of creating a second one.
 */
export async function migrate(p: {
  rpc: FullRpc;
  builder: TransactionSigner;
  authority: PqAuthority;
  flavor: TokenFlavor;
  programId: Address | null;
  log?: (s: string) => void;
  resume?: MigrationProgress | null;
  save?: (progress: MigrationProgress) => void;
}): Promise<{ mint: Address; signature: Signature; sizeBytes: number | null; authority: Address }> {
  const log = p.log ?? (() => {});
  const save = p.save ?? (() => {});
  const to = await authorityAddress(p.authority);

  // 1. The mint: the saved one if it exists on chain, else a new one (its address saved before it is sent).
  let progress: MigrationProgress | null = null;
  if (p.resume) {
    if (p.resume.flavor !== p.flavor || p.resume.authority !== to) {
      log(`The saved mint ${p.resume.mint} is for ${p.resume.flavor} and authority ${p.resume.authority}; this run wants ${p.flavor} and ${to}: making a new mint.`);
    } else if (await readMint(p.rpc, p.resume.mint)) {
      progress = { ...p.resume };
      log(`Resuming with the saved mint ${progress.mint}.`);
    } else {
      log(`The saved mint ${p.resume.mint} does not exist on chain (its creation never landed): making a new mint.`);
    }
  }
  if (!progress) {
    const mintKey = await generateKeyPairSigner();
    progress = { mint: mintKey.address, flavor: p.flavor, authority: to };
    save(progress);
    await createMint({ rpc: p.rpc, payer: p.builder, flavor: p.flavor, decimals: 0, mintAuthority: p.builder.address, freezeAuthority: p.builder.address, mint: mintKey });
    log(`mint ${progress.mint} created (${p.flavor}), authorities: your builder key`);
  }
  const mint = progress.mint;

  // 2. Hand both authorities over (skipped if already done).
  let info = await readMint(p.rpc, mint);
  if (!info) throw new Error(`Mint ${mint} cannot be read.`);
  if (info.mintAuthority !== to || (info.freezeAuthority !== null && info.freezeAuthority !== to)) {
    if (info.mintAuthority !== p.builder.address && info.mintAuthority !== to) {
      throw new Error(`Mint ${mint}'s mint authority is ${info.mintAuthority}, neither your builder key nor ${to}. Delete qday-state/mint.json to start with a new mint.`);
    }
    if (info.mintAuthority === p.builder.address) {
      await handOverMint({ rpc: p.rpc, payer: p.builder, current: p.builder, flavor: p.flavor, mint, to, freeze: info.freezeAuthority === p.builder.address });
    } else if (info.freezeAuthority === p.builder.address) {
      throw new Error(`Mint ${mint}: the mint authority is handed over but the freeze authority is still your builder key; hand it over too (\`spl-token authorize ${mint} freeze ${to}\`).`);
    }
    log(`mint and freeze authority handed to ${to}`);
  } else {
    log(`mint and freeze authority already ${to}`);
  }

  // 3. The proof: mint 1 through the PQ authority (skipped if the supply shows it was done).
  info = await readMint(p.rpc, mint);
  let signature: Signature;
  let sizeBytes: number | null = null;
  if (info && info.supply >= 1n) {
    if (!progress.signature) {
      throw new Error(
        `Mint ${mint} already has a supply of ${info.supply}, but no proof signature was saved. Find the mint-through transaction ` +
          '(the "Sent ..." line of the earlier run, or the mint\'s history in an explorer) and submit that signature.',
      );
    }
    signature = progress.signature as Signature;
    log(`already minted through the PQ authority: ${signature}`);
  } else {
    const sent = await mintThroughAuthority({ rpc: p.rpc, payer: p.builder, authority: p.authority, flavor: p.flavor, mint, decimals: 0, amount: 1n });
    signature = sent.signature;
    sizeBytes = sent.sizeBytes;
    progress.signature = signature;
    save(progress);
    log(`minted 1 through the PQ authority: ${signature} (${sizeBytes} bytes)`);
  }

  // 4. The program (irreversible): only when asked for.
  if (p.programId) {
    await setProgramUpgradeAuthority({ rpc: p.rpc, payer: p.builder, current: p.builder, programId: p.programId, to });
    log(`upgrade authority of ${p.programId} handed to ${to}`);
  }
  return { mint, signature, sizeBytes, authority: to };
}
