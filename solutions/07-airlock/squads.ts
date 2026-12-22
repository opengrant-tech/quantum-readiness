/**
 * Hand-built Squads instructions on @solana/kit: just what Challenge 7 needs, for Squads v4 and the
 * Squads Smart Account program. Discriminators and layouts come from the programs' public IDLs
 * (github.com/Squads-Protocol/v4, github.com/Squads-Protocol/smart-account-program).
 *
 * Every number is little-endian. `Option<T>` is one tag byte (0 none, 1 some) then T. `Vec<T>` and
 * `bytes` / `String` arguments are a u32 length then the items.
 */
import {
  AccountRole,
  address,
  getAddressDecoder,
  getAddressEncoder,
  getProgramDerivedAddress,
  type AccountMeta,
  type Address,
  type GetAccountInfoApi,
  type Instruction,
  type Rpc,
  type TransactionSigner,
} from '@solana/kit';

export const SQUADS_V4 = address('SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf');
export const SQUADS_SMART = address('SMRTzfY6DfH5ik3TKiyLFfXexV8uSG3d2UksSCYdunG');
export const SYSTEM_PROGRAM = address('11111111111111111111111111111111');

export type SquadsProgram = 'v4' | 'smart';

/** Member permissions: 1 initiate, 2 vote, 4 execute. 7 = all. */
export const ALL_PERMISSIONS = 7;

const hex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
export const DISC = {
  multisigCreateV2: hex('32ddc75d28f58be9'),
  vaultTransactionCreate: hex('30fa4ea8d0e2dad3'),
  proposalCreate: hex('dc3c49e01e6c4f9f'),
  proposalApprove: hex('9025a488bcd82af8'),
  vaultTransactionExecute: hex('c208a15799a419ab'),
  createSmartAccount: hex('c566fde74d543211'),
  executeTransactionSync: hex('2b66f859e7616886'),
};

const te = new TextEncoder();
const enc = getAddressEncoder();
const dec = getAddressDecoder();

// ── Bytes ────────────────────────────────────────────────────────────

export class Writer {
  private parts: number[] = [];
  bytes(b: Uint8Array) {
    for (const x of b) this.parts.push(x);
    return this;
  }
  u8(v: number) {
    this.parts.push(v & 0xff);
    return this;
  }
  u16(v: number) {
    return this.u8(v).u8(v >> 8);
  }
  u32(v: number) {
    return this.u16(v & 0xffff).u16(v >>> 16);
  }
  u64(v: bigint) {
    for (let i = 0n; i < 8n; i++) this.u8(Number((v >> (8n * i)) & 0xffn));
    return this;
  }
  key(a: Address) {
    return this.bytes(enc.encode(a) as Uint8Array);
  }
  none() {
    return this.u8(0);
  }
  done() {
    return Uint8Array.from(this.parts);
  }
}

export const ro = (a: Address): AccountMeta => ({ address: a, role: AccountRole.READONLY });
export const w = (a: Address): AccountMeta => ({ address: a, role: AccountRole.WRITABLE });
export const signerMeta = (s: Address | TransactionSigner, writable: boolean): AccountMeta => {
  const addr = typeof s === 'string' ? s : s.address;
  const meta = { address: addr, role: writable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER } as AccountMeta;
  if (typeof s !== 'string') (meta as AccountMeta & { signer: TransactionSigner }).signer = s;
  return meta;
};

// ── Addresses ────────────────────────────────────────────────────────

async function pda(program: Address, seeds: Uint8Array[]): Promise<Address> {
  return (await getProgramDerivedAddress({ programAddress: program, seeds }))[0];
}
const u64le = (v: bigint) => new Writer().u64(v).done();
const u128le = (v: bigint) => new Writer().u64(v & 0xffff_ffff_ffff_ffffn).u64(v >> 64n).done();

export const programConfigAddress = (program: SquadsProgram) =>
  program === 'v4'
    ? pda(SQUADS_V4, [te.encode('multisig'), te.encode('program_config')])
    : pda(SQUADS_SMART, [te.encode('smart_account'), te.encode('program_config')]);

/** v4: the multisig is a PDA of the throwaway key that signs its creation. */
export const v4MultisigAddress = (createKey: Address) => pda(SQUADS_V4, [te.encode('multisig'), te.encode('multisig'), enc.encode(createKey) as Uint8Array]);

/** Smart Account: the settings account is numbered by the program config's counter (+1 at creation). */
export const smartSettingsAddress = (seed: bigint) => pda(SQUADS_SMART, [te.encode('smart_account'), te.encode('settings'), u128le(seed)]);

/** Vault `index` of a multisig: where the funds live. */
export const vaultAddress = (program: SquadsProgram, multisig: Address, index = 0) =>
  program === 'v4'
    ? pda(SQUADS_V4, [te.encode('multisig'), enc.encode(multisig) as Uint8Array, te.encode('vault'), Uint8Array.of(index)])
    : pda(SQUADS_SMART, [te.encode('smart_account'), enc.encode(multisig) as Uint8Array, te.encode('smart_account'), Uint8Array.of(index)]);

/** v4 vault transaction number `index`, and its proposal. */
export const v4TransactionAddress = (multisig: Address, index: bigint) =>
  pda(SQUADS_V4, [te.encode('multisig'), enc.encode(multisig) as Uint8Array, te.encode('transaction'), u64le(index)]);
export const v4ProposalAddress = (multisig: Address, index: bigint) =>
  pda(SQUADS_V4, [te.encode('multisig'), enc.encode(multisig) as Uint8Array, te.encode('transaction'), u64le(index), te.encode('proposal')]);

// ── Reads ────────────────────────────────────────────────────────────

async function accountData(rpc: Rpc<GetAccountInfoApi>, a: Address): Promise<Uint8Array> {
  const { value } = await rpc.getAccountInfo(a, { encoding: 'base64', commitment: 'confirmed' }).send();
  if (!value) throw new Error(`Account ${a} does not exist`);
  return Uint8Array.from(Buffer.from(value.data[0], 'base64'));
}

/** The program config: its treasury (creation fees go there) and, for Smart Account, the counter. */
export async function readProgramConfig(rpc: Rpc<GetAccountInfoApi>, program: SquadsProgram) {
  const data = await accountData(rpc, await programConfigAddress(program));
  const view = new DataView(data.buffer, data.byteOffset);
  if (program === 'v4') {
    // disc 8, authority 32, multisig_creation_fee u64, treasury 32
    return { treasury: dec.decode(data.subarray(48, 80)), fee: view.getBigUint64(40, true), smartAccountIndex: 0n };
  }
  // disc 8, smart_account_index u128, authority 32, smart_account_creation_fee u64, treasury 32
  const index = view.getBigUint64(8, true) | (view.getBigUint64(16, true) << 64n);
  return { treasury: dec.decode(data.subarray(64, 96)), fee: view.getBigUint64(56, true), smartAccountIndex: index };
}

/** v4: the multisig's `transaction_index` (the newest transaction's number). Offset 8 + 32 + 32 + 2 + 4. */
export async function readV4TransactionIndex(rpc: Rpc<GetAccountInfoApi>, multisig: Address): Promise<bigint> {
  const data = await accountData(rpc, multisig);
  return new DataView(data.buffer, data.byteOffset).getBigUint64(78, true);
}

// ── Creation ─────────────────────────────────────────────────────────

export interface Member {
  key: Address;
  /** 1 initiate | 2 vote | 4 execute. */
  permissions: number;
}

/** The arguments both create instructions share: authority (none), threshold, members, time lock, rent collector, memo. */
function createArgs(threshold: number, members: Member[], timeLock = 0) {
  const wr = new Writer().none().u16(threshold).u32(members.length);
  for (const m of members) wr.key(m.key).u8(m.permissions);
  return wr.u32(timeLock).none().none().done();
}

/**
 * v4 `multisigCreateV2`: an autonomous multisig (no config authority, no rent collector, no time lock).
 * `createKey` is any throwaway keypair: it signs once here and names the multisig for good.
 * Accounts: programConfig, treasury (w), multisig (w), createKey (s), creator (ws), systemProgram.
 */
export function v4MultisigCreateInstruction(p: {
  programConfig: Address;
  treasury: Address;
  multisig: Address;
  createKey: TransactionSigner;
  creator: TransactionSigner;
  threshold: number;
  members: Member[];
}): Instruction {
  return {
    programAddress: SQUADS_V4,
    accounts: [ro(p.programConfig), w(p.treasury), w(p.multisig), signerMeta(p.createKey, false), signerMeta(p.creator, true), ro(SYSTEM_PROGRAM)],
    data: new Writer().bytes(DISC.multisigCreateV2).bytes(createArgs(p.threshold, p.members)).done(),
  };
}

/**
 * Smart Account `createSmartAccount`: an autonomous smart account. The new settings account is listed
 * after the IDL's accounts. Accounts: programConfig (w), treasury (w), creator (ws), systemProgram,
 * program, settings (w).
 */
export function smartAccountCreateInstruction(p: {
  programConfig: Address;
  treasury: Address;
  settings: Address;
  creator: TransactionSigner;
  threshold: number;
  members: Member[];
}): Instruction {
  return {
    programAddress: SQUADS_SMART,
    accounts: [w(p.programConfig), w(p.treasury), signerMeta(p.creator, true), ro(SYSTEM_PROGRAM), ro(SQUADS_SMART), w(p.settings)],
    data: new Writer().bytes(DISC.createSmartAccount).bytes(createArgs(p.threshold, p.members)).done(),
  };
}

// ── What the vault runs ──────────────────────────────────────────────

/**
 * Compile instructions the way Squads stores them, with the vault first: keys ordered writable
 * signers, read-only signers, writable, read-only. Returns the keys with their roles and each
 * instruction as indices into them.
 */
export function compileVaultMessage(vault: Address, instructions: Instruction[]) {
  const roles = new Map<string, { signer: boolean; writable: boolean }>();
  roles.set(vault, { signer: true, writable: true });
  const touch = (a: string, signer: boolean, writable: boolean) => {
    const r = roles.get(a);
    if (r) {
      r.signer ||= signer;
      r.writable ||= writable;
    } else roles.set(a, { signer, writable });
  };
  for (const ix of instructions) {
    for (const m of ix.accounts ?? []) touch(m.address, m.role === AccountRole.WRITABLE_SIGNER || m.role === AccountRole.READONLY_SIGNER, m.role === AccountRole.WRITABLE || m.role === AccountRole.WRITABLE_SIGNER);
    touch(ix.programAddress, false, false);
  }
  const entries = [...roles.entries()];
  const rank = ([a, r]: [string, { signer: boolean; writable: boolean }]) => (a === vault ? -1 : r.signer ? (r.writable ? 0 : 1) : r.writable ? 2 : 3);
  entries.sort((x, y) => rank(x) - rank(y));
  const keys = entries.map(([a, r]) => ({ address: a as Address, ...r }));
  const index = (a: string) => keys.findIndex((k) => k.address === a);
  const compiled = instructions.map((ix) => ({
    programIdIndex: index(ix.programAddress),
    accounts: (ix.accounts ?? []).map((m) => index(m.address)),
    data: ix.data ?? new Uint8Array(),
  }));
  return { keys, compiled };
}

export function writeCompiled(wr: Writer, compiled: { programIdIndex: number; accounts: number[]; data: ArrayLike<number> }[], shift = 0) {
  wr.u8(compiled.length);
  for (const c of compiled) {
    wr.u8(c.programIdIndex + shift).u8(c.accounts.length);
    for (const a of c.accounts) wr.u8(a + shift);
    wr.u16(c.data.length).bytes(Uint8Array.from(c.data));
  }
}

/** Squads' `TransactionMessage` bytes: counts, keys, compiled instructions, no lookup tables. */
export function vaultTransactionMessage(vault: Address, instructions: Instruction[]): Uint8Array {
  const { keys, compiled } = compileVaultMessage(vault, instructions);
  const numSigners = keys.filter((k) => k.signer).length;
  const wr = new Writer()
    .u8(numSigners)
    .u8(keys.filter((k) => k.signer && k.writable).length)
    .u8(keys.filter((k) => !k.signer && k.writable).length)
    .u8(keys.length);
  for (const k of keys) wr.key(k.address);
  writeCompiled(wr, compiled);
  return wr.u8(0).done();
}

/** The accounts an execution lists after its own: the message's keys, the vault not signing (the program signs for it). */
export function executeAccounts(vault: Address, instructions: Instruction[]): AccountMeta[] {
  return compileVaultMessage(vault, instructions).keys.map((k) => ({
    address: k.address,
    role: k.signer && k.address !== vault ? (k.writable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER) : k.writable ? AccountRole.WRITABLE : AccountRole.READONLY,
  }));
}

// ── v4: create, propose, approve, execute ────────────────────────────

/**
 * TODO (Squads v4): the four instructions that move funds in one go, for vault 0, in this order.
 * `creator` and `executor` are members (initiate / execute); every `approvers` entry votes. `rentPayer`
 * (your builder key) signs and pays for the transaction and proposal accounts.
 *
 *  1. vaultTransactionCreate  DISC.vaultTransactionCreate, then vaultIndex u8 (0), ephemeralSigners u8 (0),
 *     transactionMessage as u32 length + bytes (`vaultTransactionMessage(vault, instructions)`), memo None (0).
 *     Accounts: multisig (w), transaction (w), creator (signer), rentPayer (w, signer), System Program.
 *  2. proposalCreate          DISC.proposalCreate, then transactionIndex u64, draft bool (0).
 *     Accounts: multisig, proposal (w), creator (signer), rentPayer (w, signer), System Program.
 *  3. proposalApprove         DISC.proposalApprove, then memo None (0). Once per approver.
 *     Accounts: multisig, member (w, signer), proposal (w).
 *  4. vaultTransactionExecute DISC.vaultTransactionExecute, no arguments.
 *     Accounts: multisig, proposal (w), transaction, member (signer), then `executeAccounts(vault, instructions)`.
 *
 * Use `v4TransactionAddress` / `v4ProposalAddress` for the accounts, `Writer` for the data,
 * `ro`, `w` and `signerMeta` for the account metas (members are plain addresses: the Passthrough signs for them).
 */
export async function v4ProposeApproveExecute(p: {
  multisig: Address;
  transactionIndex: bigint;
  instructions: Instruction[];
  creator: Address;
  approvers: Address[];
  executor: Address;
  rentPayer: TransactionSigner;
}): Promise<Instruction[]> {
  const vault = await vaultAddress('v4', p.multisig, 0);
  const transaction = await v4TransactionAddress(p.multisig, p.transactionIndex);
  const proposal = await v4ProposalAddress(p.multisig, p.transactionIndex);
  const message = vaultTransactionMessage(vault, p.instructions);

  const create: Instruction = {
    programAddress: SQUADS_V4,
    accounts: [w(p.multisig), w(transaction), signerMeta(p.creator, false), signerMeta(p.rentPayer, true), ro(SYSTEM_PROGRAM)],
    data: new Writer()
      .bytes(DISC.vaultTransactionCreate)
      .u8(0) // vault index
      .u8(0) // ephemeral signers
      .u32(message.length)
      .bytes(message)
      .none() // memo
      .done(),
  };

  const propose: Instruction = {
    programAddress: SQUADS_V4,
    accounts: [ro(p.multisig), w(proposal), signerMeta(p.creator, false), signerMeta(p.rentPayer, true), ro(SYSTEM_PROGRAM)],
    data: new Writer().bytes(DISC.proposalCreate).u64(p.transactionIndex).u8(0).done(),
  };

  const approve = (approver: Address): Instruction => ({
    programAddress: SQUADS_V4,
    accounts: [ro(p.multisig), signerMeta(approver, true), w(proposal)],
    data: new Writer().bytes(DISC.proposalApprove).none().done(),
  });

  const execute: Instruction = {
    programAddress: SQUADS_V4,
    accounts: [ro(p.multisig), w(proposal), ro(transaction), signerMeta(p.executor, false), ...executeAccounts(vault, p.instructions)],
    data: new Writer().bytes(DISC.vaultTransactionExecute).done(),
  };

  return [create, propose, ...p.approvers.map(approve), execute];
}

// ── Smart Account: synchronous execution ─────────────────────────────

/**
 * TODO (Smart Account): `executeTransactionSync` for vault 0. The members in `signers` sign this one
 * instruction in place of a proposal and votes.
 *
 * Data: DISC.executeTransactionSync, accountIndex u8 (0), numSigners u8, then `instructions` as u32
 * length + bytes, where the bytes are the instruction list alone (u8 count, then each: program index
 * u8, u8 count + account indexes, u16 length + data), with every index counted in the list of
 * accounts that FOLLOWS the program: signers first, then the message's keys. (`compileVaultMessage`
 * gives you indexes into the keys; add `signers.length`.)
 * Accounts: settings, the Smart Account program, each signer (signer), then `executeAccounts(vault, instructions)`.
 */
export async function smartExecuteSync(p: { settings: Address; signers: Address[]; instructions: Instruction[] }): Promise<Instruction> {
  const vault = await vaultAddress('smart', p.settings, 0);
  const { compiled } = compileVaultMessage(vault, p.instructions);
  const wr = new Writer().bytes(DISC.executeTransactionSync).u8(0).u8(p.signers.length);
  // instruction list alone: u8 count, then each compiled instruction with indexes shifted by signers.length
  wr.u8(compiled.length);
  for (const c of compiled) {
    wr.u8(c.programIdIndex + p.signers.length).u8(c.accounts.length);
    for (const a of c.accounts) wr.u8(a + p.signers.length);
    wr.u16(c.data.length).bytes(Uint8Array.from(c.data));
  }
  const accounts: AccountMeta[] = [
    ro(p.settings),
    ro(SQUADS_SMART),
    ...p.signers.map((s) => signerMeta(s, false)),
    ...executeAccounts(vault, p.instructions),
  ];
  return { programAddress: SQUADS_SMART, accounts, data: wr.done() };
}
