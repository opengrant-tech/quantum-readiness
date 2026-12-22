//! Solana Quantum Readiness Challenges, challenge 5: The Heavy Key (starter: `verify` is yours to write).
//!
//! Verifies ML-DSA-44 (FIPS 204) signatures against a key that was expanded
//! once into a "prepared" account. Uses `solana-ml-dsa` 0.1 with standard
//! SHAKE128/256 (`VerifyingKey<false>`), which is what `@noble/post-quantum`'s
//! `ml_dsa44` signs with. The crate is not audited.
//!
//! Instructions (Anchor discriminators, sha256("global:<name>")[..8]):
//!
//!   prove(nonce: [u8; 32])                    no accounts; return data sha256(nonce ‖ OWNER)
//!   init(public_key: [u8; 1312])              payer (s, w), key (w), system program
//!   extend()                                  payer (s, w), key (w), system program
//!   verify(message: [u8; 32], sig: [u8; 2420]) key (read-only)
//!
//! The key account is the PDA ["mldsa", sha256(public_key)]. It holds
//!
//!   [0]          state: 0 while preparing, 1 when ready
//!   [1]          bump
//!   [2..8]       zero
//!   [8..1320]    the public key (rho ‖ t1)
//!   [1320..]     the prepared key: four rows of 5,120 bytes, then tr (64 bytes)
//!
//! 21,864 bytes in all. An instruction may grow an account by at most 10,240
//! bytes, so `init` creates it at 10,240 bytes and prepares the one row that
//! fits, and each `extend` grows it by up to 10,240 more and prepares the rows
//! that now fit. The last `extend` writes tr and marks the key ready.

#![no_std]

use pinocchio::{
    address::declare_id,
    cpi::{set_return_data, Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{get_sysvar, rent::RENT_ID},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, Signature, VerifyingKey};
use solana_sha256_hasher::hashv;

declare_id!("2e63CUrx5Dreqhr8t3m98cALFSw3LMGxmPbxGCPmTW4h");

/// Your builder key address (the key you passed Challenge 1 with), compiled into the program
/// (`prove`).
pub const OWNER: Address = Address::from_str_const("7ah38Sgu6SGryxhk48webdNvStbMTAwQzrSQbx2CZYit");

pub const KEY_SEED: &[u8] = b"mldsa";

pub const PROVE: [u8; 8] = [0x34, 0xf6, 0x1a, 0xa1, 0xd3, 0xaa, 0x56, 0xd7];
pub const VERIFY: [u8; 8] = [0x85, 0xa1, 0x8d, 0x30, 0x78, 0xc6, 0x58, 0x96];
pub const INIT: [u8; 8] = [0xdc, 0x3b, 0xcf, 0xec, 0x6c, 0xfa, 0x2f, 0x64];
pub const EXTEND: [u8; 8] = [0xe4, 0x7f, 0x00, 0x01, 0xe3, 0x9a, 0x36, 0xa8];

/// Standard SHAKE, not TurboSHAKE: a TurboSHAKE verifier rejects every standard signature.
type Prepared = PreparedVerifyingKey<false>;
type PublicKey = VerifyingKey<false>;

pub const PUBLIC_KEY_LEN: usize = PublicKey::BYTE_LEN; // 1,312
pub const SIGNATURE_LEN: usize = Signature::BYTE_LEN; // 2,420
pub const HEADER_LEN: usize = 8;
pub const PREPARED_OFFSET: usize = HEADER_LEN + PUBLIC_KEY_LEN; // 1,320
pub const KEY_ACCOUNT_LEN: usize = PREPARED_OFFSET + Prepared::BYTE_LEN; // 21,864
/// The runtime's per-instruction growth limit.
pub const MAX_GROWTH: usize = 10_240;
const ROWS: usize = Prepared::PUBLIC_KEY_HASH_OFFSET / Prepared::ROW_BYTE_LEN; // 4

const STATE_PREPARING: u8 = 0;
const STATE_READY: u8 = 1;

// Account data is 8-byte aligned; the prepared rows are read as u32s in place.
const _: () = assert!(PREPARED_OFFSET % 4 == 0);

const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

#[repr(u32)]
pub enum HeavyKeyError {
    /// The signature does not verify under the registered key, or is malformed.
    InvalidSignature = 6000,
    /// The key account is not a ready prepared key of this program.
    KeyNotReady = 6001,
    /// The key account is not the PDA ["mldsa", sha256(public_key)].
    WrongKeyAccount = 6002,
    /// `extend` on a key that is already complete.
    AlreadyPrepared = 6003,
    /// The starter's `verify` is not written yet.
    NotImplemented = 6099,
}

impl From<HeavyKeyError> for ProgramError {
    fn from(e: HeavyKeyError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

program_entrypoint!(process_instruction, 3);
no_allocator!();
nostd_panic_handler!();

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (tag, args) = data.split_at(8);
    match tag {
        t if t == VERIFY => verify(program_id, accounts, args),
        t if t == PROVE => prove(args),
        t if t == INIT => init(program_id, accounts, args),
        t if t == EXTEND => extend(program_id, accounts),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Return data = sha256(nonce ‖ OWNER).
fn prove(args: &[u8]) -> ProgramResult {
    let nonce = args.get(..32).ok_or(ProgramError::InvalidInstructionData)?;
    let digest = hashv(&[nonce, OWNER.as_ref()]);
    set_return_data(digest.as_ref());
    Ok(())
}

/// Succeeds if and only if `signature` is a valid ML-DSA-44 signature (pure,
/// empty context) over the 32 message bytes by the key in account 0.
fn verify(program_id: &Address, accounts: &[AccountView], args: &[u8]) -> ProgramResult {
    let [key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != 32 + SIGNATURE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (message, signature) = args.split_at(32);

    // TODO 1: make sure `key` really is a prepared key of this program. The
    // runtime does not check who owns a read-only account, so anyone could pass
    // an account they filled themselves. Check the owner, the length
    // (KEY_ACCOUNT_LEN) and the state byte (STATE_READY at offset 0), and
    // return HeavyKeyError::KeyNotReady otherwise.
    if !key.owned_by(program_id) || key.data_len() != KEY_ACCOUNT_LEN {
        return Err(HeavyKeyError::KeyNotReady.into());
    }
    let data = key.try_borrow()?;
    if data[0] != STATE_READY {
        return Err(HeavyKeyError::KeyNotReady.into());
    }

    // TODO 2: verify. The prepared key starts at PREPARED_OFFSET (see the layout
    // at the top of this file). With `solana-ml-dsa` that is three calls:
    //   Prepared::ref_from_bytes(..)   borrow the prepared key in place
    //   Signature::ref_from_bytes(..)  borrow the 2,420 signature bytes
    //   .verify(message, signature)    pure ML-DSA-44, empty context
    // Map a failed verification to HeavyKeyError::InvalidSignature.
    let prepared = Prepared::ref_from_bytes(&data[PREPARED_OFFSET..])
        .map_err(|_| HeavyKeyError::KeyNotReady)?;
    let signature = Signature::ref_from_bytes(signature)
        .map_err(|_| HeavyKeyError::InvalidSignature)?;
    prepared
        .verify(message, signature)
        .map_err(|_| HeavyKeyError::InvalidSignature.into())
}

/// Create the key account at its PDA, store the public key and prepare the rows that fit.
fn init(program_id: &Address, accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let [payer, key, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let public_key = args.get(..PUBLIC_KEY_LEN).ok_or(ProgramError::InvalidInstructionData)?;
    check_payer(payer, key, system_program)?;

    let digest = hashv(&[public_key]);
    let (expected, bump) = Address::find_program_address(&[KEY_SEED, digest.as_ref()], program_id);
    if &expected != key.address() {
        return Err(HeavyKeyError::WrongKeyAccount.into());
    }
    if key.owned_by(program_id) {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let bump_seed = [bump];
    let seeds = [Seed::from(KEY_SEED), Seed::from(digest.as_ref()), Seed::from(&bump_seed)];
    let signer = [Signer::from(&seeds)];
    let rent = minimum_balance(MAX_GROWTH)?;
    if key.lamports() == 0 {
        CreateAccount { from: payer, to: key, lamports: rent, space: MAX_GROWTH as u64, owner: program_id }
            .invoke_signed(&signer)?;
    } else {
        // Someone sent lamports to the address first; CreateAccount refuses a funded account.
        if !key.owned_by(&SYSTEM_PROGRAM_ID) || !key.is_data_empty() {
            return Err(ProgramError::IllegalOwner);
        }
        let top = rent.saturating_sub(key.lamports());
        if top > 0 {
            Transfer { from: payer, to: key, lamports: top }.invoke()?;
        }
        Allocate { account: key, space: MAX_GROWTH as u64 }.invoke_signed(&signer)?;
        Assign { account: key, owner: program_id }.invoke_signed(&signer)?;
    }

    let mut data = key.try_borrow_mut()?;
    data[0] = STATE_PREPARING;
    data[1] = bump;
    data[HEADER_LEN..PREPARED_OFFSET].copy_from_slice(public_key);
    prepare_rows(&mut data, 0)
}

/// Grow the key account by up to 10,240 bytes and prepare the rows that now fit.
fn extend(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [payer, key, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_payer(payer, key, system_program)?;
    if !key.owned_by(program_id) {
        return Err(HeavyKeyError::WrongKeyAccount.into());
    }
    let from = key.data_len();
    if from >= KEY_ACCOUNT_LEN {
        return Err(HeavyKeyError::AlreadyPrepared.into());
    }
    if from < PREPARED_OFFSET {
        return Err(ProgramError::InvalidAccountData);
    }
    let to = KEY_ACCOUNT_LEN.min(from + MAX_GROWTH);

    let top = minimum_balance(to)?.saturating_sub(key.lamports());
    if top > 0 {
        Transfer { from: payer, to: key, lamports: top }.invoke()?;
    }
    key.resize(to)?;
    let mut data = key.try_borrow_mut()?;
    prepare_rows(&mut data, from)
}

fn check_payer(payer: &AccountView, key: &AccountView, system_program: &AccountView) -> ProgramResult {
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !key.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    Ok(())
}

/// Prepare every whole row that fits in `data` now and did not fit when it was
/// `from` bytes long. When the account is complete, write tr and mark it ready.
/// About 270k CU per row.
fn prepare_rows(data: &mut [u8], from: usize) -> ProgramResult {
    let complete = data.len() == KEY_ACCOUNT_LEN;
    let (head, prepared) = data.split_at_mut(PREPARED_OFFSET);
    let public_key =
        PublicKey::ref_from_bytes(&head[HEADER_LEN..]).map_err(|_| ProgramError::InvalidAccountData)?;

    let done = from.saturating_sub(PREPARED_OFFSET) / Prepared::ROW_BYTE_LEN;
    let fit = (prepared.len() / Prepared::ROW_BYTE_LEN).min(ROWS);
    for i in done..fit {
        let bytes = &mut prepared[i * Prepared::ROW_BYTE_LEN..(i + 1) * Prepared::ROW_BYTE_LEN];
        let row = Prepared::borrow_row_mut(bytes).map_err(|_| ProgramError::InvalidAccountData)?;
        public_key.prepare_row_into(i, row).map_err(|_| ProgramError::InvalidAccountData)?;
    }
    if complete {
        prepared[Prepared::PUBLIC_KEY_HASH_OFFSET..].copy_from_slice(&public_key.public_key_hash());
        head[0] = STATE_READY;
    }
    Ok(())
}

/// Rent-exempt minimum for `len` bytes, read from the Rent sysvar.
fn minimum_balance(len: usize) -> Result<u64, ProgramError> {
    let mut raw = [0u8; 16];
    get_sysvar(&mut raw, &RENT_ID, 0)?;
    let rate = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let threshold = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let base = (128 + len as u64).checked_mul(rate).ok_or(ProgramError::ArithmeticOverflow)?;
    match threshold {
        0x3ff0_0000_0000_0000 => Ok(base),
        0x4000_0000_0000_0000 => base.checked_mul(2).ok_or(ProgramError::ArithmeticOverflow),
        _ => Ok((base as f64 * f64::from_bits(threshold)) as u64),
    }
}
