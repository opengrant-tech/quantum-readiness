//! Solana Quantum Readiness Challenges, challenge 4: Falcon Gate (starter).
//!
//! `prove` and `register` are done. Your job is `transfer` (search for TODO).
//!
//! A gate holds lamports for one Falcon-512 key. Anyone may pay the fee and
//! submit a `transfer`; only a signature by the key opens the gate, and each
//! signature opens it once, because the signed message carries the gate's
//! nonce and the nonce moves on after every transfer.
//!
//! Gate account (PDA `["gate", sha256(public_key)]`, 1,040 bytes):
//!   [0..8]      nonce, u64 little-endian
//!   [8]         bump
//!   [9..16]     zero
//!   [16..1040]  the prepared public key (solana-falcon512's 1,024-byte NTT form)
//!
//! The verifier crate is unaudited. Devnet only.

#![no_std]

use pinocchio::{
    cpi::{set_return_data, Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::CreateAccount;
use solana_falcon512::{
    Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature, FALCON_512_PREPARED_PUBKEY_LEN,
    FALCON_512_PUBKEY_LEN, FALCON_512_SIGNATURE_LEN,
};
use solana_sha256_hasher::hashv;

/// Your builder key address (the key you passed Challenge 1 with), compiled in. Challenges 3, 4,
/// 5 and 9 all use the same `prove`.
pub const OWNER: Address = Address::from_str_const("7ah38Sgu6SGryxhk48webdNvStbMTAwQzrSQbx2CZYit");

/// Anchor instruction discriminators: sha256("global:<name>")[..8].
pub const PROVE: [u8; 8] = [0x34, 0xf6, 0x1a, 0xa1, 0xd3, 0xaa, 0x56, 0xd7];
pub const REGISTER: [u8; 8] = [0xd3, 0x7c, 0x43, 0x0f, 0xd3, 0xc2, 0xb2, 0xf0];
pub const TRANSFER: [u8; 8] = [0xa3, 0x34, 0xc8, 0xe7, 0x8c, 0x03, 0x45, 0xba];

pub const GATE_SEED: &[u8] = b"gate";
pub const MESSAGE_DOMAIN: &[u8] = b"quantum-ready:gate:";

pub const NONCE_OFFSET: usize = 0;
pub const BUMP_OFFSET: usize = 8;
pub const KEY_OFFSET: usize = 16;
pub const GATE_LEN: usize = KEY_OFFSET + FALCON_512_PREPARED_PUBKEY_LEN;

const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

#[repr(u32)]
pub enum GateError {
    /// The Falcon signature does not verify for this gate, recipient, amount and nonce.
    BadSignature = 6000,
    /// The gate account is not the PDA of this public key.
    WrongGate = 6001,
    /// This key already has a gate.
    AlreadyRegistered = 6002,
    /// The public key is not a valid Falcon-512 key.
    BadPublicKey = 6003,
    /// The gate holds less than `amount`.
    InsufficientFunds = 6004,
    /// The recipient is the gate itself.
    RecipientIsGate = 6005,
}

impl From<GateError> for ProgramError {
    fn from(e: GateError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

program_entrypoint!(process_instruction);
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
        t if t == TRANSFER => transfer(program_id, accounts, args),
        t if t == REGISTER => register(program_id, accounts, args),
        t if t == PROVE => prove(args),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// prove(nonce: [u8; 32]): return data = sha256(nonce ‖ OWNER).
fn prove(args: &[u8]) -> ProgramResult {
    let nonce = args.get(..32).ok_or(ProgramError::InvalidInstructionData)?;
    set_return_data(hashv(&[nonce, OWNER.as_ref()]).as_ref());
    Ok(())
}

/// register(public_key: [u8; 897])
/// accounts: 0 payer (signer, writable), 1 gate (writable), 2 system program.
fn register(program_id: &Address, accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let [payer, gate, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let public_key: &[u8; FALCON_512_PUBKEY_LEN] =
        args.try_into().map_err(|_| ProgramError::InvalidInstructionData)?;
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !gate.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let key_hash = hashv(&[public_key.as_ref()]);
    let (expected, bump) = Address::find_program_address(&[GATE_SEED, key_hash.as_ref()], program_id);
    if gate.address() != &expected {
        return Err(GateError::WrongGate.into());
    }
    if gate.lamports() != 0 || !gate.owned_by(&SYSTEM_PROGRAM_ID) {
        // Already a gate (or someone funded the address before it was registered).
        return Err(GateError::AlreadyRegistered.into());
    }

    // Decode the key and do its NTT once, here, so every transfer can skip it.
    let prepared = prepare(public_key)?;

    let bump_seed = [bump];
    let seeds = [Seed::from(GATE_SEED), Seed::from(key_hash.as_ref()), Seed::from(&bump_seed)];
    CreateAccount {
        from: payer,
        to: gate,
        lamports: Rent::get()?.try_minimum_balance(GATE_LEN)?,
        space: GATE_LEN as u64,
        owner: program_id,
    }
    .invoke_signed(&[Signer::from(&seeds)])?;

    // SAFETY: no other borrow of the gate's data is alive; it has GATE_LEN bytes.
    let d = unsafe { gate.borrow_unchecked_mut() };
    d[NONCE_OFFSET..NONCE_OFFSET + 8].copy_from_slice(&0u64.to_le_bytes());
    d[BUMP_OFFSET] = bump;
    d[KEY_OFFSET..GATE_LEN].copy_from_slice(prepared.as_bytes());
    Ok(())
}

/// Kept out of line: the prepared key and the crate's scratch space need their own stack frame.
#[inline(never)]
fn prepare(public_key: &[u8; FALCON_512_PUBKEY_LEN]) -> Result<Falcon512PreparedPubkey, ProgramError> {
    Falcon512Pubkey::<false>::from_ref(public_key)
        .try_prepare_pubkey()
        .map_err(|_| GateError::BadPublicKey.into())
}

/// transfer(amount: u64, signature: [u8; 666])
/// accounts: 0 gate (writable), 1 recipient (writable).
fn transfer(program_id: &Address, accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let [gate, recipient, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != 8 + FALCON_512_SIGNATURE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount_le: &[u8; 8] = args[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?;
    let signature: &[u8; FALCON_512_SIGNATURE_LEN] =
        args[8..].try_into().map_err(|_| ProgramError::InvalidInstructionData)?;
    let amount = u64::from_le_bytes(*amount_le);

    if !gate.owned_by(program_id) || gate.data_len() != GATE_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    if !gate.is_writable() || !recipient.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if gate.address() == recipient.address() {
        return Err(GateError::RecipientIsGate.into());
    }

    // TODO 1: read the gate's current nonce (u64 LE at NONCE_OFFSET).
    let nonce = {
        let d = unsafe { gate.borrow_unchecked() };
        let nonce = u64::from_le_bytes(d[NONCE_OFFSET..NONCE_OFFSET + 8].try_into().unwrap());

        // TODO 2: rebuild the message the key signed.
        let digest = hashv(&[
            MESSAGE_DOMAIN,
            gate.address().as_ref(),
            recipient.address().as_ref(),
            &amount.to_le_bytes(),
            &nonce.to_le_bytes(),
        ]);

        // TODO 3: verify against the prepared key stored in the gate.
        let prepared = Falcon512PreparedPubkey::<false>::try_from_slice(&d[KEY_OFFSET..GATE_LEN])?;
        if !Falcon512Signature::from_ref(signature).verify_with_prepared(digest.as_ref(), prepared) {
            return Err(GateError::BadSignature.into());
        }
        nonce
    };

    // TODO 4: move the nonce on (nonce + 1).
    let next = nonce.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    unsafe {
        gate.borrow_unchecked_mut()[NONCE_OFFSET..NONCE_OFFSET + 8].copy_from_slice(&next.to_le_bytes());
    }

    // TODO 5: move `amount` lamports from the gate to the recipient.
    let gate_lamports = gate.lamports();
    if gate_lamports < amount {
        return Err(GateError::InsufficientFunds.into());
    }
    let recipient_lamports = recipient
        .lamports()
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    gate.set_lamports(gate_lamports - amount);
    recipient.set_lamports(recipient_lamports);
    Ok(())
}
