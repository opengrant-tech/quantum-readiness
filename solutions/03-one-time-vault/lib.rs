//! Solana Quantum Readiness Challenges, challenge 3: One-Time Vault.
//!
//! A vault that pays out once, against a Winternitz one-time signature, and
//! then burns the key.
//!
//! STARTER: `prove` and `open` work. Put your builder key in OWNER, then finish
//! `spend` (the TODOs at the bottom of this file).
//!
//! Instructions (Anchor discriminators, sha256("global:<name>")[..8]):
//!   prove(nonce: [u8; 32])                      no accounts
//!   open(public_key: [u8; 41], amount: u64)     payer (signer, w), vault (w), system program
//!   spend(signature: [u8; 849])                 vault (w), recipient (w)
//!
//! Vault: PDA ["vault", sha256(public_key)]. Layout (51 bytes, this program's choice):
//!   [0]       state: 1 = open, 2 = spent (a spent vault stays, so the key stays burned)
//!   [1]       bump
//!   [2..10]   amount (u64, little-endian)
//!   [10..51]  public key (Winternitz verifying key: leaf[23] ‖ parameter[18])
//!
//! The signed message is the 32-byte digest
//!   sha256("quantum-ready:vault:" ‖ vault_address ‖ recipient_address)
//! verified with `solana_winternitz::VerifyingKey::verify(&digest, &signature)`.
//!
//! solana-winternitz is unaudited. Devnet only.

#![no_std]

use pinocchio::{
    cpi::{set_return_data, Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use solana_sha256_hasher::hashv;
use solana_winternitz::{Signature, VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// TODO 0: your builder key address (the key you passed Challenge 1 with), compiled into the
/// program. `solana address -k ~/.config/quantum-ready/builder-keypair.json` prints it.
/// `prove` returns sha256(nonce ‖ OWNER).
pub const OWNER: Address = Address::from_str_const("7ah38Sgu6SGryxhk48webdNvStbMTAwQzrSQbx2CZYit");

pub const VAULT_SEED: &[u8] = b"vault";
pub const MESSAGE_PREFIX: &[u8] = b"quantum-ready:vault:";

/// sha256("global:<name>")[..8]
pub const PROVE: [u8; 8] = [0x34, 0xf6, 0x1a, 0xa1, 0xd3, 0xaa, 0x56, 0xd7];
pub const OPEN: [u8; 8] = [0xe4, 0xdc, 0x9b, 0x47, 0xc7, 0xbd, 0x3c, 0x2d];
pub const SPEND: [u8; 8] = [0xf2, 0xcd, 0xff, 0x57, 0x65, 0xd9, 0xf5, 0x39];

pub const VAULT_LEN: usize = 10 + PUBLIC_KEY_LEN;
pub const STATE_OPEN: u8 = 1;
pub const STATE_SPENT: u8 = 2;

const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

#[repr(u32)]
pub enum VaultError {
    /// The signature does not verify for this vault and recipient.
    InvalidSignature = 6000,
    /// The vault has already paid out: its key is burned.
    AlreadySpent = 6001,
    /// `open` for a key whose vault already exists (open or spent).
    VaultExists = 6002,
    /// The account is not a vault of this program.
    NotAVault = 6003,
    /// The vault address is not ["vault", sha256(public_key)].
    WrongVaultAddress = 6004,
    ZeroAmount = 6005,
    /// The starter's spend is a TODO.
    NotImplemented = 6099,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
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
        t if t == SPEND => spend(program_id, accounts, args),
        t if t == OPEN => open(program_id, accounts, args),
        t if t == PROVE => prove(args),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Return data = sha256(nonce ‖ OWNER).
fn prove(args: &[u8]) -> ProgramResult {
    if args.len() != 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let digest = hashv(&[args, OWNER.as_ref()]);
    set_return_data(digest.as_ref());
    Ok(())
}

fn open(program_id: &Address, accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let [payer, vault, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != PUBLIC_KEY_LEN + 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (public_key, amount) = args.split_at(PUBLIC_KEY_LEN);
    let amount = u64::from_le_bytes(amount.try_into().unwrap());
    if amount == 0 {
        return Err(VaultError::ZeroAmount.into());
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !vault.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    // A vault, open or spent, is never re-created: a burned key stays burned.
    if vault.owned_by(program_id) {
        return Err(VaultError::VaultExists.into());
    }

    let key_hash = hashv(&[public_key]);
    let (expected, bump) = Address::find_program_address(&[VAULT_SEED, key_hash.as_ref()], program_id);
    if &expected != vault.address() {
        return Err(VaultError::WrongVaultAddress.into());
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(VAULT_SEED),
        Seed::from(key_hash.as_ref()),
        Seed::from(&bump_seed),
    ];
    let signer = [Signer::from(&seeds)];
    let rent = Rent::get()?.try_minimum_balance(VAULT_LEN)?;
    let total = rent.checked_add(amount).ok_or(ProgramError::ArithmeticOverflow)?;

    if vault.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: vault,
            lamports: total,
            space: VAULT_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&signer)?;
    } else {
        // Someone sent lamports to the address first; CreateAccount refuses a
        // funded account, so top up, allocate and assign instead.
        if !vault.owned_by(&SYSTEM_PROGRAM_ID) || !vault.is_data_empty() {
            return Err(VaultError::VaultExists.into());
        }
        let top_up = total.saturating_sub(vault.lamports());
        if top_up > 0 {
            Transfer { from: payer, to: vault, lamports: top_up }.invoke()?;
        }
        Allocate { account: vault, space: VAULT_LEN as u64 }.invoke_signed(&signer)?;
        Assign { account: vault, owner: program_id }.invoke_signed(&signer)?;
    }

    // SAFETY: no other borrow of the vault's data is alive, and it now has VAULT_LEN bytes.
    let d = unsafe { vault.borrow_unchecked_mut() };
    d[0] = STATE_OPEN;
    d[1] = bump;
    d[2..10].copy_from_slice(&amount.to_le_bytes());
    d[10..VAULT_LEN].copy_from_slice(public_key);
    Ok(())
}

fn spend(program_id: &Address, accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let [vault, recipient, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != SIGNATURE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    if !vault.is_writable() || !recipient.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if vault.address() == recipient.address() {
        return Err(ProgramError::InvalidArgument);
    }
    if !vault.owned_by(program_id) || vault.data_len() != VAULT_LEN {
        return Err(VaultError::NotAVault.into());
    }

    let amount = {
        // SAFETY: no mutable borrow of the vault's data is alive.
        let d = unsafe { vault.borrow_unchecked() };
        // TODO 1: refuse a vault that has already paid out
        if d[0] != STATE_OPEN {
            return Err(VaultError::AlreadySpent.into());
        }
        let amount = u64::from_le_bytes(d[2..10].try_into().unwrap());
        let public_key = &d[10..VAULT_LEN];

        // TODO 2: the 32-byte message the key signed
        let digest = hashv(&[MESSAGE_PREFIX, vault.address().as_ref(), recipient.address().as_ref()]);
        let digest: &[u8; 32] = digest.as_ref().try_into().unwrap();

        // TODO 3: verify the 849-byte signature against the vault's public key
        let key = VerifyingKey::ref_from_bytes(public_key).map_err(|_| VaultError::NotAVault)?;
        let signature = Signature::ref_from_bytes(args).map_err(|_| VaultError::InvalidSignature)?;
        key.verify(digest, signature).map_err(|_| VaultError::InvalidSignature)?;
        amount
    };

    // TODO 4: move `amount` lamports from the vault to the recipient, leave the rent in the vault
    vault.set_lamports(vault.lamports() - amount);
    recipient.set_lamports(recipient.lamports() + amount);

    // TODO 5: burn the key (do not close the vault)
    unsafe { vault.borrow_unchecked_mut()[0] = STATE_SPENT };
    Ok(())
}
