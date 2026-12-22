//! SLH-DSA-SHA2-128s verification (FIPS 205), pure SLH-DSA with an empty context.
//!
//! The constants, the signature layout and the address helpers are done. The seven TODOs are the
//! verifier, in the order `verify` needs them. `cargo test` runs a known-answer test per stage
//! (tests/kat.rs), so you can get each one right before moving on.
//!
//! FIPS 205: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
//!
//! Parameters (Table 2): n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg w = 4, m = 30.
//! Every hash is SHA-256, so on chain each one is a single `sol_sha256` syscall
//! (`solana_sha256_hasher::hashv(&[a, b, c])` hashes the concatenation of its slices).
//!
//! Signature layout (7,856 bytes):
//!   [0..16)          R, the randomizer
//!   [16..2928)       FORS: 14 trees x (secret value 16 + auth path 12 x 16) = 14 x 208
//!   [2928..7856)     hypertree: 7 layers x (WOTS+ 35 x 16 + auth path 9 x 16) = 7 x 704
//!
//! The SHA2 hashes for category 1 (section 11.2.1):
//!   F / H / T_l(PK.seed, ADRS, M) = Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || M))
//!   H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), 30)
//! and pure SLH-DSA with an empty context signs M = 0x00 || 0x00 || message (Algorithm 22).

#[allow(unused_imports)]
use solana_sha256_hasher::hashv;

pub const N: usize = 16;
pub const K: usize = 14;
pub const A: usize = 12;
pub const D: usize = 7;
pub const HP: usize = 9;
pub const WOTS_LEN: usize = 35;

pub const FORS_TREE_BYTES: usize = (1 + A) * N; // 208
pub const FORS_BYTES: usize = K * FORS_TREE_BYTES; // 2,912
pub const XMSS_BYTES: usize = (WOTS_LEN + HP) * N; // 704
pub const SIG_BYTES: usize = N + FORS_BYTES + D * XMSS_BYTES; // 7,856
pub const HT_OFFSET: usize = N + FORS_BYTES; // 2,928

/// FIPS 205 address types (section 4.2).
pub const WOTS_HASH: u8 = 0;
pub const WOTS_PK: u8 = 1;
pub const TREE: u8 = 2;
pub const FORS_TREE: u8 = 3;
pub const FORS_ROOTS: u8 = 4;

/// Compressed address ADRSc (section 11.2), 22 bytes, big-endian words:
///   [0]       layer address (1 byte)
///   [1..9)    tree address (8 bytes)
///   [9]       type (1 byte)
///   [10..14)  key pair address
///   [14..18)  chain address / tree height
///   [18..22)  hash address / tree index
pub type Adrs = [u8; 22];

#[inline(always)]
pub fn set_layer(a: &mut Adrs, layer: u8) {
    a[0] = layer;
}
#[inline(always)]
pub fn set_tree(a: &mut Adrs, tree: u64) {
    a[1..9].copy_from_slice(&tree.to_be_bytes());
}
/// `setTypeAndClear`: sets the type and zeroes the last 12 bytes.
#[inline(always)]
pub fn set_type_and_clear(a: &mut Adrs, t: u8) {
    a[9] = t;
    a[10..22].fill(0);
}
#[inline(always)]
pub fn set_keypair(a: &mut Adrs, kp: u32) {
    a[10..14].copy_from_slice(&kp.to_be_bytes());
}
/// Chain address (WOTS+) and tree height (trees) share these bytes.
#[inline(always)]
pub fn set_chain_or_height(a: &mut Adrs, v: u32) {
    a[14..18].copy_from_slice(&v.to_be_bytes());
}
/// Hash address (WOTS+) and tree index (trees) share these bytes.
#[inline(always)]
pub fn set_hash_or_index(a: &mut Adrs, v: u32) {
    a[18..22].copy_from_slice(&v.to_be_bytes());
}

/// `PK.seed || 0^48`: the first SHA-256 block of every tweakable hash.
pub struct Ctx {
    seed_block: [u8; 64],
}

impl Ctx {
    pub fn new(pk_seed: &[u8]) -> Self {
        let mut seed_block = [0u8; 64];
        seed_block[..N].copy_from_slice(&pk_seed[..N]);
        Ctx { seed_block }
    }

    /// TODO 1 (section 11.2.1): F, H and T_l are all
    /// Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || input)). `self.seed_block` is the first part.
    /// Test: `cargo test stage_1`.
    pub fn thash(&self, adrs: &Adrs, input: &[u8]) -> [u8; N] {
        let h = hashv(&[&self.seed_block[..], &adrs[..], input]);
        let mut out = [0u8; N];
        out.copy_from_slice(&h.as_ref()[..N]);
        out
    }

    /// H over two 16-byte nodes, left then right (the same hash, input = left || right).
    pub fn thash2(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> [u8; N] {
        let mut both = [0u8; 2 * N];
        both[..N].copy_from_slice(&left[..N]);
        both[N..].copy_from_slice(&right[..N]);
        self.thash(adrs, &both)
    }
}

/// Algorithm 4 `base_2b`: k big-endian b-bit integers from the start of `x`.
fn base_2b(x: &[u8], b: usize, k: usize) -> [u32; K] {
    let mut out = [0u32; K];
    let mut bit = 0usize;
    for i in 0..k {
        let mut v = 0u32;
        for _ in 0..b {
            v = (v << 1) | (((x[bit >> 3] >> (7 - (bit & 7))) & 1) as u32);
            bit += 1;
        }
        out[i] = v;
    }
    out
}

/// TODO 2 (section 11.2.1, H_msg; Algorithm 22 for M'): the 30-byte message digest for pure
/// SLH-DSA with an empty context, M' = 0x00 || 0x00 || message. `pk` is PK.seed || PK.root.
/// MGF1 with a 30-byte output is one SHA-256 block: SHA-256(seed || 0x00000000), truncated.
/// Test: `cargo test stage_2`.
pub fn h_msg(r: &[u8], pk: &[u8; 32], message: &[u8]) -> [u8; 30] {
    // M' = 0x00 || 0x00 || message (pure SLH-DSA, empty context)
    let d = hashv(&[r, &pk[..N], &pk[N..], &[0u8, 0u8], message]);
    // MGF1(seed = R || PK.seed || D, 30) = SHA-256(seed || 0x00000000)[..30]
    let mgf = hashv(&[r, &pk[..N], d.as_ref(), &[0u8, 0, 0, 0]]);
    let mut out = [0u8; 30];
    out.copy_from_slice(&mgf.as_ref()[..30]);
    out
}

/// TODO 3 (Algorithm 20, lines 7 to 10): split the digest into 21 bytes of FORS message,
/// the tree index (next 7 bytes, big-endian, keep the low 54 bits) and the leaf index
/// (last 2 bytes, big-endian, keep the low 9 bits). Test: `cargo test stage_2`.
pub fn split_digest(digest: &[u8; 30]) -> ([u8; 21], u64, u32) {
    let mut md = [0u8; 21];
    md.copy_from_slice(&digest[..21]);
    // 54-bit tree index: big-endian in digest[21..28]
    let mut tb = [0u8; 8];
    tb[1..].copy_from_slice(&digest[21..28]);
    let tree = u64::from_be_bytes(tb) & ((1u64 << 54) - 1);
    // 9-bit leaf index: last 2 bytes, big-endian
    let leaf = (((digest[28] as u32) << 8) | digest[29] as u32) & 0x1ff;
    (md, tree, leaf)
}

/// TODO 4 (Algorithm 17 `fors_pkFromSig`, with Algorithm 4 `base_2b`): the FORS public key.
///   - indices = base_2b(md, 12, 14): fourteen 12-bit big-endian numbers read from md
///   - ADRS: tree = `tree`, type FORS_TREE, key pair = `leaf`
///   - for each tree i: leaf node = F(secret value) at height 0, index (i << 12) | idx;
///     then 12 levels up the auth path: height j + 1, index halves each level, and the node
///     goes on the left when bit j of idx is 0
///   - the public key: T_14 over the 14 roots, type FORS_ROOTS (cleared), key pair = `leaf`
/// Test: `cargo test stage_3`.
pub fn fors_pk_from_sig(ctx: &Ctx, sig_fors: &[u8], md: &[u8; 21], tree: u64, leaf: u32) -> [u8; N] {
    let idxs = base_2b(md, A, K);
    let mut adrs: Adrs = [0u8; 22];
    set_tree(&mut adrs, tree);
    set_type_and_clear(&mut adrs, FORS_TREE);
    set_keypair(&mut adrs, leaf);
    let mut roots = [0u8; K * N];
    for i in 0..K {
        let tree_idx = ((i as u32) << A) | idxs[i];
        let base = i * FORS_TREE_BYTES;
        set_chain_or_height(&mut adrs, 0);
        set_hash_or_index(&mut adrs, tree_idx);
        let mut node = ctx.thash(&adrs, &sig_fors[base..base + N]);
        for j in 0..A {
            set_chain_or_height(&mut adrs, (j + 1) as u32);
            set_hash_or_index(&mut adrs, tree_idx >> (j + 1));
            let auth = &sig_fors[base + (1 + j) * N..base + (2 + j) * N];
            node = if (tree_idx >> j) & 1 == 0 {
                ctx.thash2(&adrs, &node, auth)
            } else {
                ctx.thash2(&adrs, auth, &node)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    let mut radrs: Adrs = [0u8; 22];
    set_tree(&mut radrs, tree);
    set_type_and_clear(&mut radrs, FORS_ROOTS);
    set_keypair(&mut radrs, leaf);
    ctx.thash(&radrs, &roots)
}

/// TODO 5 (Algorithm 8 lines 1 to 9, Algorithm 4 `base_2b`): the 35 base-16 digits a WOTS+
/// key signs: 32 nibbles of `msg` (high nibble first), then the checksum
/// csum = sum(15 - digit), shifted left by 4, written as 3 nibbles. Test: `cargo test stage_4`.
pub fn wots_digits(msg: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut d = [0u8; WOTS_LEN];
    for i in 0..N {
        d[2 * i] = msg[i] >> 4;
        d[2 * i + 1] = msg[i] & 0x0f;
    }
    let mut csum: u32 = 0;
    for i in 0..2 * N {
        csum += 15 - d[i] as u32;
    }
    d[32] = ((csum >> 8) & 0x0f) as u8;
    d[33] = ((csum >> 4) & 0x0f) as u8;
    d[34] = (csum & 0x0f) as u8;
    d
}

/// TODO 6 (Algorithm 8 `wots_pkFromSig`, Algorithm 5 `chain`, Algorithm 11 `xmss_pkFromSig`):
/// the root of one XMSS tree, given the 704 bytes of its layer and the node it signs.
///   - WOTS+: ADRS layer, tree, type WOTS_HASH, key pair = `leaf`; chain i (chain address i)
///     starts from signature value i and is hashed from step digits[i] up to step 14
///     (hash address = the step), so it ends at step 15
///   - the WOTS+ public key: T_35 over the 35 chain ends, type WOTS_PK (cleared), key pair = `leaf`
///   - then 9 levels up the auth path: type TREE (cleared), height j + 1, index = leaf >> (j + 1),
///     node on the left when bit j of `leaf` is 0
/// Test: `cargo test stage_5`.
pub fn xmss_root_from_sig(ctx: &Ctx, sig_xmss: &[u8], msg: &[u8; N], layer: u8, tree: u64, leaf: u32) -> [u8; N] {
    let digits = wots_digits(msg);
    let mut adrs: Adrs = [0u8; 22];
    set_layer(&mut adrs, layer);
    set_tree(&mut adrs, tree);
    set_type_and_clear(&mut adrs, WOTS_HASH);
    set_keypair(&mut adrs, leaf);
    let mut pk = [0u8; WOTS_LEN * N];
    for i in 0..WOTS_LEN {
        set_chain_or_height(&mut adrs, i as u32);
        let mut node: [u8; N] = sig_xmss[i * N..(i + 1) * N].try_into().unwrap();
        for j in digits[i] as usize..15 {
            set_hash_or_index(&mut adrs, j as u32);
            node = ctx.thash(&adrs, &node);
        }
        pk[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    // WOTS+ public key: T_35 over the chain ends
    set_type_and_clear(&mut adrs, WOTS_PK);
    set_keypair(&mut adrs, leaf);
    let mut node = ctx.thash(&adrs, &pk);

    // 9 levels up the auth path
    set_type_and_clear(&mut adrs, TREE);
    for j in 0..HP {
        set_chain_or_height(&mut adrs, (j + 1) as u32);
        set_hash_or_index(&mut adrs, leaf >> (j + 1));
        let auth = &sig_xmss[(WOTS_LEN + j) * N..(WOTS_LEN + j + 1) * N];
        node = if (leaf >> j) & 1 == 0 {
            ctx.thash2(&adrs, &node, auth)
        } else {
            ctx.thash2(&adrs, auth, &node)
        };
    }
    node
}

/// Algorithm 20 `slh_verify_internal`. The first half is done: H_msg, the split, FORS.
/// TODO 7 (Algorithm 13 `ht_verify`) is the hypertree loop. Test: `cargo test stage_6`.
pub fn verify(pk: &[u8; 32], message: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_BYTES {
        return false;
    }
    let ctx = Ctx::new(&pk[..N]);
    let digest = h_msg(&sig[..N], pk, message);
    let (md, tree, leaf) = split_digest(&digest);
    let fors = fors_pk_from_sig(&ctx, &sig[N..HT_OFFSET], &md, tree, leaf);

    // TODO 7: climb the seven layers.
    let mut node = fors;
    let mut tree = tree;
    let mut leaf = leaf;
    for layer in 0..D {
        let off = HT_OFFSET + layer * XMSS_BYTES;
        node = xmss_root_from_sig(&ctx, &sig[off..off + XMSS_BYTES], &node, layer as u8, tree, leaf);
        leaf = (tree & 0x1ff) as u32;
        tree >>= 9;
    }
    node == pk[N..]
}
