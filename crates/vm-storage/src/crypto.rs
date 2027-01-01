//! Pure-Rust cryptographic primitives for IsoVM storage, snapshots, and RAM locking.
//!
//! - **AEAD:** AES-256-GCM (256-bit key, 96-bit nonce, 128-bit authentication tag)
//! - **KDF:** Argon2id v19 (`m_cost = 19456` KiB, `t_cost = 2`, `p_cost = 1`, 16-byte salt)
//! - **Zeroization:** `zeroize` (`Zeroize` + `ZeroizeOnDrop` with volatile writes & compiler fence)
//! - **CSPRNG:** OS `getrandom` on native targets; host-fed AES-256-CTR DRBG on `wasm32`
//!   (preserving the zero-import Wasm C-ABI and never falling back to a weak seed).

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::generic_array::GenericArray;
use aes_gcm::aes::cipher::BlockEncrypt;
use aes_gcm::aes::Aes256;
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::StorageError;

/// Magic bytes for the `ISOENC\0\0` authenticated encryption envelope (used for `.isosnap`
/// and locked in-memory VM state).
pub const ISOENC_MAGIC: [u8; 8] = *b"ISOENC\0\0";
/// Current `ISOENC\0\0` envelope format version.
pub const ISOENC_VERSION: u32 = 1;
/// Fixed byte length of the `ISOENC\0\0` unencrypted header (authenticated as AEAD AAD).
pub const ISOENC_HEADER_LEN: usize = 56;
/// KDF identifier for Argon2id v19.
pub const KDF_ID_ARGON2ID: u32 = 1;

/// Default OWASP Argon2id memory cost (19 MiB = 19456 KiB).
pub const DEFAULT_ARGON2_M_COST: u32 = 19_456;
/// Default OWASP Argon2id iteration count.
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
/// Default OWASP Argon2id parallelism factor.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Salt length in bytes (128 bits).
pub const SALT_LEN: usize = 16;
/// AES-256-GCM nonce length in bytes (96 bits).
pub const NONCE_LEN: usize = 12;
/// AES-256 key length in bytes (256 bits).
pub const KEY_LEN: usize = 32;
/// AES-256-GCM authentication tag length in bytes (128 bits).
pub const TAG_LEN: usize = 16;

/// Minimum host entropy bytes required before the Wasm CTR-DRBG permits key/nonce generation.
pub const MIN_ENTROPY_BYTES: usize = 32;

const MAX_ARGON2_M_COST: u32 = 1_048_576; // 1 GiB safety cap against DoS headers
const MAX_ARGON2_T_COST: u32 = 64;
const MAX_ARGON2_P_COST: u32 = 16;

/// Stored key derivation function parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub kdf_id: u32,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// OWASP recommended Argon2id v19 defaults (`m=19456 KiB`, `t=2`, `p=1`).
    pub const fn default_argon2id() -> Self {
        Self {
            kdf_id: KDF_ID_ARGON2ID,
            m_cost: DEFAULT_ARGON2_M_COST,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }

    /// Validates that KDF parameters are supported and within safe resource limits.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.kdf_id != KDF_ID_ARGON2ID {
            return Err(StorageError::Crypto(format!(
                "unsupported KDF id {} (expected {} = Argon2id)",
                self.kdf_id, KDF_ID_ARGON2ID
            )));
        }
        if self.m_cost < 8 || self.m_cost > MAX_ARGON2_M_COST {
            return Err(StorageError::Crypto(format!(
                "invalid Argon2id m_cost {} (allowed 8..={MAX_ARGON2_M_COST})",
                self.m_cost
            )));
        }
        if self.t_cost == 0 || self.t_cost > MAX_ARGON2_T_COST {
            return Err(StorageError::Crypto(format!(
                "invalid Argon2id t_cost {} (allowed 1..={MAX_ARGON2_T_COST})",
                self.t_cost
            )));
        }
        if self.p_cost == 0 || self.p_cost > MAX_ARGON2_P_COST {
            return Err(StorageError::Crypto(format!(
                "invalid Argon2id p_cost {} (allowed 1..={MAX_ARGON2_P_COST})",
                self.p_cost
            )));
        }
        if self.m_cost < 8 * self.p_cost {
            return Err(StorageError::Crypto(format!(
                "invalid Argon2id m_cost {} < 8 * p_cost ({})",
                self.m_cost, self.p_cost
            )));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::default_argon2id()
    }
}

/// A 256-bit symmetric key that automatically zeroizes on drop and redacts `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Wraps raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random 256-bit key from the active CSPRNG.
    pub fn generate() -> Result<Self, StorageError> {
        let mut bytes = [0u8; KEY_LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Exposes the raw 32-byte key slice.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Parsed unencrypted header of an `ISOENC\0\0` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoEncHeader {
    pub version: u32,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

/// AES-256-CTR DRBG (SP 800-90A style) fed by host CSPRNG entropy (`isovm_feed_entropy`).
///
/// Used on `wasm32-unknown-unknown` to preserve a zero-import C-ABI while still providing
/// cryptographically strong key/nonce generation. Refuses to generate output until at least
/// [`MIN_ENTROPY_BYTES`] bytes of host entropy have been supplied.
pub struct CtrDrbg {
    key: [u8; KEY_LEN],
    counter: u128,
    entropy_bytes: usize,
}

impl CtrDrbg {
    pub const fn new() -> Self {
        Self {
            key: [0u8; KEY_LEN],
            counter: 0,
            entropy_bytes: 0,
        }
    }

    /// Returns `true` if enough host entropy has been supplied.
    pub fn is_seeded(&self) -> bool {
        self.entropy_bytes >= MIN_ENTROPY_BYTES
    }

    /// Mixes host-provided CSPRNG entropy into the DRBG state.
    pub fn reseed(&mut self, seed: &[u8]) {
        if seed.is_empty() {
            return;
        }
        // Absorb arbitrary-length seed in 48-byte (key + counter) chunks.
        for chunk in seed.chunks(48) {
            self.update(chunk);
        }
        self.entropy_bytes = self.entropy_bytes.saturating_add(seed.len());
    }

    /// Generates `dest.len()` cryptographically strong pseudorandom bytes and rekeys for
    /// backtracking resistance.
    pub fn generate(&mut self, dest: &mut [u8]) -> Result<(), StorageError> {
        if !self.is_seeded() {
            return Err(StorageError::Crypto(format!(
                "CSPRNG entropy pool not seeded ({} / {MIN_ENTROPY_BYTES} bytes); call isovm_feed_entropy first",
                self.entropy_bytes
            )));
        }
        if dest.is_empty() {
            return Ok(());
        }

        let cipher = Aes256::new(GenericArray::from_slice(&self.key));
        let mut out_pos = 0usize;
        while out_pos < dest.len() {
            self.counter = self.counter.wrapping_add(1);
            let mut block = GenericArray::from(self.counter.to_be_bytes());
            cipher.encrypt_block(&mut block);
            let take = (dest.len() - out_pos).min(16);
            dest[out_pos..out_pos + take].copy_from_slice(&block[..take]);
            block.as_mut_slice().zeroize();
            out_pos += take;
        }

        // Backtracking resistance: immediately ratchet internal key and counter.
        self.update(&[]);
        Ok(())
    }

    /// Zeroizes all internal DRBG state and marks the pool unseeded.
    pub fn reset_and_zeroize(&mut self) {
        self.key.zeroize();
        self.counter.zeroize();
        self.entropy_bytes = 0;
    }

    fn update(&mut self, provided_data: &[u8]) {
        let cipher = Aes256::new(GenericArray::from_slice(&self.key));
        let mut temp = [0u8; 48];
        for i in 0..3 {
            self.counter = self.counter.wrapping_add(1);
            let mut block = GenericArray::from(self.counter.to_be_bytes());
            cipher.encrypt_block(&mut block);
            temp[i * 16..(i + 1) * 16].copy_from_slice(block.as_slice());
            block.as_mut_slice().zeroize();
        }
        for (dst, &src) in temp.iter_mut().zip(provided_data.iter()) {
            *dst ^= src;
        }
        self.key.copy_from_slice(&temp[0..32]);
        let mut ctr_bytes = [0u8; 16];
        ctr_bytes.copy_from_slice(&temp[32..48]);
        self.counter = u128::from_be_bytes(ctr_bytes);
        ctr_bytes.zeroize();
        temp.zeroize();
    }
}

impl Default for CtrDrbg {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for CtrDrbg {
    fn drop(&mut self) {
        self.reset_and_zeroize();
    }
}

static ENTROPY_POOL: Mutex<CtrDrbg> = Mutex::new(CtrDrbg::new());

/// Feeds host-supplied CSPRNG entropy into IsoVM's internal AES-256-CTR DRBG.
///
/// Required on `wasm32-unknown-unknown` before any encryption operation (`crypto.getRandomValues`
/// in browsers, `secrets.token_bytes` in Python). On native targets OS `getrandom` is always used
/// directly, while this function also updates the DRBG for cross-target parity.
pub fn feed_entropy(seed: &[u8]) -> Result<(), StorageError> {
    if seed.is_empty() {
        return Err(StorageError::Crypto("entropy seed must not be empty".into()));
    }
    let mut pool = ENTROPY_POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.reseed(seed);
    Ok(())
}

/// Returns `true` if the internal host-fed entropy pool has received at least [`MIN_ENTROPY_BYTES`].
pub fn is_entropy_seeded() -> bool {
    let pool = ENTROPY_POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.is_seeded()
}

/// Zeroizes and resets the internal host-fed entropy pool.
pub fn zeroize_entropy_pool() {
    let mut pool = ENTROPY_POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.reset_and_zeroize();
}

/// Fills `dest` with cryptographically secure random bytes.
///
/// - **Native (`not(wasm32)`):** OS CSPRNG via `getrandom::getrandom()`.
/// - **WebAssembly (`wasm32`):** Host-fed AES-256-CTR DRBG (`feed_entropy`). Fails with an error
///   if host entropy has not been supplied; never falls back to a weak seed.
pub fn fill_random(dest: &mut [u8]) -> Result<(), StorageError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        getrandom::getrandom(dest)
            .map_err(|e| StorageError::Crypto(format!("OS CSPRNG failure: {e}")))?;
        Ok(())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let mut pool = ENTROPY_POOL.lock().unwrap_or_else(|e| e.into_inner());
        pool.generate(dest)
    }
}

/// Derives a 256-bit [`SecretKey`] from `passphrase` and `salt` using Argon2id v19.
pub fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<SecretKey, StorageError> {
    if passphrase.is_empty() {
        return Err(StorageError::Crypto("passphrase must not be empty".into()));
    }
    params.validate()?;
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| StorageError::Crypto(format!("invalid Argon2id parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| StorageError::Crypto(format!("Argon2id key derivation failed: {e}")))?;
    Ok(SecretKey::from_bytes(key))
}

/// Encrypts `plaintext` with AES-256-GCM under `key`, `nonce`, and additional authenticated data `aad`.
/// Returns `ciphertext || tag[16]`.
pub fn aead_encrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key.as_bytes()));
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher
        .encrypt(Nonce::from_slice(nonce), payload)
        .map_err(|_| StorageError::Crypto("AES-256-GCM encryption failed".into()))
}

/// Decrypts and authenticates `ciphertext_and_tag` with AES-256-GCM under `key`, `nonce`, and `aad`.
pub fn aead_decrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE_LEN],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    if ciphertext_and_tag.len() < TAG_LEN {
        return Err(StorageError::AuthenticationFailed);
    }
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key.as_bytes()));
    let payload = Payload {
        msg: ciphertext_and_tag,
        aad,
    };
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), payload)
        .map_err(|_| StorageError::AuthenticationFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Returns `true` if `bytes` begins with the `ISOENC\0\0` magic header.
pub fn is_isoenc_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= ISOENC_MAGIC.len() && bytes[..8] == ISOENC_MAGIC
}

/// Returns `true` if the file at `path` begins with the `ISOENC\0\0` magic header.
pub fn is_isoenc_file(path: impl AsRef<Path>) -> Result<bool, StorageError> {
    let mut file = File::open(path.as_ref())?;
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == ISOENC_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(StorageError::Io(e)),
    }
}

/// Parses and validates the 56-byte `ISOENC\0\0` header without decrypting the payload.
pub fn inspect_envelope_header(bytes: &[u8]) -> Result<IsoEncHeader, StorageError> {
    if bytes.len() < ISOENC_HEADER_LEN {
        return Err(StorageError::CorruptImage(format!(
            "ISOENC envelope too small ({} bytes, minimum {ISOENC_HEADER_LEN})",
            bytes.len()
        )));
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&bytes[0..8]);
    if magic != ISOENC_MAGIC {
        return Err(StorageError::InvalidMagic {
            expected: ISOENC_MAGIC,
            actual: magic,
        });
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != ISOENC_VERSION {
        return Err(StorageError::UnsupportedVersion(version));
    }
    let kdf = KdfParams {
        kdf_id: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        m_cost: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
        t_cost: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        p_cost: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
    };
    kdf.validate()?;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[28..44]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[44..56]);

    Ok(IsoEncHeader {
        version,
        kdf,
        salt,
        nonce,
    })
}

/// Encrypts `plaintext` into an `ISOENC\0\0` AEAD envelope using default Argon2id parameters.
pub fn encrypt_envelope(plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, StorageError> {
    encrypt_envelope_with_params(plaintext, passphrase, KdfParams::default_argon2id())
}

/// Encrypts `plaintext` into an `ISOENC\0\0` AEAD envelope with explicit [`KdfParams`].
pub fn encrypt_envelope_with_params(
    plaintext: &[u8],
    passphrase: &[u8],
    params: KdfParams,
) -> Result<Vec<u8>, StorageError> {
    params.validate()?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;

    let key = derive_key(passphrase, &salt, params)?;

    let mut header = [0u8; ISOENC_HEADER_LEN];
    header[0..8].copy_from_slice(&ISOENC_MAGIC);
    header[8..12].copy_from_slice(&ISOENC_VERSION.to_le_bytes());
    header[12..16].copy_from_slice(&params.kdf_id.to_le_bytes());
    header[16..20].copy_from_slice(&params.m_cost.to_le_bytes());
    header[20..24].copy_from_slice(&params.t_cost.to_le_bytes());
    header[24..28].copy_from_slice(&params.p_cost.to_le_bytes());
    header[28..44].copy_from_slice(&salt);
    header[44..56].copy_from_slice(&nonce);

    let ciphertext = aead_encrypt(&key, &nonce, plaintext, &header)?;

    let mut out = Vec::with_capacity(ISOENC_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates an `ISOENC\0\0` AEAD envelope into a zeroizing plaintext buffer.
pub fn decrypt_envelope(
    envelope: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    if passphrase.is_empty() {
        return Err(StorageError::PassphraseRequired);
    }
    let header = inspect_envelope_header(envelope)?;
    let key = derive_key(passphrase, &header.salt, header.kdf)?;
    aead_decrypt(
        &key,
        &header.nonce,
        &envelope[ISOENC_HEADER_LEN..],
        &envelope[..ISOENC_HEADER_LEN],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST_KDF: KdfParams = KdfParams {
        kdf_id: KDF_ID_ARGON2ID,
        m_cost: 1024,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn secret_key_redacts_debug() {
        let key = SecretKey::from_bytes([0xAB; KEY_LEN]);
        let dbg = format!("{key:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("171"));
        assert!(!dbg.contains("AB"));
    }

    #[test]
    fn ctr_drbg_refuses_unseeded_and_generates_distinct_blocks() {
        let mut drbg = CtrDrbg::new();
        let mut buf = [0u8; 32];
        assert!(drbg.generate(&mut buf).is_err());

        // Under-seeded (< 32 bytes) still refuses.
        drbg.reseed(&[1u8; 16]);
        assert!(!drbg.is_seeded());
        assert!(drbg.generate(&mut buf).is_err());

        // Reaching >= 32 bytes enables generation.
        drbg.reseed(&[2u8; 16]);
        assert!(drbg.is_seeded());
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        drbg.generate(&mut a).unwrap();
        drbg.generate(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));

        // Reset wipes state and refuses generation again.
        drbg.reset_and_zeroize();
        assert!(!drbg.is_seeded());
        assert!(drbg.generate(&mut a).is_err());
    }

    #[test]
    fn isoenc_envelope_roundtrip_wrong_passphrase_and_tamper() {
        let plaintext = b"IsoVM top secret guest snapshot payload 1234567890";
        let env = encrypt_envelope_with_params(plaintext, b"correct-horse-battery", FAST_KDF)
            .expect("encrypt");
        assert!(is_isoenc_bytes(&env));
        assert_eq!(env.len(), ISOENC_HEADER_LEN + plaintext.len() + TAG_LEN);

        let hdr = inspect_envelope_header(&env).unwrap();
        assert_eq!(hdr.version, ISOENC_VERSION);
        assert_eq!(hdr.kdf, FAST_KDF);

        // Correct passphrase succeeds.
        let decrypted = decrypt_envelope(&env, b"correct-horse-battery").unwrap();
        assert_eq!(&decrypted[..], plaintext);

        // Wrong passphrase fails with AuthenticationFailed.
        assert!(matches!(
            decrypt_envelope(&env, b"wrong-passphrase"),
            Err(StorageError::AuthenticationFailed)
        ));

        // Tampering with ciphertext fails.
        let mut tampered_ct = env.clone();
        tampered_ct[ISOENC_HEADER_LEN + 5] ^= 0x01;
        assert!(matches!(
            decrypt_envelope(&tampered_ct, b"correct-horse-battery"),
            Err(StorageError::AuthenticationFailed)
        ));

        // Tampering with header AAD (e.g. nonce or kdf) fails.
        let mut tampered_hdr = env.clone();
        tampered_hdr[44] ^= 0x80;
        assert!(matches!(
            decrypt_envelope(&tampered_hdr, b"correct-horse-battery"),
            Err(StorageError::AuthenticationFailed)
        ));
    }

    #[test]
    fn default_owasp_argon2id_envelope_roundtrip() {
        let env = encrypt_envelope(b"hello owasp", b"s3cr3t!").unwrap();
        let dec = decrypt_envelope(&env, b"s3cr3t!").unwrap();
        assert_eq!(&dec[..], b"hello owasp");
    }
}
