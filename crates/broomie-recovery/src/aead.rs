//! Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD and OS CSPRNG helpers.
//!
//! Uses zero external cryptography crates (only `zeroize` from the workspace lockfile)
//! and relies on OS-native entropy sources (`libc::getrandom` / `/dev/urandom` on Unix,
//! `BCryptGenRandom` on Windows).

#[cfg(unix)]
use std::io::Read;

use zeroize::{Zeroize, Zeroizing};

use crate::model::RecoveryError;

/// ChaCha20 key length in bytes (256-bit).
pub const CHACHA20_KEY_LEN: usize = 32;

/// RFC 8439 ChaCha20-Poly1305 IETF nonce length in bytes (96-bit).
pub const CHACHA20_NONCE_LEN: usize = 12;

/// Poly1305 authentication tag length in bytes (128-bit).
pub const POLY1305_TAG_LEN: usize = 16;

/// RFC 8439 ChaCha20 initial constants: `"expand 32-byte k"`.
const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline]
fn load_le_u32(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

/// Computes a single 64-byte ChaCha20 block per RFC 8439 Section 2.3.
fn chacha20_block(
    key: &[u8; CHACHA20_KEY_LEN],
    counter: u32,
    nonce: &[u8; CHACHA20_NONCE_LEN],
) -> Zeroizing<[u8; 64]> {
    let mut initial = Zeroizing::new([0u32; 16]);
    initial[0] = CHACHA_CONSTANTS[0];
    initial[1] = CHACHA_CONSTANTS[1];
    initial[2] = CHACHA_CONSTANTS[2];
    initial[3] = CHACHA_CONSTANTS[3];
    for (idx, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        initial[4 + idx] = u32::from_le_bytes(*chunk);
    }
    initial[12] = counter;
    initial[13] = load_le_u32(&nonce[0..4]);
    initial[14] = load_le_u32(&nonce[4..8]);
    initial[15] = load_le_u32(&nonce[8..12]);

    let mut working = Zeroizing::new(*initial);
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = Zeroizing::new([0u8; 64]);
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

/// Applies the RFC 8439 Section 2.4 ChaCha20 stream cipher in-place starting at `initial_counter`.
fn chacha20_xor_in_place(
    key: &[u8; CHACHA20_KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; CHACHA20_NONCE_LEN],
    buf: &mut [u8],
) -> Result<(), RecoveryError> {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < buf.len() {
        let block = chacha20_block(key, counter, nonce);
        let take = (buf.len() - offset).min(64);
        for i in 0..take {
            buf[offset + i] ^= block[i];
        }
        offset += take;
        if offset < buf.len() {
            counter = counter.checked_add(1).ok_or_else(|| {
                RecoveryError::InvalidFormat("ChaCha20 block counter overflow".to_string())
            })?;
        }
    }
    Ok(())
}

/// Derives the 32-byte Poly1305 one-time key per RFC 8439 Section 2.6 (`counter = 0`).
fn poly1305_one_time_key(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
) -> Zeroizing<[u8; 32]> {
    let block = chacha20_block(key, 0, nonce);
    let mut one_time_key = Zeroizing::new([0u8; 32]);
    one_time_key.copy_from_slice(&block[..32]);
    one_time_key
}

/// Streaming Poly1305 MAC state using constant-time 26-bit limbs mod `2^130 - 5`.
struct Poly1305State {
    r: [u64; 5],
    s5: [u64; 4],
    h: [u64; 5],
    pad: [u8; 16],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305State {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s5.zeroize();
        self.h.zeroize();
        self.pad.zeroize();
        self.buf.zeroize();
        self.buf_len = 0;
    }
}

impl Poly1305State {
    fn new(one_time_key: &[u8; 32]) -> Self {
        let mut r_bytes = Zeroizing::new([0u8; 16]);
        r_bytes.copy_from_slice(&one_time_key[..16]);
        // RFC 8439 Section 2.5 clamping
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let r0 = u64::from(load_le_u32(&r_bytes[0..4]) & 0x03ff_ffff);
        let r1 = u64::from((load_le_u32(&r_bytes[3..7]) >> 2) & 0x03ff_ffff);
        let r2 = u64::from((load_le_u32(&r_bytes[6..10]) >> 4) & 0x03ff_ffff);
        let r3 = u64::from((load_le_u32(&r_bytes[9..13]) >> 6) & 0x03ff_ffff);
        let r4 = u64::from((load_le_u32(&r_bytes[12..16]) >> 8) & 0x03ff_ffff);

        let mut pad = [0u8; 16];
        pad.copy_from_slice(&one_time_key[16..32]);

        Self {
            r: [r0, r1, r2, r3, r4],
            s5: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad,
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let t0 = u64::from(load_le_u32(&block[0..4]) & 0x03ff_ffff);
        let t1 = u64::from((load_le_u32(&block[3..7]) >> 2) & 0x03ff_ffff);
        let t2 = u64::from((load_le_u32(&block[6..10]) >> 4) & 0x03ff_ffff);
        let t3 = u64::from((load_le_u32(&block[9..13]) >> 6) & 0x03ff_ffff);
        let t4 = u64::from(load_le_u32(&block[12..16]) >> 8) | hibit;

        let h0 = self.h[0] + t0;
        let h1 = self.h[1] + t1;
        let h2 = self.h[2] + t2;
        let h3 = self.h[3] + t3;
        let h4 = self.h[4] + t4;

        let r0 = u128::from(self.r[0]);
        let r1 = u128::from(self.r[1]);
        let r2 = u128::from(self.r[2]);
        let r3 = u128::from(self.r[3]);
        let r4 = u128::from(self.r[4]);

        let s1 = u128::from(self.s5[0]);
        let s2 = u128::from(self.s5[1]);
        let s3 = u128::from(self.s5[2]);
        let s4 = u128::from(self.s5[3]);

        let h0_128 = u128::from(h0);
        let h1_128 = u128::from(h1);
        let h2_128 = u128::from(h2);
        let h3_128 = u128::from(h3);
        let h4_128 = u128::from(h4);

        let d0 = h0_128 * r0 + h1_128 * s4 + h2_128 * s3 + h3_128 * s2 + h4_128 * s1;
        let mut d1 = h0_128 * r1 + h1_128 * r0 + h2_128 * s4 + h3_128 * s3 + h4_128 * s2;
        let mut d2 = h0_128 * r2 + h1_128 * r1 + h2_128 * r0 + h3_128 * s4 + h4_128 * s3;
        let mut d3 = h0_128 * r3 + h1_128 * r2 + h2_128 * r1 + h3_128 * r0 + h4_128 * s4;
        let mut d4 = h0_128 * r4 + h1_128 * r3 + h2_128 * r2 + h3_128 * r1 + h4_128 * r0;

        let mut c = (d0 >> 26) as u64;
        let mut out0 = (d0 as u64) & 0x03ff_ffff;
        d1 += u128::from(c);
        c = (d1 >> 26) as u64;
        let mut out1 = (d1 as u64) & 0x03ff_ffff;
        d2 += u128::from(c);
        c = (d2 >> 26) as u64;
        let out2 = (d2 as u64) & 0x03ff_ffff;
        d3 += u128::from(c);
        c = (d3 >> 26) as u64;
        let out3 = (d3 as u64) & 0x03ff_ffff;
        d4 += u128::from(c);
        c = (d4 >> 26) as u64;
        let out4 = (d4 as u64) & 0x03ff_ffff;

        out0 += c * 5;
        c = out0 >> 26;
        out0 &= 0x03ff_ffff;
        out1 += c;

        self.h = [out0, out1, out2, out3, out4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block, 1u64 << 24);
                self.buf_len = 0;
            }
        }

        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process_block(&block, 1u64 << 24);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn pad_to_16(&mut self) {
        if self.buf_len > 0 {
            let zero_len = 16 - self.buf_len;
            const ZEROS: [u8; 16] = [0u8; 16];
            self.update(&ZEROS[..zero_len]);
        }
    }

    fn finalize(mut self) -> [u8; POLY1305_TAG_LEN] {
        if self.buf_len > 0 {
            let mut block = Zeroizing::new([0u8; 16]);
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.process_block(&block, 0);
            self.buf_len = 0;
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute h + (-p) = h + 5 - 2^130
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1u64 << 26);

        // Constant-time select: if g4 did not borrow (bit 63 == 0), mask = u64::MAX, else 0.
        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let h_128 = u128::from(h0)
            | (u128::from(h1) << 26)
            | (u128::from(h2) << 52)
            | (u128::from(h3) << 78)
            | (u128::from(h4) << 104);
        let s_128 = u128::from_le_bytes(self.pad);
        let tag_128 = h_128.wrapping_add(s_128);
        tag_128.to_le_bytes()
    }
}

/// Computes the RFC 8439 Section 2.8 Poly1305 AEAD tag over `aad` and `ciphertext`.
fn compute_aead_tag(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; POLY1305_TAG_LEN] {
    let one_time_key = poly1305_one_time_key(key, nonce);
    let mut mac = Poly1305State::new(&one_time_key);
    mac.update(aad);
    mac.pad_to_16();
    mac.update(ciphertext);
    mac.pad_to_16();
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Constant-time 16-byte tag comparison that prevents compiler short-circuiting.
#[inline(never)]
fn constant_time_eq_16(a: &[u8; POLY1305_TAG_LEN], b: &[u8; POLY1305_TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..POLY1305_TAG_LEN {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Encrypts `plaintext` using RFC 8439 ChaCha20-Poly1305 AEAD, returning `ciphertext || 16-byte tag`.
pub fn encrypt_chacha20_poly1305(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, RecoveryError> {
    let mut out = Vec::with_capacity(plaintext.len() + POLY1305_TAG_LEN);
    out.extend_from_slice(plaintext);
    chacha20_xor_in_place(key, 1, nonce, &mut out)?;
    let tag = compute_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypts and authenticates `ciphertext_and_tag` (`ciphertext || 16-byte tag`) using RFC 8439
/// ChaCha20-Poly1305 AEAD.
///
/// Verifies the 16-byte Poly1305 tag in constant time **before** decrypting or returning any
/// plaintext. Any 1-bit tamper in ciphertext, tag, nonce, or AAD fails closed with
/// [`RecoveryError::InvalidFormat`].
pub fn decrypt_chacha20_poly1305(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, RecoveryError> {
    if ciphertext_and_tag.len() < POLY1305_TAG_LEN {
        return Err(RecoveryError::InvalidFormat(
            "AEAD payload shorter than 16-byte Poly1305 tag".to_string(),
        ));
    }

    let split = ciphertext_and_tag.len() - POLY1305_TAG_LEN;
    let (ciphertext, tag_slice) = ciphertext_and_tag.split_at(split);
    let mut received_tag = [0u8; POLY1305_TAG_LEN];
    received_tag.copy_from_slice(tag_slice);

    let expected_tag = compute_aead_tag(key, nonce, aad, ciphertext);
    if !constant_time_eq_16(&expected_tag, &received_tag) {
        return Err(RecoveryError::InvalidFormat(
            "ChaCha20-Poly1305 authentication tag mismatch".to_string(),
        ));
    }

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    plaintext.extend_from_slice(ciphertext);
    if let Err(err) = chacha20_xor_in_place(key, 1, nonce, &mut plaintext) {
        plaintext.zeroize();
        return Err(err);
    }
    Ok(plaintext)
}

/// Fills `dest` with cryptographically secure random bytes from the host OS CSPRNG.
///
/// - Linux: `libc::getrandom` (retrying `EINTR`, with `/dev/urandom` fallback on `ENOSYS`).
/// - Other Unix (macOS, BSDs): reads `/dev/urandom`.
/// - Windows: `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`).
pub fn fill_os_csprng(dest: &mut [u8]) -> Result<(), RecoveryError> {
    if dest.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let mut offset = 0usize;
        while offset < dest.len() {
            let chunk_ptr = dest[offset..].as_mut_ptr().cast::<libc::c_void>();
            let chunk_len = dest.len() - offset;
            // SAFETY: `chunk_ptr` points to `chunk_len` valid writable bytes inside `dest`.
            let ret = unsafe { libc::getrandom(chunk_ptr, chunk_len, 0) };
            if ret > 0 {
                offset += ret as usize;
                continue;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOSYS) => {
                    return fill_from_dev_urandom(&mut dest[offset..]);
                }
                _ => return Err(RecoveryError::Io(err)),
            }
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        fill_from_dev_urandom(dest)
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };

        for chunk in dest.chunks_mut(u32::MAX as usize) {
            let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            // SAFETY: `chunk` is a valid mutable slice of `len` bytes and `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
            // allows `hAlgorithm` to be null.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    len,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(RecoveryError::Io(std::io::Error::other(format!(
                    "BCryptGenRandom failed with NTSTATUS 0x{status:08X}"
                ))));
            }
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = dest;
        Err(RecoveryError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "OS CSPRNG not supported on this target",
        )))
    }
}

#[cfg(unix)]
fn fill_from_dev_urandom(dest: &mut [u8]) -> Result<(), RecoveryError> {
    let mut file = std::fs::File::open("/dev/urandom")?;
    file.read_exact(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(compact.len() % 2, 0);
        (0..compact.len())
            .step_by(2)
            .map(|i| match u8::from_str_radix(&compact[i..i + 2], 16) {
                Ok(b) => b,
                Err(e) => panic!("invalid hex byte: {e}"),
            })
            .collect()
    }

    #[test]
    fn test_rfc8439_section_2_8_2_vector() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];

        let expected_ciphertext = hex_to_bytes(
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
        );
        let expected_tag = hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691");

        let Ok(encrypted) = encrypt_chacha20_poly1305(&key, &nonce, &aad, plaintext) else {
            panic!("RFC 8439 test vector encryption should succeed");
        };
        assert_eq!(encrypted.len(), plaintext.len() + 16);
        assert_eq!(
            &encrypted[..plaintext.len()],
            expected_ciphertext.as_slice()
        );
        assert_eq!(&encrypted[plaintext.len()..], expected_tag.as_slice());

        let decrypted = match decrypt_chacha20_poly1305(&key, &nonce, &aad, &encrypted) {
            Ok(pt) => pt,
            Err(e) => panic!("valid tag should decrypt: {e}"),
        };
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn test_aead_one_bit_tamper_rejection() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let aad = b"entry-123|secret.bin|deadbeef";
        let plaintext = b"quarantine payload bytes";

        let Ok(encrypted) = encrypt_chacha20_poly1305(&key, &nonce, aad, plaintext) else {
            panic!("AEAD encryption should succeed");
        };

        // 1-bit flip in ciphertext
        let mut bad_ct = encrypted.clone();
        bad_ct[0] ^= 0x01;
        assert!(decrypt_chacha20_poly1305(&key, &nonce, aad, &bad_ct).is_err());

        // 1-bit flip in tag
        let mut bad_tag = encrypted.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(decrypt_chacha20_poly1305(&key, &nonce, aad, &bad_tag).is_err());

        // 1-bit flip in nonce
        let mut bad_nonce = nonce;
        bad_nonce[5] ^= 0x02;
        assert!(decrypt_chacha20_poly1305(&key, &bad_nonce, aad, &encrypted).is_err());

        // 1-bit flip in AAD
        let mut bad_aad = *aad;
        bad_aad[3] ^= 0x04;
        assert!(decrypt_chacha20_poly1305(&key, &nonce, &bad_aad, &encrypted).is_err());

        // 1-bit flip in key
        let mut bad_key = key;
        bad_key[31] ^= 0x10;
        assert!(decrypt_chacha20_poly1305(&bad_key, &nonce, aad, &encrypted).is_err());
    }

    #[test]
    fn test_os_csprng_produces_non_zero_unique_bytes() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        assert!(fill_os_csprng(&mut a).is_ok());
        assert!(fill_os_csprng(&mut b).is_ok());
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
    }
}
