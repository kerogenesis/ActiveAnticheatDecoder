//! ActiveAnticheatCrypt container decoding.

use crate::crypto::{hex::hex_to_bytes, rc4};
use crate::error::{Error, PerKeyFailure, Result};
use num_bigint::BigUint;
use obfstr::{obfbytes, obfstr};

pub const RSA_BLOCK_OFFSET: usize = 0x14;
pub const RSA_BLOCK_LEN: usize = 256;
pub const PAYLOAD_OFFSET: usize = 0x114;

const RC4_KEY_LEN: usize = 20;

pub fn header_is_aac(header: &[u8]) -> bool {
    let magic = obfbytes!(b"ActiveAnticheatCrypt");
    header.len() >= 20 && &header[..20] == magic
}

pub fn is_aac_container(bytes: &[u8]) -> bool {
    bytes.len() > PAYLOAD_OFFSET && header_is_aac(bytes)
}

#[derive(Clone)]
pub struct RsaProfile {
    pub origin: String,
    pub modulus: BigUint,
    pub private_exponent: BigUint,
}

impl RsaProfile {
    pub fn from_le_components(origin: &str, modulus_le: &[u8], exponent_le: &[u8]) -> Result<Self> {
        let modulus = BigUint::from_bytes_le(modulus_le);
        if modulus.bits() == 0 || !modulus.bit(0) {
            return Err(Error::InvalidModulus);
        }
        let private_exponent = BigUint::from_bytes_le(exponent_le);
        Ok(Self { origin: origin.to_owned(), modulus, private_exponent })
    }
}

fn find_hex_component(text: &str, name: &str) -> Option<Vec<u8>> {
    let needle = format!("{name}{}", obfstr!("_LE="));
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let end = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
    hex_to_bytes(&rest[..end])
}

pub fn parse_rsa_log(text: &str, origin: &str) -> Result<RsaProfile> {
    let modulus_le = find_hex_component(text, obfstr!("N"))
        .ok_or(Error::MissingKeyComponent { name: "N_LE" })?;
    let exponent_le = find_hex_component(text, obfstr!("D"))
        .ok_or(Error::MissingKeyComponent { name: "D_LE" })?;
    RsaProfile::from_le_components(origin, &modulus_le, &exponent_le)
}

fn pkcs1_v15_type2_unpad(block: &[u8]) -> Option<&[u8]> {
    if block.len() != RSA_BLOCK_LEN || block[0] != 0x00 || block[1] != 0x02 {
        return None;
    }
    let separator = block.iter().skip(2).position(|byte| *byte == 0x00)? + 2;
    if separator - 2 < 8 {
        return None;
    }
    Some(&block[separator + 1..])
}

/// Fixed-width big-endian encoding of a decrypted value.
///
/// num-bigint's to_bytes_be trims leading zeros, but PKCS#1 v1.5 parsing
/// requires the full RSA block width - without the zero padding every small
/// plaintext would be rejected at `block[0] != 0x00`.
/// Returns stack-allocated block to avoid per-file heap allocation.
#[inline]
fn fixed_be_block(value: &BigUint) -> [u8; RSA_BLOCK_LEN] {
    let trimmed = value.to_bytes_be();
    let mut block = [0u8; RSA_BLOCK_LEN];
    let copy_len = trimmed.len().min(RSA_BLOCK_LEN);
    block[RSA_BLOCK_LEN - copy_len..].copy_from_slice(&trimmed[trimmed.len() - copy_len..]);
    block
}

pub struct Decoded {
    pub plaintext: Vec<u8>,
}

fn rc4_key_for_file(file_bytes: &[u8], profile: &RsaProfile) -> Result<[u8; RC4_KEY_LEN]> {
    if !is_aac_container(file_bytes) {
        return Err(Error::NotAacContainer);
    }
    let ciphertext =
        BigUint::from_bytes_be(&file_bytes[RSA_BLOCK_OFFSET..RSA_BLOCK_OFFSET + RSA_BLOCK_LEN]);
    if ciphertext >= profile.modulus {
        return Err(Error::CiphertextOutOfRange);
    }
    let decrypted = ciphertext.modpow(&profile.private_exponent, &profile.modulus);
    let block = fixed_be_block(&decrypted);
    let message = pkcs1_v15_type2_unpad(&block).ok_or(Error::Pkcs1PaddingInvalid)?;
    let magic = obfbytes!(b"ActiveAnticheatCrypt");
    match message.len() {
        40 => {
            if &message[..RC4_KEY_LEN] != magic {
                return Err(Error::AacMagicMissing);
            }
            let mut key = [0u8; RC4_KEY_LEN];
            key.copy_from_slice(&message[RC4_KEY_LEN..RC4_KEY_LEN * 2]);
            Ok(key)
        }
        20 => {
            let mut key = [0u8; RC4_KEY_LEN];
            key.copy_from_slice(message);
            Ok(key)
        }
        other => Err(Error::UnexpectedRsaMessageLen { got: other }),
    }
}

pub fn try_decrypt_with_keys(mut file_bytes: Vec<u8>, profiles: &[RsaProfile]) -> Result<Decoded> {
    let mut failures = Vec::new();
    for profile in profiles {
        match rc4_key_for_file(&file_bytes, profile) {
            Ok(rc4_key) => {
                file_bytes.drain(..PAYLOAD_OFFSET);
                rc4::crypt_in_place(&mut file_bytes, &rc4_key);
                return Ok(Decoded { plaintext: file_bytes });
            }
            Err(error) => {
                failures.push(PerKeyFailure { key_origin: profile.origin.clone(), error });
            }
        }
    }
    Err(Error::DecodeAttemptsFailed { failures })
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAGIC: &[u8; 20] = b"ActiveAnticheatCrypt";

    #[test]
    fn detects_magic_from_header_only() {
        assert!(header_is_aac(MAGIC));
        assert!(!header_is_aac(b"not the right magic!"));
        assert!(!header_is_aac(b"short"));
    }

    #[test]
    fn unpad_rejects_short_padding() {
        let mut block = vec![0u8; RSA_BLOCK_LEN];
        block[1] = 0x02;
        block[5] = 0x00;
        assert!(pkcs1_v15_type2_unpad(&block).is_none());
    }

    #[test]
    fn parses_little_endian_components() {
        let text = "N_LE=0100\nD_LE=0300\n";
        let profile = parse_rsa_log(text, "test").unwrap();
        assert_eq!(profile.origin, "test");
        assert_eq!(profile.private_exponent, BigUint::from(3u32));
        assert_ne!(profile.modulus, BigUint::default());
    }

    #[test]
    fn components_and_log_agree() {
        let from_log = parse_rsa_log("N_LE=0100\nD_LE=0300\n", "log").unwrap();
        let from_mem = RsaProfile::from_le_components("mem", &[0x01, 0x00], &[0x03, 0x00]).unwrap();
        assert_eq!(from_log.modulus, from_mem.modulus);
        assert_eq!(from_log.private_exponent, from_mem.private_exponent);
    }

    #[test]
    fn even_modulus_is_rejected() {
        // N_LE=0100 is odd; N_LE=0200 is even -> rejected with InvalidModulus.
        assert!(RsaProfile::from_le_components("mem", &[0x02, 0x00], &[0x01]).is_err());
    }

    #[test]
    fn zero_modulus_is_rejected() {
        assert!(RsaProfile::from_le_components("mem", &[0x00, 0x00], &[0x01]).is_err());
    }

    #[test]
    fn fixed_block_pads_leading_zeros() {
        let value = BigUint::from(8u32);
        let block = fixed_be_block(&value);
        assert_eq!(block[RSA_BLOCK_LEN - 1], 8);
        assert!(block[..RSA_BLOCK_LEN - 1].iter().all(|&b| b == 0));
    }
}
