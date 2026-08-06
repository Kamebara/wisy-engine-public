//! Base64 and Base32 encodings that are part of the on-wire protocol.
//!
//! These are protocol-visible: fingerprints, channel tags, and Shadow-Seal strings are compared
//! byte-for-byte across web, mobile, and CLI, so the exact variant (padding, alphabet) matters.
//! The mapping to the reference client:
//!
//! - [`b64`] / [`b64_decode`] — standard Base64 **with** padding (`sha256Base64`, member-set fields).
//! - [`b64url`] — URL-safe Base64 **without** padding (`channelTag`/`channelRef` and friends, which
//!   apply `+`→`-`, `/`→`_`, and strip trailing `=`).
//! - [`base32_crockford`] — Crockford Base32, no padding (the human-readable Shadow Seal).

use crate::error::{CryptoError, Result};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};

/// Encode bytes as standard, padded Base64.
pub fn b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// Decode standard Base64. Tolerant of URL-safe input (`-`/`_`), surrounding whitespace, and
/// missing padding — mirroring the reference client's `base64ToArrayBuffer`.
pub fn b64_decode(input: &str) -> Result<Vec<u8>> {
    // Drop ASCII whitespace and translate the URL-safe alphabet back to standard.
    let mut s: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    // Re-pad to a multiple of four; `Base64` (padded) requires it.
    while s.len() % 4 != 0 {
        s.push('=');
    }
    Base64::decode_vec(&s).map_err(|_| CryptoError::InvalidEncoding)
}

/// How many bytes [`b64_into`] writes for `n` input bytes: standard Base64 **with** padding.
pub const fn b64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// Encode standard, padded Base64 into a buffer the caller owns, allocating nothing.
///
/// ⚡⚡ **The base64 of a secret is the secret.** [`b64`] hands back a `String` the encoder grew, so
/// wrapping the result in `Zeroizing` wipes the last allocation and says nothing about the ones the
/// growth left behind — and a caller who wants a wiped buffer cannot get one after the fact. This
/// writes into a buffer the caller has already chosen the lifetime and the wiping of.
///
/// `out` must be at least [`b64_len`] bytes.
pub fn b64_into<'a>(bytes: &[u8], out: &'a mut [u8]) -> Result<&'a str> {
    Base64::encode(bytes, out).map_err(|_| CryptoError::InvalidEncoding)
}

/// Decode standard, padded Base64 into a buffer the caller owns, allocating nothing.
///
/// ⚠ Strict where [`b64_decode`] is tolerant: no whitespace, no URL-safe alphabet, no missing
/// padding. The tolerance exists for input the reference client produced; this is for values this
/// engine wrote itself, and the tolerant path costs a plain `String` copy of the ciphertext-shaped
/// input, which for a chain key is a copy of the key.
pub fn b64_decode_into(input: &str, out: &mut [u8]) -> Result<usize> {
    Base64::decode(input, out)
        .map(<[u8]>::len)
        .map_err(|_| CryptoError::InvalidEncoding)
}

/// Encode bytes as URL-safe Base64 **without** padding (`channelTag`/`channelRef` form).
pub fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Decode URL-safe, unpadded Base64.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(input).map_err(|_| CryptoError::InvalidEncoding)
}

/// Crockford Base32 (no padding) of raw bytes — the readable Shadow Seal alphabet.
///
/// Byte-for-byte equivalent to the reference `base32Crockford`: five-bit groups over the alphabet
/// `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, MSB first, with a final partial group padded with zero bits.
pub fn base32_crockford(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut out = String::new();
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    for &byte in bytes {
        value = (value << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            let idx = (value >> (bits - 5)) & 0x1f;
            out.push(ALPHABET[idx as usize] as char);
            bits -= 5;
        }
        value &= (1 << bits) - 1;
    }
    if bits > 0 {
        let idx = (value << (5 - bits)) & 0x1f;
        out.push(ALPHABET[idx as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip_padded() {
        let data = b"shadowcaster";
        let encoded = b64(data);
        assert_eq!(encoded, "c2hhZG93Y2FzdGVy");
        assert_eq!(b64_decode(&encoded).unwrap(), data);
    }

    #[test]
    fn b64_decode_tolerates_urlsafe_and_missing_padding() {
        // 0xff 0xfe 0xfd -> standard "//79", url-safe "__79".
        assert_eq!(b64_decode("__79").unwrap(), [0xff, 0xfe, 0xfd]);
        assert_eq!(b64_decode(" //79 ").unwrap(), [0xff, 0xfe, 0xfd]);
    }

    #[test]
    fn the_borrowing_codec_agrees_with_the_allocating_one() {
        // ⓘ Both directions, at every length that changes the padding, because a secret that
        // round-trips through the wrong one is a secret written to a buffer nobody wipes.
        for n in 0..48 {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let mut encoded = vec![0u8; b64_len(n)];
            let text = b64_into(&data, &mut encoded).unwrap();
            assert_eq!(text, b64(&data), "encoding {n} bytes");

            let mut decoded = vec![0u8; n];
            assert_eq!(b64_decode_into(text, &mut decoded).unwrap(), n);
            assert_eq!(decoded, data, "decoding {n} bytes");
        }
    }

    #[test]
    fn the_borrowing_codec_refuses_a_buffer_that_does_not_fit() {
        // ⚠ A short buffer must be an error and never a truncated key.
        let mut small = [0u8; 3];
        assert!(b64_into(b"shadowcaster", &mut small).is_err());
        assert!(b64_decode_into("c2hhZG93Y2FzdGVy", &mut small).is_err());
        // And strictness where the tolerant path would have allocated a repaired copy.
        let mut out = [0u8; 3];
        assert!(b64_decode_into("__79", &mut out).is_err(), "url-safe");
        assert!(b64_decode_into(" //79 ", &mut out).is_err(), "whitespace");
    }

    #[test]
    fn b64url_is_unpadded_and_urlsafe() {
        // Bytes that force both `-`/`_` substitutions and would otherwise be padded.
        let data = [0xfb, 0xff, 0xbf];
        assert_eq!(b64url(&data), "-_-_");
        assert_eq!(b64url_decode("-_-_").unwrap(), data);
    }

    #[test]
    fn base32_crockford_known_vectors() {
        assert_eq!(base32_crockford(b""), "");
        assert_eq!(base32_crockford(b"f"), "CR");
        assert_eq!(base32_crockford(b"fo"), "CSQG");
        assert_eq!(base32_crockford(b"foo"), "CSQPY");
    }
}
