//! The one canonical, injective byte encoder — and the only place framing is decided.
//!
//! Two different things in this crate need the same guarantee: **one logical input, exactly one byte
//! string, in every language.** The signed transcripts in [`crate::wire`] need it because a signature
//! is over bytes; the parameterised HKDF labels in [`crate::info`] need it because a derived key is
//! over bytes. Both used to answer it their own way — `wire` with this encoder, `info` with a `|`
//! separator and a rule forbidding `|` inside a segment.
//!
//! ⚡⚡ **A rule that forbids an input is weaker than a shape that cannot represent the collision.** The
//! separator rule worked, and it worked by being remembered: every render checked, and every label
//! added later had to keep checking. Length-prefixing makes the ambiguity unrepresentable — `("a|b",
//! "c")` and `("a", "b|c")` encode to different bytes because each field carries its own length, so
//! there is nothing left to enforce and nothing to forget. ⇒ the check is gone, not merely centralised.
//!
//! ⓘ This module exists rather than `info` importing `wire`: `wire` already uses `info` for the epoch-ref
//! label, so the encoder had to sit underneath both.
//!
//! **Framing.**
//!   - a byte field  → u32 little-endian length ‖ raw bytes
//!   - text          → its UTF-8 bytes as a byte field
//!   - a u64         → 8 bytes little-endian (fixed width, never decimal-formatted)
//!   - an optional   → one tag byte (0 = absent, 1 = present) then the value if present
//!
//! ⚠ The width and endianness are **on the wire**. A fifth binding reproduces exactly this or it
//! derives different keys and produces unverifiable signatures.

use wisy_crypto::error::{CryptoError, Result};

/// A deterministic, length-prefixed byte transcript.
#[derive(Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn field(mut self, bytes: &[u8]) -> Self {
        self.buf
            .extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(bytes);
        self
    }
    pub(crate) fn text(self, s: &str) -> Self {
        self.field(s.as_bytes())
    }
    pub(crate) fn u64(mut self, n: u64) -> Self {
        self.buf.extend_from_slice(&n.to_le_bytes());
        self
    }
    pub(crate) fn flag(mut self, present: bool) -> Self {
        self.buf.push(present as u8);
        self
    }
    pub(crate) fn opt_text(self, s: Option<&str>) -> Self {
        match s {
            Some(v) => self.flag(true).text(v),
            None => self.flag(false),
        }
    }
    /// A list of texts: its **length first**, then each element as a field.
    ///
    /// ⚡ The count is what keeps it injective against whatever follows — without it `["a"]` followed
    /// by `text("b")` and `["a", "b"]` followed by nothing are the same bytes, which is the collision
    /// [`Self::text`]'s length prefix removes *within* a field and cannot remove *between* two.
    pub(crate) fn texts<S: AsRef<str>>(self, items: &[S]) -> Self {
        items
            .iter()
            .fold(self.u64(items.len() as u64), |w, s| w.text(s.as_ref()))
    }
    /// A list of numbers: its **length first**, then each element.
    ///
    /// ⚡ The count is here for [`Self::texts`]' reason and it matters more, not less: a `u64` is
    /// fixed-width, so without a count `[1]` followed by `u64(2)` and `[1, 2]` followed by nothing are
    /// byte-identical.
    pub(crate) fn u64s(self, items: &[u64]) -> Self {
        items
            .iter()
            .fold(self.u64(items.len() as u64), |w, n| w.u64(*n))
    }
    pub(crate) fn opt_field(self, b: Option<&[u8]>) -> Self {
        match b {
            Some(v) => self.flag(true).field(v),
            None => self.flag(false),
        }
    }
    pub(crate) fn opt_u64(self, n: Option<u64>) -> Self {
        match n {
            Some(v) => self.flag(true).u64(v),
            None => self.flag(false),
        }
    }
    /// Append a declared signing-authority version, and **nothing at all** when there is none.
    ///
    /// ⚡ One method for every surface that carries the field, so *when it costs a byte* is a
    /// property of the protocol rather than of whichever transcript happened to be written last.
    ///
    /// ⚠⚠ The absent case writes no flag either, unlike [`Self::opt_u64`] beside it. That is what
    /// makes an artefact from before the field existed sign byte-for-byte what it always signed —
    /// and it is safe here for one stated reason: this is always the **last** thing in a transcript,
    /// so a shorter form can never be read as a prefix of a longer one that continues differently.
    pub(crate) fn declared_authority(self, declared: Option<u16>) -> Self {
        match declared {
            Some(v) => self.flag(true).u64(v as u64),
            None => self,
        }
    }
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Start a transcript bound to a domain string.
///
/// ⚡ The domain goes in as a **field**, not as a raw prefix: a self-delimiting first field is what makes
/// two distinct domains impossible to confuse even when one is a prefix of the other. That is why
/// [`crate::info`] no longer needs its rule about one label's head being another's head plus a segment
/// — distinct heads now imply distinct bytes, by construction rather than by review.
pub(crate) fn transcript(domain: &str) -> Writer {
    Writer::default().text(domain)
}

/// Reads back a [`Writer`] transcript. Every malformed/truncated input is a [`CryptoError::InvalidEncoding`].
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CryptoError::InvalidEncoding)?;
        if end > self.buf.len() {
            return Err(CryptoError::InvalidEncoding);
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    pub(crate) fn field(&mut self) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        self.take(len)
    }
    pub(crate) fn text(&mut self) -> Result<String> {
        String::from_utf8(self.field()?.to_vec()).map_err(|_| CryptoError::InvalidEncoding)
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    pub(crate) fn flag(&mut self) -> Result<bool> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            // ⛔ Any other byte is a document this build does not read, never a *truthy* one. A
            // decoder that took `!= 0` as present would let two encoders disagree about bytes that
            // both "worked".
            _ => Err(CryptoError::InvalidEncoding),
        }
    }
    pub(crate) fn opt_text(&mut self) -> Result<Option<String>> {
        if self.flag()? {
            Ok(Some(self.text()?))
        } else {
            Ok(None)
        }
    }
    /// A counted list of texts, as [`Writer::texts`] wrote it.
    ///
    /// ⚠⚠ **The count is not trusted with an allocation.** A hostile four-byte length would otherwise
    /// reserve gigabytes before the first field failed to read, so the elements are pushed one at a
    /// time and a short buffer refuses on its own.
    pub(crate) fn texts(&mut self) -> Result<Vec<String>> {
        let n = self.u64()?;
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(self.text()?);
        }
        Ok(out)
    }
    /// A counted list of numbers, as [`Writer::u64s`] wrote it.
    ///
    /// ⚠⚠ **The count is not trusted with an allocation**, for [`Self::texts`]' reason.
    pub(crate) fn u64s(&mut self) -> Result<Vec<u64>> {
        let n = self.u64()?;
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(self.u64()?);
        }
        Ok(out)
    }
    pub(crate) fn end(&self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CryptoError::InvalidEncoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_framing_is_byte_exact() {
        // domain "ab" -> [len=2 LE][a b], then u64(1) -> 8 bytes LE.
        let bytes = transcript("ab").u64(1).into_bytes();
        assert_eq!(bytes, [2, 0, 0, 0, 97, 98, 1, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn optional_absent_and_present_differ() {
        let absent = transcript("d").opt_text(None).into_bytes();
        let present = transcript("d").opt_text(Some("")).into_bytes();
        assert_eq!(absent, [1, 0, 0, 0, b'd', 0]);
        // present: tag 1, then an empty length-prefixed field (len 0).
        assert_eq!(present, [1, 0, 0, 0, b'd', 1, 0, 0, 0, 0]);
    }

    #[test]
    fn a_boundary_cannot_be_shifted_between_two_fields() {
        // ⚡⚡ The property the whole module is for, and the one a separator can only be *told* to have:
        // moving a character across a field boundary produces different bytes, whatever the character is.
        let left = transcript("d").text("a|b").text("c").into_bytes();
        let right = transcript("d").text("a").text("b|c").into_bytes();
        assert_ne!(left, right);
    }

    #[test]
    fn a_domain_that_is_a_prefix_of_another_cannot_be_confused_with_it() {
        // ⓘ `text(domain)` is self-delimiting, so "ar" followed by a field never reads as "archive".
        let short = transcript("ar").text("chive").into_bytes();
        let long = transcript("archive").into_bytes();
        assert_ne!(short, long);
        assert_ne!(short[..4], long[..4]);
    }
}
