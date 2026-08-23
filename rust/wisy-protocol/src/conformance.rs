//! The conformance catalog: every registry row, rendered over fixed inputs, as bytes.
//!
//! ⚡⚡ **This is what a binding can be held to.** [`crate::info::LABELS`] publishes *what the strings
//! are*; this publishes *what they render to*, which is the thing five implementations have to agree
//! on. A binding test that seals a message proves the ABI and says nothing about the label underneath
//! it — the label is answered by one operation, and an operation is answered by many things.
//!
//! ## Zero input, and therefore no way to be called wrong
//!
//! [`crate::info::Label::render`] is crate-private because it **panics** on a caller that does not
//! match the row — a build-time fault for callers this crate compiles, and a runtime abort for anyone
//! else. That argument is about *arguments*. This function takes none: every segment value is fixed
//! here, chosen from the row's own published `inputs`, so there is no caller mistake left to make and
//! nothing to gate. ⓘ Which is why the catalog is ordinary public API rather than a test-only feature:
//! a feature that every binding must switch on is not a feature, it is a switch nobody ever flips.
//!
//! ## The fixed inputs
//!
//! - a [`Kind::Text`] segment renders its **own name**, so a mismatch names the segment that moved;
//! - a [`Kind::U64`] segment renders `1` — not `0`, which is eight bytes a buffer starts out as;
//! - a [`Kind::OptionalText`] segment renders its name, **and the row is emitted a second time** with
//!   every optional absent, under `<name>/absent`. ⚠⚠ That second entry is the whole reason the kind
//!   exists: absent and empty are different statements, and one tag byte is the difference.
//!
//! ⚠⚠ **A [`Feeds::Transcript`] row is pinned as the bytes its consumers actually start from** —
//! `transcript(head)`, which is the head as a length-prefixed *field*, not its raw UTF-8. The raw form
//! was one step short in the way that matters: it pins the string and not the framing, so a binding
//! that wrote the domain as a bare prefix would match this catalog line and derive different signed
//! bytes than every other implementation. The fields after the head are written at the call site and
//! are covered by that call's own vectors; the framed head is the part the registry owns.

use crate::framing::transcript;
use crate::info::{Feeds, Kind, Seg, LABELS};
use serde::{Deserialize, Serialize};

/// One catalog line: a name, what reads it, when its shape arrived, and the bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEntry {
    /// The registry row's name, suffixed `/absent` on the all-optionals-absent rendering.
    pub name: String,
    /// `"hkdf"` or `"transcript"`.
    pub feeds: String,
    /// The protocol version this byte shape was introduced in.
    pub introduced_in: u16,
    /// The protocol version that stopped deriving under this head, if one has.
    ///
    /// ⚡⚡ **A retired row is still published, because the row is what keeps the name taken.** A fifth
    /// implementation reads this to know there is nothing to implement — not that the string is free.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub retired_in: Option<u16>,
    /// The rendered bytes, lowercase hex.
    pub bytes_hex: String,
}

/// Every registry row, rendered over the fixed inputs above, in registry order.
pub fn catalog() -> Vec<CatalogEntry> {
    let mut out = Vec::new();
    for spec in LABELS {
        let feeds = match spec.feeds {
            Feeds::Hkdf => "hkdf",
            Feeds::Transcript => "transcript",
        };
        let entry = |name: String, bytes: Vec<u8>| CatalogEntry {
            name,
            feeds: feeds.to_string(),
            introduced_in: spec.introduced_in,
            retired_in: spec.retired_in,
            bytes_hex: hex(&bytes),
        };
        match spec.feeds {
            Feeds::Transcript => out.push(entry(
                spec.name.to_string(),
                transcript(spec.head).into_bytes(),
            )),
            Feeds::Hkdf => {
                out.push(entry(spec.name.to_string(), spec.render(&segs(spec, true))));
                if spec.inputs.iter().any(|i| i.kind == Kind::OptionalText) {
                    out.push(entry(
                        format!("{}/absent", spec.name),
                        spec.render(&segs(spec, false)),
                    ));
                }
            }
        }
    }
    out
}

fn segs(spec: &'static crate::info::Label, present: bool) -> Vec<Seg<'static>> {
    spec.inputs
        .iter()
        .map(|i| match i.kind {
            Kind::Text => Seg::Text(i.name),
            Kind::U64 => Seg::Num(1),
            Kind::OptionalText => Seg::OptText(present.then_some(i.name)),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_is_in_the_catalog_and_no_line_is_empty() {
        let c = catalog();
        assert!(c.len() >= LABELS.len());
        for e in &c {
            assert!(!e.name.is_empty());
            assert!(!e.bytes_hex.is_empty(), "{} rendered nothing", e.name);
            // ⛔⛔ **This was `== 5`, and it was the same fault one layer out.** An equality here
            // means the day a row is added at any later version is the day this test fails for a
            // reason that has nothing to do with the row being wrong — the identical shape as a
            // reader that accepts only *today's* protocol version and loses the archive at every
            // bump (Q32.4). ⇒ a **set**, and a row introduced at a version this build does not
            // implement is the thing actually worth refusing.
            assert!(
                crate::SUPPORTED_EPOCH_VERSIONS.contains(&e.introduced_in),
                "{} declares a version this build does not implement",
                e.name
            );
        }
        for spec in LABELS {
            assert!(
                c.iter().any(|e| e.name == spec.name),
                "{} is missing from the catalog",
                spec.name
            );
        }
    }

    #[test]
    fn the_catalog_cannot_be_asked_for_a_different_answer() {
        // ⓘ The property that lets this be public: it takes nothing, so two calls are one answer.
        assert_eq!(catalog(), catalog());
    }

    #[test]
    fn an_absent_optional_is_its_own_line() {
        // ⚠⚠ One tag byte apart, and it is the difference between *there is no predecessor* and
        // *the predecessor is the empty string* — the genesis claim.
        let c = catalog();
        let present = c.iter().find(|e| e.name == "epoch-key-commit").unwrap();
        let absent = c
            .iter()
            .find(|e| e.name == "epoch-key-commit/absent")
            .unwrap();
        assert_ne!(present.bytes_hex, absent.bytes_hex);
    }

    #[test]
    fn a_transcript_row_is_pinned_framed_and_not_as_a_bare_string() {
        // ⚠⚠ The difference between pinning a *name* and pinning *bytes*. An implementation that wrote
        // the domain as a raw prefix instead of a length-prefixed field would agree with the string
        // and disagree with every signature — which is exactly the failure a catalog exists to catch.
        let row = catalog()
            .into_iter()
            .find(|e| e.name == "identity")
            .expect("the identity transcript row");
        let head = LABELS
            .iter()
            .find(|l| l.name == "identity")
            .expect("the registry row")
            .head;
        assert_ne!(row.bytes_hex, hex(head.as_bytes()), "not the bare string");
        assert_eq!(row.bytes_hex, hex(&transcript(head).into_bytes()));
        // ⓘ Spelled out once, so the shape is readable and not only equal to itself: u32 LE length,
        // then the head.
        assert!(row
            .bytes_hex
            .starts_with(&hex(&(head.len() as u32).to_le_bytes())));
    }

    #[test]
    fn no_two_lines_render_alike() {
        let c = catalog();
        for (i, a) in c.iter().enumerate() {
            for b in &c[i + 1..] {
                assert_ne!(
                    a.bytes_hex, b.bytes_hex,
                    "{} and {} render alike",
                    a.name, b.name
                );
            }
        }
    }
}
