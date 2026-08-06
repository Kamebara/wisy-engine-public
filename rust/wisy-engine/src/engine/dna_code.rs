//! The DNA code — an account written down.
//!
//! ⚠⚠ **The code *is* the account**: it carries both seeds in the clear, so it is the one form either
//! is meant to be stored in outside the engine, and neither is a value to log.

use super::*;

// --- the DNA code -----------------------------------------------------------

/// Draw a fresh account: two independent 32-byte seeds under `did`.
///
/// ⚡ **The engine draws them, not the host.** A host that generates its own key material is a host
/// that can generate it badly — and there are two seeds precisely because neither may be a function of
/// the other ([`wisy_protocol::dna`]), which is a property a caller cannot be trusted to remember.
///
/// ⚠⚠ The returned seeds are secrets. `identitySeed` goes to [`Engine::from_identity_seed`] and is what
/// a device keeps; the whole value goes to [`encode_dna`] once, to be written down. Neither is a value
/// to log, and the DNA code is the only form either is meant to be stored in outside the engine.
/// ⚠ Fallible, and this is the call where a panic would have been worst: an account is drawn once, and
/// a process that dies here dies in front of somebody who was signing up.
pub fn create_dna(did: &str) -> Result<EngineDna> {
    let mut identity_seed = Zeroizing::new([0u8; dna::SEED_LEN]);
    let mut vault_seed = Zeroizing::new([0u8; dna::SEED_LEN]);
    wisy_crypto::random::fill(identity_seed.as_mut_slice())?;
    wisy_crypto::random::fill(vault_seed.as_mut_slice())?;
    Ok(EngineDna {
        did: did.to_string(),
        identity_seed: identity_seed.to_vec(),
        vault_seed: vault_seed.to_vec(),
    })
}

/// Write the DNA code a person keeps: `WISY-KEY-2.` and the two seeds under it.
pub fn encode_dna(dna: &EngineDna) -> Result<String> {
    Ok(dna::encode(&to_backup(dna)?).to_string())
}

/// Read a DNA code back, or refuse it with a reason a client can turn into a sentence.
///
/// ⚡ A `WISY-KEY-1` code comes back as [`EngineError::UnsupportedVersion`] carrying `1`, never as a
/// parse failure: it is a real backup of a real account, in a key model protocol 5 replaced. There is
/// no migration — a v1 identity's every derived key is different — and a caller can only say so if the
/// refusal tells it which version it was holding.
pub fn decode_dna(code: &str) -> Result<EngineDna> {
    let backup = dna::decode(code).map_err(|fault| match fault {
        dna::DnaFault::NotAKeyCode => EngineError::Invalid("not a Wisy key code"),
        dna::DnaFault::UnsupportedVersion(v) => EngineError::UnsupportedVersion(v),
        dna::DnaFault::Damaged => EngineError::Invalid("this key code is damaged"),
    })?;
    Ok(EngineDna {
        did: backup.did,
        identity_seed: backup.identity_seed.to_vec(),
        vault_seed: backup.vault_seed.to_vec(),
    })
}

fn to_backup(dna: &EngineDna) -> Result<dna::DnaBackup> {
    if dna.did.is_empty() {
        return Err(EngineError::Invalid("a DNA code must name a DID"));
    }
    Ok(dna::DnaBackup {
        did: dna.did.clone(),
        identity_seed: Zeroizing::new(to_array::<{ dna::SEED_LEN }>(
            &dna.identity_seed,
            "identity seed must be 32 bytes",
        )?),
        vault_seed: Zeroizing::new(to_array::<{ dna::SEED_LEN }>(
            &dna.vault_seed,
            "vault seed must be 32 bytes",
        )?),
    })
}
