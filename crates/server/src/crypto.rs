use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use kronborg_compiler::hex;
use sha2::{Digest, Sha256};

/// Keys derived from the master key, one per purpose.
#[derive(Clone)]
pub struct Keys {
    aead: Aes256Gcm,
    audit: [u8; 32],
    digest: [u8; 32],
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    rand::random()
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

impl Keys {
    pub fn new(master: &[u8; 32]) -> Self {
        let derive = |label: &str| hmac(master, format!("kronborg/v1/{label}").as_bytes());
        Self { aead: Aes256Gcm::new_from_slice(&derive("seal")).expect("32-byte key"), audit: derive("audit"), digest: derive("digest") }
    }

    pub fn parse_master(s: &str) -> anyhow::Result<[u8; 32]> {
        let s = s.trim();
        let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            (0..32).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)).collect::<Result<Vec<_>, _>>()?
        } else {
            STANDARD.decode(s).context("the master key is neither hex nor base64")?
        };
        bytes.try_into().map_err(|b: Vec<u8>| anyhow!("the master key is {} bytes; it must be 32", b.len()))
    }

    /// Encrypts `plain`. `context` must match on opening, which ties a value to its place.
    pub fn seal(&self, context: &str, plain: &[u8]) -> String {
        let nonce = random_bytes::<12>();
        let sealed = self
            .aead
            .encrypt(&Nonce::from(nonce), Payload { msg: plain, aad: context.as_bytes() })
            .expect("AES-GCM encryption of a short message cannot fail");
        URL_SAFE_NO_PAD.encode([&nonce[..], &sealed].concat())
    }

    pub fn open(&self, context: &str, sealed: &str) -> anyhow::Result<Vec<u8>> {
        let raw = URL_SAFE_NO_PAD.decode(sealed)?;
        if raw.len() < 28 {
            bail!("sealed value is too short");
        }
        let nonce: [u8; 12] = raw[..12].try_into()?;
        self.aead
            .decrypt(&Nonce::from(nonce), Payload { msg: &raw[12..], aad: context.as_bytes() })
            .map_err(|_| anyhow!("sealed value was altered, or the master key changed"))
    }

    pub fn audit_mac(&self, prev: &str, body: &str) -> String {
        hex(&hmac(&self.audit, format!("{prev}\n{body}").as_bytes()))
    }

    /// Keyed digest for the audit log. Unlike a plain hash, guessing the input needs the key.
    pub fn digest(&self, data: &str) -> String {
        hex(&hmac(&self.digest, data.as_bytes())[..16])
    }
}

/// HMAC-SHA256 of `data` under a secret that a receiver shares, as hex.
pub fn sign(secret: &str, data: &[u8]) -> String {
    hex(&hmac(secret.as_bytes(), data))
}

/// A fresh credential. Tokens carry 256 random bits, so a fast hash is enough to store them.
pub fn new_token(prefix: &str) -> String {
    format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(random_bytes::<32>()))
}

pub fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_values_are_bound_to_context_and_key() {
        let k = Keys::new(&[7; 32]);
        let s = k.seal("a", b"secret");
        assert_eq!(k.open("a", &s).unwrap(), b"secret");
        assert!(k.open("b", &s).is_err());
        assert!(Keys::new(&[8; 32]).open("a", &s).is_err());
        assert!(k.open("a", "").is_err());
    }

    #[test]
    fn master_key_formats() {
        assert!(Keys::parse_master(&"ab".repeat(32)).is_ok());
        assert!(Keys::parse_master(&STANDARD.encode([1; 32])).is_ok());
        assert!(Keys::parse_master("short").is_err());
    }
}
