//! Baseline firmado con HMAC-SHA256: "¿quién vigila al vigilante?".
//!
//! Sin firma, un atacante que modifica un archivo también puede reescribir
//! `.hashguard.json` para que el nuevo estado parezca legítimo. Con HMAC, el
//! archivo lleva un tag calculado sobre su contenido con una clave secreta;
//! sin la clave no se puede forjar un baseline válido. La clave la aporta el
//! operador (passphrase), nunca se guarda junto al baseline.

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Envoltorio persistido: el JSON del baseline + su tag HMAC (hex).
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SignedBaseline {
    pub payload: String, // JSON del Baseline, serializado
    pub hmac: String,    // HMAC-SHA256(payload) en hex
}

/// Calcula el tag HMAC-SHA256 de `payload` con `key`.
pub fn sign(payload: &str, key: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    let bytes = mac.finalize().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verifica en tiempo constante que `tag` corresponde a `payload` bajo `key`.
pub fn verify(payload: &str, key: &[u8], tag: &str) -> bool {
    let expected = decode_hex(tag);
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    // verify_slice hace comparación en tiempo constante — no filtra por timing.
    matches!(&expected, Some(bytes) if mac.verify_slice(bytes).is_ok())
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_then_verify_roundtrips() {
        let tag = sign("hello", b"secret");
        assert!(verify("hello", b"secret", &tag));
    }

    #[test]
    fn wrong_key_fails() {
        let tag = sign("hello", b"secret");
        assert!(!verify("hello", b"wrong", &tag));
    }

    #[test]
    fn tampered_payload_fails() {
        let tag = sign("hello", b"secret");
        assert!(!verify("hello!", b"secret", &tag));
    }

    #[test]
    fn garbage_tag_fails() {
        assert!(!verify("hello", b"secret", "not-hex-zz"));
    }
}
