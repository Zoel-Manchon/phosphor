//! Baseline firmado con HMAC-SHA256: "¿quién vigila al vigilante?".
//!
//! Sin firma, un atacante que modifica un archivo también puede reescribir
//! `.phosphor.json` para que el nuevo estado parezca legítimo. Con HMAC, el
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

fn mac_for(payload: &str, key: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    mac
}

/// Calcula el tag HMAC-SHA256 de `payload` con `key`.
pub fn sign(payload: &str, key: &[u8]) -> String {
    let bytes = mac_for(payload, key).finalize().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verifica en tiempo constante que `tag` corresponde a `payload` bajo `key`.
pub fn verify(payload: &str, key: &[u8], tag: &str) -> bool {
    let Some(expected) = decode_hex(tag) else {
        return false;
    };
    // verify_slice hace comparación en tiempo constante — no filtra por timing.
    mac_for(payload, key).verify_slice(&expected).is_ok()
}

/// Decodifica hex trabajando sobre bytes, no sobre `&str`: el tag viene de un
/// archivo que controla el atacante, y cortar un `&str` por la mitad de un
/// carácter multibyte haría entrar en pánico a la app (y apagaría el monitor).
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?))
        .collect()
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|d| d as u8)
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
    fn uppercase_tag_still_verifies() {
        let tag = sign("hello", b"secret").to_uppercase();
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

    #[test]
    fn multibyte_tag_fails_without_panicking() {
        // "aéb" mide 4 bytes: par, pero partir en el byte 2 corta la "é".
        assert!(!verify("hello", b"secret", "aéb"));
    }
}
