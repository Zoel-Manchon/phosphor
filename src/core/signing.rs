//! Baseline firmado con HMAC-SHA256: "¿quién vigila al vigilante?".
//!
//! Sin firma, un atacante que modifica un archivo también puede reescribir
//! `.phosphor.json` para que el nuevo estado parezca legítimo. Con HMAC, el
//! archivo lleva un tag calculado sobre su contenido con una clave secreta;
//! sin la clave no se puede forjar un baseline válido. La clave la aporta el
//! operador (passphrase), nunca se guarda junto al baseline.
//!
//! Lo que teclea una persona es adivinable, y quien copie el archivo puede
//! probar millones de claves por segundo contra un HMAC a secas. Por eso la
//! clave del HMAC no es la passphrase sino el resultado de pasarla por
//! Argon2id, con una sal aleatoria nueva en cada firma: cada intento cuesta
//! 64 MiB de memoria y una fracción de segundo.

use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Envoltorio persistido: el JSON del baseline + su tag HMAC (hex).
#[derive(Serialize, Deserialize)]
pub struct SignedBaseline {
    pub payload: String, // JSON del Baseline, serializado
    pub hmac: String,    // HMAC-SHA256(payload) en hex
    /// Cómo se derivó la clave. `None` en los baselines firmados antes de la
    /// 0.2, que usaban la passphrase directamente. Quitar este campo no sirve
    /// para nada: el tag se calculó con la clave derivada y deja de cuadrar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<Kdf>,
}

/// Parámetros de Argon2id, guardados junto a la firma para poder repetirla.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kdf {
    pub algorithm: String,
    pub salt: String, // hex
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

const ARGON2ID: &str = "argon2id";

/// Topes al leer: los parámetros vienen de un archivo que controla el atacante,
/// y pedir 4 TiB de memoria tumbaría la app antes de comprobar nada.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_PASSES: u32 = 16;
const MAX_LANES: u32 = 16;

impl Kdf {
    /// Parámetros nuevos con sal aleatoria: 64 MiB y 3 pasadas, la opción de la
    /// RFC 9106 para equipos sin 2 GiB que dedicar a esto.
    pub fn fresh() -> Result<Self, String> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("no random numbers available: {e}"))?;
        Ok(Self {
            algorithm: ARGON2ID.into(),
            salt: encode_hex(&salt),
            memory_kib: 64 * 1024,
            passes: 3,
            lanes: 1,
        })
    }

    /// La clave del HMAC que corresponde a `passphrase`.
    pub fn derive(&self, passphrase: &[u8]) -> Result<[u8; 32], String> {
        if self.algorithm != ARGON2ID {
            return Err(format!("unknown key derivation “{}”", self.algorithm));
        }
        if self.memory_kib > MAX_MEMORY_KIB || self.passes > MAX_PASSES || self.lanes > MAX_LANES {
            return Err("its key derivation asks for more memory or time than phosphor allows".into());
        }
        let salt = decode_hex(&self.salt).ok_or("its salt isn't valid")?;
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32)).map_err(|e| e.to_string())?;
        let mut key = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, &salt, &mut key)
            .map_err(|e| e.to_string())?;
        Ok(key)
    }
}

fn mac_for(payload: &str, key: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    mac
}

/// Calcula el tag HMAC-SHA256 de `payload` con `key`.
pub fn sign(payload: &str, key: &[u8]) -> String {
    encode_hex(&mac_for(payload, key).finalize().into_bytes())
}

fn encode_hex(bytes: &[u8]) -> String {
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

    fn cheap(salt: &str) -> Kdf {
        Kdf { algorithm: ARGON2ID.into(), salt: salt.into(), memory_kib: 64, passes: 1, lanes: 1 }
    }

    #[test]
    fn derived_keys_depend_on_passphrase_and_salt() {
        let a = cheap("00112233445566778899aabbccddeeff");
        let b = cheap("ffeeddccbbaa99887766554433221100");
        assert_eq!(a.derive(b"secret").unwrap(), a.derive(b"secret").unwrap());
        assert_ne!(a.derive(b"secret").unwrap(), a.derive(b"Secret").unwrap());
        assert_ne!(a.derive(b"secret").unwrap(), b.derive(b"secret").unwrap());
        assert_ne!(Kdf::fresh().unwrap().salt, Kdf::fresh().unwrap().salt);
    }

    #[test]
    fn hostile_parameters_are_refused_before_spending_memory() {
        let salt = "00112233445566778899aabbccddeeff";
        assert!(Kdf { memory_kib: u32::MAX, ..cheap(salt) }.derive(b"k").is_err());
        assert!(Kdf { passes: u32::MAX, ..cheap(salt) }.derive(b"k").is_err());
        assert!(Kdf { lanes: u32::MAX, ..cheap(salt) }.derive(b"k").is_err());
        assert!(Kdf { algorithm: "none".into(), ..cheap(salt) }.derive(b"k").is_err());
        assert!(cheap("").derive(b"k").is_err());
        assert!(cheap("zz").derive(b"k").is_err());
    }

    #[test]
    fn multibyte_tag_fails_without_panicking() {
        // "aéb" mide 4 bytes: par, pero partir en el byte 2 corta la "é".
        assert!(!verify("hello", b"secret", "aéb"));
    }
}
