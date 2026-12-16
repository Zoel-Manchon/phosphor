//! Persistencia del baseline: lectura con verificación de firma y escritura
//! atómica. Toda la lógica de "¿me puedo fiar de este archivo?" vive aquí,
//! fuera de la UI, para poder probarla.

use super::baseline::{hash_file, Baseline};
use super::signing::{sign, verify, SignedBaseline};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Lo que encontramos al abrir el archivo de baseline.
#[derive(Debug)]
pub enum Loaded {
    /// Se puede usar: firma válida, o sin firma y sin clave que exigirla.
    Trusted { baseline: Baseline, signed: bool },
    /// Hay clave, pero el archivo no está firmado. Puede ser un baseline
    /// anterior a la clave… o uno reescrito por quien quitó la firma para
    /// esquivarla. Se usa, pero avisando.
    Unsigned(Baseline),
    /// Firmado, pero sin clave para comprobarlo.
    KeyRequired,
    /// La firma no corresponde: el archivo se editó o la clave es otra.
    Tampered,
    /// Existe pero no es un baseline legible (truncado, editado a mano…).
    Corrupt(String),
    /// Aún no hay baseline.
    Absent,
}

/// Lee y valida el baseline de `path` con `key` (vacía = sin clave).
pub fn load(path: &Path, key: &[u8]) -> Loaded {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Loaded::Absent,
        Err(error) => return Loaded::Corrupt(error.to_string()),
    };

    // ¿Es un baseline firmado? Intentamos el envoltorio primero.
    if let Ok(signed) = serde_json::from_str::<SignedBaseline>(&text) {
        if key.is_empty() {
            return Loaded::KeyRequired;
        }
        if !verify(&signed.payload, key, &signed.hmac) {
            return Loaded::Tampered;
        }
        return match serde_json::from_str(&signed.payload) {
            Ok(baseline) => Loaded::Trusted { baseline, signed: true },
            Err(error) => Loaded::Corrupt(error.to_string()),
        };
    }

    match serde_json::from_str::<Baseline>(&text) {
        Ok(baseline) if key.is_empty() => Loaded::Trusted { baseline, signed: false },
        Ok(baseline) => Loaded::Unsigned(baseline),
        Err(error) => Loaded::Corrupt(error.to_string()),
    }
}

/// Guarda el baseline, firmado si hay clave. Escribe a un temporal y lo
/// renombra encima: un corte a mitad de escritura no deja un baseline roto.
pub fn save(path: &Path, baseline: &Baseline, key: &[u8]) -> io::Result<()> {
    let json = if key.is_empty() {
        serde_json::to_string_pretty(baseline)?
    } else {
        let payload = serde_json::to_string(baseline)?;
        let hmac = sign(&payload, key);
        serde_json::to_string_pretty(&SignedBaseline { payload, hmac })?
    };
    write_atomic(path, json.as_bytes())
}

/// Huella del archivo de baseline tal como está en disco (`None` si no existe).
/// Sirve para notar que alguien lo reescribió o lo borró mientras vigilamos.
pub fn fingerprint(path: &Path) -> io::Result<Option<String>> {
    match hash_file(path) {
        Ok(digest) => Ok(Some(digest)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let result = (|| {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::baseline::tests::temp_dir;
    use crate::core::ignore::IgnoreSet;
    use crate::core::BASELINE_FILENAME;
    use std::fs;

    fn anchored(name: &str) -> (std::path::PathBuf, Baseline) {
        let dir = temp_dir(name);
        fs::write(dir.join("f.txt"), b"data").unwrap();
        let scan = Baseline::scan(&dir, &IgnoreSet::default()).unwrap();
        (dir, scan.baseline)
    }

    #[test]
    fn plain_roundtrip_without_key() {
        let (dir, baseline) = anchored("store_plain");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"").unwrap();
        assert!(matches!(load(&path, b""), Loaded::Trusted { baseline: b, signed: false } if b == baseline));
        assert!(!dir.join(".phosphor.json.tmp").exists());
    }

    #[test]
    fn signed_roundtrip_with_key() {
        let (dir, baseline) = anchored("store_signed");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"k").unwrap();
        assert!(matches!(load(&path, b"k"), Loaded::Trusted { baseline: b, signed: true } if b == baseline));
    }

    #[test]
    fn signed_without_key_asks_for_it() {
        let (dir, baseline) = anchored("store_needs_key");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"k").unwrap();
        assert!(matches!(load(&path, b""), Loaded::KeyRequired));
    }

    #[test]
    fn wrong_key_or_edit_is_tampering() {
        let (dir, baseline) = anchored("store_tampered");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"k").unwrap();
        assert!(matches!(load(&path, b"other"), Loaded::Tampered));

        let forged = fs::read_to_string(&path).unwrap().replace("f.txt", "g.txt");
        fs::write(&path, forged).unwrap();
        assert!(matches!(load(&path, b"k"), Loaded::Tampered));
    }

    #[test]
    fn stripped_signature_is_flagged_when_a_key_is_set() {
        let (dir, baseline) = anchored("store_downgrade");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"").unwrap();
        assert!(matches!(load(&path, b"k"), Loaded::Unsigned(_)));
    }

    #[test]
    fn garbage_is_corrupt_not_absent() {
        let dir = temp_dir("store_corrupt");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, b"{ not json").unwrap();
        assert!(matches!(load(&path, b""), Loaded::Corrupt(_)));
        assert!(matches!(load(&dir.join("missing.json"), b""), Loaded::Absent));
    }

    #[test]
    fn fingerprint_tracks_rewrites_and_removal() {
        let (dir, baseline) = anchored("store_fingerprint");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"").unwrap();
        let first = fingerprint(&path).unwrap();
        assert!(first.is_some());

        fs::write(&path, b"{}").unwrap();
        assert_ne!(fingerprint(&path).unwrap(), first);

        fs::remove_file(&path).unwrap();
        assert_eq!(fingerprint(&path).unwrap(), None);
    }
}
