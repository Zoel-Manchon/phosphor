//! Persistencia del baseline: lectura con verificación de firma y escritura
//! atómica. Toda la lógica de "¿me puedo fiar de este archivo?" vive aquí,
//! fuera de la UI, para poder probarla.

use super::baseline::{hash_file, Baseline};
use super::signing::{sign, verify, Kdf, SignedBaseline};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

/// Lo que encontramos al abrir el archivo de baseline.
#[derive(Debug)]
pub enum Loaded {
    /// Se puede usar: firma válida, o sin firma y sin clave que exigirla.
    /// `outdated`: la firma vale, pero es de antes de derivar la clave con
    /// Argon2id; conviene volver a firmar.
    Trusted { baseline: Baseline, signed: bool, outdated: bool },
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
        let valid = match &signed.kdf {
            Some(kdf) => match kdf.derive(key) {
                Ok(derived) => verify(&signed.payload, &derived, &signed.hmac),
                Err(reason) => return Loaded::Corrupt(reason),
            },
            None => verify(&signed.payload, key, &signed.hmac),
        };
        if !valid {
            return Loaded::Tampered;
        }
        return match serde_json::from_str(&signed.payload) {
            Ok(baseline) => Loaded::Trusted { baseline, signed: true, outdated: signed.kdf.is_none() },
            Err(error) => Loaded::Corrupt(error.to_string()),
        };
    }

    match serde_json::from_str::<Baseline>(&text) {
        Ok(baseline) if key.is_empty() => Loaded::Trusted { baseline, signed: false, outdated: false },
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
        let kdf = Kdf::fresh().map_err(io::Error::other)?;
        let derived = kdf.derive(key).map_err(io::Error::other)?;
        let hmac = sign(&payload, &derived);
        serde_json::to_string_pretty(&SignedBaseline { payload, hmac, kdf: Some(kdf) })?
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
    // El temporal tiene un nombre predecible en una carpeta donde quizá escriba
    // un atacante. Si deja ahí un enlace a otro archivo, abrirlo sin más lo
    // sobrescribiría con nuestros permisos. Se quita lo que haya (también los
    // restos de un corte anterior) y `create_new` se niega a seguir enlaces.
    match std::fs::remove_file(&tmp) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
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
        assert!(matches!(load(&path, b""), Loaded::Trusted { baseline: b, signed: false, .. } if b == baseline));
        assert!(!dir.join(".phosphor.json.tmp").exists());
    }

    #[test]
    fn signed_roundtrip_with_key() {
        let (dir, baseline) = anchored("store_signed");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"k").unwrap();
        assert!(matches!(load(&path, b"k"), Loaded::Trusted { baseline: b, signed: true, outdated: false } if b == baseline));
    }

    /// Un baseline firmado por la 0.1: HMAC directo con la passphrase.
    fn save_legacy(path: &Path, baseline: &Baseline, key: &[u8]) {
        let payload = serde_json::to_string(baseline).unwrap();
        let hmac = sign(&payload, key);
        fs::write(path, serde_json::to_string(&SignedBaseline { payload, hmac, kdf: None }).unwrap()).unwrap();
    }

    #[test]
    fn baselines_signed_by_older_versions_still_open() {
        let (dir, baseline) = anchored("store_legacy");
        let path = dir.join(BASELINE_FILENAME);
        save_legacy(&path, &baseline, b"k");
        assert!(matches!(load(&path, b"k"), Loaded::Trusted { baseline: b, signed: true, outdated: true } if b == baseline));
        assert!(matches!(load(&path, b"other"), Loaded::Tampered));
    }

    #[test]
    fn dropping_the_key_derivation_does_not_help_an_attacker() {
        let (dir, baseline) = anchored("store_kdf_strip");
        let path = dir.join(BASELINE_FILENAME);
        save(&path, &baseline, b"k").unwrap();
        let mut signed: SignedBaseline = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        signed.kdf = None;
        fs::write(&path, serde_json::to_string(&signed).unwrap()).unwrap();
        assert!(matches!(load(&path, b"k"), Loaded::Tampered));
    }

    #[test]
    fn a_leftover_temporary_file_does_not_block_saving() {
        let (dir, baseline) = anchored("store_leftover");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(dir.join(".phosphor.json.tmp"), b"half a baseline").unwrap();
        save(&path, &baseline, b"").unwrap();
        assert!(matches!(load(&path, b""), Loaded::Trusted { .. }));
        assert!(!dir.join(".phosphor.json.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_is_not_written_through() {
        let (dir, baseline) = anchored("store_planted");
        let victim = temp_dir("store_victim").join("victim.txt");
        fs::write(&victim, b"precious").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(".phosphor.json.tmp")).unwrap();
        save(&dir.join(BASELINE_FILENAME), &baseline, b"").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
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
