use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use super::ignore::IgnoreSet;
use super::BASELINE_FILENAME;

/// Instantánea de integridad: ruta relativa → hash SHA-256 (hex).
/// BTreeMap y no HashMap: orden determinista, diffs estables, JSON legible.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Baseline {
    pub root: PathBuf,
    pub entries: BTreeMap<PathBuf, String>,
    /// Patrones de exclusión vigentes al anclar. Se guardan con el baseline
    /// para que las verificaciones posteriores usen exactamente las mismas
    /// reglas (y, si está firmado, para que la firma también las cubra: un
    /// atacante no puede añadir `*` a la lista sin invalidarla).
    /// `None` en baselines escritos por versiones anteriores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore: Option<Vec<String>>,
}

/// Algo que el escaneo no pudo leer (permisos, archivo bloqueado…).
#[derive(Debug, Clone, PartialEq)]
pub struct Unreadable {
    pub path: PathBuf,
    pub reason: String,
}

/// Resultado de recorrer una carpeta: la instantánea más lo que no se pudo leer.
/// Un archivo ilegible no aborta el escaneo entero; se informa aparte.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    pub baseline: Baseline,
    pub unreadable: Vec<Unreadable>,
}

/// Prefijo del "hash" de un enlace simbólico: se registra su destino, no su
/// contenido, para que cambiar un archivo por un enlace (o añadir uno) se vea.
pub const SYMLINK_PREFIX: &str = "symlink:";

impl Baseline {
    /// Recorre `root` y hashea cada archivo regular, saltándose el propio
    /// baseline y todo lo que case con `ignore`. Solo falla si `root` mismo
    /// no se puede leer.
    pub fn scan(root: &Path, ignore: &IgnoreSet) -> io::Result<Scan> {
        let mut entries = BTreeMap::new();
        let mut unreadable = Vec::new();
        let own_store = Path::new(BASELINE_FILENAME);

        // Las carpetas excluidas enteras se podan sin descender en ellas:
        // recorrer todo `node_modules` para luego descartarlo era tiempo perdido.
        let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
            entry.depth() == 0
                || !entry.file_type().is_dir()
                || !entry.path().strip_prefix(root).is_ok_and(|relative| ignore.prunes_dir(relative))
        });

        for item in walker {
            let entry = match item {
                Ok(entry) => entry,
                // El motivo a secas: la ruta ya la pone quien muestra el error.
                Err(error) if error.depth() == 0 => {
                    return Err(error.into_io_error().unwrap_or_else(|| io::Error::other("the folder can't be read")));
                }
                Err(error) => {
                    let path = error
                        .path()
                        .and_then(|p| p.strip_prefix(root).ok())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from("(unknown)"));
                    let reason = error.io_error().map_or_else(|| error.to_string(), ToString::to_string);
                    unreadable.push(Unreadable { path, reason });
                    continue;
                }
            };

            let file_type = entry.file_type();
            if !file_type.is_file() && !file_type.is_symlink() {
                continue;
            }
            let relative = entry
                .path()
                .strip_prefix(root)
                .expect("walkdir yields paths under root")
                .to_path_buf();

            // Solo el baseline de la raíz es nuestro. Un archivo con el mismo
            // nombre en cualquier otra carpeta es contenido normal y se vigila:
            // si no, sería un escondite perfecto.
            if relative == own_store || ignore.is_ignored(&relative) {
                continue;
            }

            // El baseline es JSON y solo admite nombres Unicode. Un único nombre
            // que no lo sea impedía guardar el baseline entero; ahora se informa
            // como ilegible y el resto de la carpeta queda cubierto.
            if relative.to_str().is_none() {
                unreadable.push(Unreadable { path: relative, reason: "its name isn't valid Unicode".into() });
                continue;
            }

            let digest = if file_type.is_symlink() {
                std::fs::read_link(entry.path()).map(|target| format!("{SYMLINK_PREFIX}{}", target.display()))
            } else {
                hash_file(entry.path())
            };
            match digest {
                Ok(digest) => {
                    entries.insert(relative, digest);
                }
                Err(error) => unreadable.push(Unreadable { path: relative, reason: error.to_string() }),
            }
        }

        Ok(Scan {
            baseline: Self {
                root: root.to_path_buf(),
                entries,
                ignore: Some(ignore.patterns().to_vec()),
            },
            unreadable,
        })
    }

    /// Las reglas de exclusión con las que se ancló este baseline, o `fallback`
    /// si es de una versión que no las guardaba.
    pub fn ignore_set(&self, fallback: &IgnoreSet) -> IgnoreSet {
        match &self.ignore {
            Some(patterns) => IgnoreSet::from_patterns(patterns.clone()),
            None => fallback.clone(),
        }
    }
}

/// SHA-256 en streaming: buffer de 64 KiB, memoria constante
/// aunque el archivo pese gigas.
pub fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;

    pub(crate) fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("phosphor_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hashes_known_content() {
        let dir = temp_dir("known");
        fs::write(dir.join("hello.txt"), b"hello world").unwrap();
        assert_eq!(
            hash_file(&dir.join("hello.txt")).unwrap(),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn scan_collects_relative_paths() {
        let dir = temp_dir("scan");
        fs::write(dir.join("a.txt"), b"aaa").unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/b.txt"), b"bbb").unwrap();

        let scan = Baseline::scan(&dir, &IgnoreSet::from_text("")).unwrap();

        assert_eq!(scan.baseline.entries.len(), 2);
        assert!(scan.baseline.entries.contains_key(Path::new("a.txt")));
        assert!(scan.baseline.entries.contains_key(&Path::new("sub").join("b.txt")));
        assert!(scan.unreadable.is_empty());
    }

    #[test]
    fn scan_excludes_baseline_and_ignored() {
        let dir = temp_dir("exclude");
        fs::write(dir.join("real.txt"), b"data").unwrap();
        fs::write(dir.join(BASELINE_FILENAME), b"{}").unwrap();
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("target/junk.o"), b"x").unwrap();

        let scan = Baseline::scan(&dir, &IgnoreSet::from_text("target")).unwrap();

        assert_eq!(scan.baseline.entries.len(), 1);
        assert!(scan.baseline.entries.contains_key(Path::new("real.txt")));
    }

    #[test]
    fn nested_baseline_name_is_not_a_hiding_place() {
        let dir = temp_dir("nested_store");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub").join(BASELINE_FILENAME), b"payload").unwrap();

        let scan = Baseline::scan(&dir, &IgnoreSet::from_text("")).unwrap();

        assert!(scan.baseline.entries.contains_key(&Path::new("sub").join(BASELINE_FILENAME)));
    }

    #[test]
    fn scan_records_the_rules_it_used() {
        let dir = temp_dir("rules");
        let scan = Baseline::scan(&dir, &IgnoreSet::from_text("*.log\ncache")).unwrap();
        assert_eq!(scan.baseline.ignore, Some(vec!["*.log".to_string(), "cache".to_string()]));
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_name_that_is_not_unicode_is_reported_and_does_not_block_saving() {
        #[cfg(windows)]
        let name = {
            use std::os::windows::ffi::OsStringExt;
            // Un sustituto suelto: NTFS lo admite, UTF-8 no.
            std::ffi::OsString::from_wide(&[0x0061, 0xD800, 0x0062])
        };
        #[cfg(target_os = "linux")]
        let name = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![b'a', 0xFF, b'b'])
        };
        let dir = temp_dir("not_unicode");
        fs::write(dir.join("ok.txt"), b"ok").unwrap();
        fs::write(dir.join(&name), b"payload").unwrap();

        let scan = Baseline::scan(&dir, &IgnoreSet::from_text("")).unwrap();

        assert_eq!(scan.baseline.entries.len(), 1);
        assert_eq!(scan.unreadable.len(), 1);
        assert!(serde_json::to_string(&scan.baseline).is_ok());
    }

    #[test]
    fn missing_root_is_an_error() {
        let dir = temp_dir("missing").join("does-not-exist");
        assert!(Baseline::scan(&dir, &IgnoreSet::from_text("")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_recorded_by_target() {
        let dir = temp_dir("symlink");
        fs::write(dir.join("real.txt"), b"data").unwrap();
        std::os::unix::fs::symlink("real.txt", dir.join("link")).unwrap();

        let scan = Baseline::scan(&dir, &IgnoreSet::from_text("")).unwrap();

        assert_eq!(scan.baseline.entries.get(Path::new("link")).map(String::as_str), Some("symlink:real.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn what_cannot_be_read_is_reported_and_never_as_deleted() {
        use crate::core::integrity::{diff, Kind};
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("no_permission");
        fs::write(dir.join("open.txt"), b"open").unwrap();
        fs::write(dir.join("secret.txt"), b"secret").unwrap();
        fs::create_dir(dir.join("locked")).unwrap();
        fs::write(dir.join("locked/inside.txt"), b"inside").unwrap();
        let rules = IgnoreSet::from_text("");
        let reference = Baseline::scan(&dir, &rules).unwrap().baseline;
        assert_eq!(reference.entries.len(), 3);

        let set_mode = |name: &str, mode| fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
        set_mode("secret.txt", 0o000);
        set_mode("locked", 0o000);
        let permissions_apply = File::open(dir.join("secret.txt")).is_err();
        let scan = Baseline::scan(&dir, &rules);
        // Antes de comprobar nada, para que la carpeta se pueda borrar.
        set_mode("secret.txt", 0o600);
        set_mode("locked", 0o700);

        // root lee cualquier archivo, tenga los permisos que tenga: dentro de un
        // contenedor no hay nada que probar. En CI los tests no corren como root.
        if !permissions_apply {
            return;
        }
        let findings = diff(&reference, &scan.unwrap());
        let found: Vec<_> = findings.iter().map(|f| (f.path().to_str().unwrap(), f.kind())).collect();
        assert_eq!(found, [("locked", Kind::Unreadable), ("secret.txt", Kind::Unreadable)]);
    }
}
