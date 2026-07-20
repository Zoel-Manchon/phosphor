use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read};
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
}

impl Baseline {
    /// Recorre `root` y hashea cada archivo regular, saltándose el propio
    /// baseline y todo lo que case con `ignore`.
    pub fn scan(root: &Path, ignore: &IgnoreSet) -> io::Result<Self> {
        let mut entries = BTreeMap::new();

        for entry in WalkDir::new(root).into_iter().filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            if entry.file_name() == BASELINE_FILENAME {
                continue;
            }
            let relative = entry
                .path()
                .strip_prefix(root)
                .expect("walkdir yields paths under root")
                .to_path_buf();

            if ignore.is_ignored(&relative) {
                continue;
            }
            entries.insert(relative, hash_file(entry.path())?);
        }

        Ok(Self {
            root: root.to_path_buf(),
            entries,
        })
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let json = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&json)?)
    }
}

/// SHA-256 en streaming: buffer de 64 KiB, memoria constante
/// aunque el archivo pese gigas.
pub fn hash_file(path: &Path) -> io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hashguard_test_{name}_{}", std::process::id()));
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

        let baseline = Baseline::scan(&dir, &IgnoreSet::from_text("")).unwrap();

        assert_eq!(baseline.entries.len(), 2);
        assert!(baseline.entries.contains_key(Path::new("a.txt")));
        assert!(baseline.entries.contains_key(Path::new("sub/b.txt")));
    }

    #[test]
    fn scan_excludes_baseline_and_ignored() {
        let dir = temp_dir("exclude");
        fs::write(dir.join("real.txt"), b"data").unwrap();
        fs::write(dir.join(BASELINE_FILENAME), b"{}").unwrap();
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("target/junk.o"), b"x").unwrap();

        let baseline = Baseline::scan(&dir, &IgnoreSet::from_text("target")).unwrap();

        assert_eq!(baseline.entries.len(), 1);
        assert!(baseline.entries.contains_key(Path::new("real.txt")));
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = temp_dir("roundtrip");
        fs::write(dir.join("f.txt"), b"data").unwrap();
        let baseline = Baseline::scan(&dir, &IgnoreSet::from_text("")).unwrap();

        let store = dir.join("baseline.json");
        baseline.save(&store).unwrap();
        assert_eq!(Baseline::load(&store).unwrap(), baseline);
    }
}
