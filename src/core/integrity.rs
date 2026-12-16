use crate::core::baseline::{Baseline, Scan};
use std::path::{Path, PathBuf};

/// Clase de hallazgo, sin datos: para filtros, recuentos y etiquetas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Modified,
    Added,
    Deleted,
    Unreadable,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Modified, Kind::Added, Kind::Deleted, Kind::Unreadable];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Modified => "Modified",
            Kind::Added => "Added",
            Kind::Deleted => "Deleted",
            Kind::Unreadable => "Unreadable",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Finding {
    Modified { path: PathBuf, expected: String, actual: String },
    Added { path: PathBuf },
    Deleted { path: PathBuf },
    /// No se pudo leer: ni se confirma ni se descarta un cambio.
    Unreadable { path: PathBuf, reason: String },
}

impl Finding {
    pub fn kind(&self) -> Kind {
        match self {
            Finding::Modified { .. } => Kind::Modified,
            Finding::Added { .. } => Kind::Added,
            Finding::Deleted { .. } => Kind::Deleted,
            Finding::Unreadable { .. } => Kind::Unreadable,
        }
    }

    pub fn path(&self) -> &Path {
        match self {
            Finding::Modified { path, .. }
            | Finding::Added { path }
            | Finding::Deleted { path }
            | Finding::Unreadable { path, .. } => path,
        }
    }
}

/// Compara el estado actual contra el baseline de referencia. Lo que no se
/// pudo leer se informa como ilegible, nunca como borrado: no sabemos si lo está.
/// El resultado va ordenado por ruta.
pub fn diff(reference: &Baseline, current: &Scan) -> Vec<Finding> {
    let entries = &current.baseline.entries;
    let blocked = |path: &Path| current.unreadable.iter().any(|u| path.starts_with(&u.path));
    let mut findings = Vec::new();

    for (path, expected) in &reference.entries {
        match entries.get(path) {
            None if blocked(path) => {}
            None => findings.push(Finding::Deleted { path: path.clone() }),
            Some(actual) if actual != expected => findings.push(Finding::Modified {
                path: path.clone(),
                expected: expected.clone(),
                actual: actual.clone(),
            }),
            Some(_) => {}
        }
    }

    for path in entries.keys() {
        if !reference.entries.contains_key(path) {
            findings.push(Finding::Added { path: path.clone() });
        }
    }

    for item in &current.unreadable {
        findings.push(Finding::Unreadable {
            path: item.path.clone(),
            reason: item.reason.clone(),
        });
    }

    findings.sort_by(|a, b| a.path().cmp(b.path()));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::baseline::Unreadable;
    use std::collections::BTreeMap;

    fn baseline(entries: &[(&str, &str)]) -> Baseline {
        Baseline {
            root: PathBuf::from("/test"),
            entries: entries
                .iter()
                .map(|(p, h)| (PathBuf::from(p), h.to_string()))
                .collect::<BTreeMap<_, _>>(),
            ignore: None,
        }
    }

    fn scan(entries: &[(&str, &str)], unreadable: &[&str]) -> Scan {
        Scan {
            baseline: baseline(entries),
            unreadable: unreadable
                .iter()
                .map(|p| Unreadable { path: PathBuf::from(p), reason: "denied".into() })
                .collect(),
        }
    }

    #[test]
    fn identical_baselines_yield_no_findings() {
        let a = baseline(&[("f.txt", "abc")]);
        assert!(diff(&a, &scan(&[("f.txt", "abc")], &[])).is_empty());
    }

    #[test]
    fn detects_modification() {
        let reference = baseline(&[("f.txt", "abc")]);
        let findings = diff(&reference, &scan(&[("f.txt", "xyz")], &[]));
        assert_eq!(findings.len(), 1);
        assert!(matches!(&findings[0], Finding::Modified { path, .. } if path == &PathBuf::from("f.txt")));
    }

    #[test]
    fn detects_added_and_deleted() {
        let reference = baseline(&[("old.txt", "abc")]);
        let findings = diff(&reference, &scan(&[("new.txt", "def")], &[]));
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| matches!(f, Finding::Deleted { path } if path == &PathBuf::from("old.txt"))));
        assert!(findings.iter().any(|f| matches!(f, Finding::Added { path } if path == &PathBuf::from("new.txt"))));
    }

    #[test]
    fn unreadable_is_not_reported_as_deleted() {
        let reference = baseline(&[("locked/a.txt", "abc"), ("b.txt", "def")]);
        let findings = diff(&reference, &scan(&[("b.txt", "def")], &["locked"]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind(), Kind::Unreadable);
    }

    #[test]
    fn findings_are_sorted_by_path() {
        let reference = baseline(&[("b.txt", "1"), ("d.txt", "2")]);
        let findings = diff(&reference, &scan(&[("a.txt", "0"), ("d.txt", "3")], &[]));
        let paths: Vec<_> = findings.iter().map(|f| f.path().to_path_buf()).collect();
        assert_eq!(paths, [PathBuf::from("a.txt"), PathBuf::from("b.txt"), PathBuf::from("d.txt")]);
    }
}
