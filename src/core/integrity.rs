use crate::core::baseline::Baseline;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub enum Finding {
    Modified { path: PathBuf, expected: String, actual: String },
    Added { path: PathBuf },
    Deleted { path: PathBuf },
}

/// Compara el estado actual contra el baseline de referencia.
pub fn diff(reference: &Baseline, current: &Baseline) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (path, expected) in &reference.entries {
        match current.entries.get(path) {
            None => findings.push(Finding::Deleted { path: path.clone() }),
            Some(actual) if actual != expected => findings.push(Finding::Modified {
                path: path.clone(),
                expected: expected.clone(),
                actual: actual.clone(),
            }),
            Some(_) => {}
        }
    }

    for path in current.entries.keys() {
        if !reference.entries.contains_key(path) {
            findings.push(Finding::Added { path: path.clone() });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn baseline(entries: &[(&str, &str)]) -> Baseline {
        Baseline {
            root: PathBuf::from("/test"),
            entries: entries
                .iter()
                .map(|(p, h)| (PathBuf::from(p), h.to_string()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn identical_baselines_yield_no_findings() {
        let a = baseline(&[("f.txt", "abc")]);
        assert!(diff(&a, &a.clone()).is_empty());
    }

    #[test]
    fn detects_modification() {
        let reference = baseline(&[("f.txt", "abc")]);
        let current = baseline(&[("f.txt", "xyz")]);

        let findings = diff(&reference, &current);
        assert_eq!(findings.len(), 1);
        assert!(matches!(&findings[0], Finding::Modified { path, .. } if path == &PathBuf::from("f.txt")));
    }

    #[test]
    fn detects_added_and_deleted() {
        let reference = baseline(&[("old.txt", "abc")]);
        let current = baseline(&[("new.txt", "def")]);

        let findings = diff(&reference, &current);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| matches!(f, Finding::Deleted { path } if path == &PathBuf::from("old.txt"))));
        assert!(findings.iter().any(|f| matches!(f, Finding::Added { path } if path == &PathBuf::from("new.txt"))));
    }
}