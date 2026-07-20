//! Export de findings para ingestión externa (SIEM).
//! Dos formatos: JSON estructurado y CEF (Common Event Format, ArcSight).

use crate::core::integrity::Finding;

pub fn to_json(root: &std::path::Path, findings: &[Finding]) -> String {
    let items: Vec<_> = findings
        .iter()
        .map(|f| {
            let (kind, path) = match f {
                Finding::Modified { path, .. } => ("modified", path),
                Finding::Added { path } => ("added", path),
                Finding::Deleted { path } => ("deleted", path),
            };
            serde_json::json!({ "kind": kind, "path": path.display().to_string() })
        })
        .collect();

    serde_json::to_string_pretty(&serde_json::json!({
        "tool": "hashguard",
        "root": root.display().to_string(),
        "verdict": if findings.is_empty() { "clean" } else { "violations" },
        "count": findings.len(),
        "findings": items,
    }))
    .unwrap_or_default()
}

/// Common Event Format: una línea por finding, campo `CEF:0|vendor|product|...`.
pub fn to_cef(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|f| {
            let (name, severity, path) = match f {
                Finding::Modified { path, .. } => ("File Modified", 7, path),
                Finding::Added { path } => ("File Added", 5, path),
                Finding::Deleted { path } => ("File Deleted", 6, path),
            };
            format!(
                "CEF:0|hashguard|hashguard|0.1|{}|{}|{}|fname={}",
                name.replace(' ', "_"),
                name,
                severity,
                path.display()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn json_includes_verdict_and_count() {
        let findings = vec![Finding::Added { path: PathBuf::from("new.txt") }];
        let json = to_json(std::path::Path::new("/x"), &findings);
        assert!(json.contains("\"verdict\": \"violations\""));
        assert!(json.contains("new.txt"));
    }

    #[test]
    fn cef_one_line_per_finding() {
        let findings = vec![
            Finding::Added { path: PathBuf::from("a") },
            Finding::Deleted { path: PathBuf::from("b") },
        ];
        assert_eq!(to_cef(&findings).lines().count(), 2);
        assert!(to_cef(&findings).contains("CEF:0|hashguard"));
    }
}
