//! Export de findings para ingestión externa (SIEM).
//! Dos formatos: JSON estructurado y CEF (Common Event Format, ArcSight).

use crate::core::integrity::Finding;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const PRODUCT: &str = "phosphor";
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Milisegundos desde la época Unix, el formato de `rt` en CEF.
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

pub fn to_json(root: &Path, findings: &[Finding], generated_at_ms: u128) -> String {
    let items: Vec<_> = findings
        .iter()
        .map(|finding| {
            let mut item = serde_json::json!({
                "kind": finding.kind().label().to_lowercase(),
                "path": finding.path().display().to_string(),
            });
            match finding {
                Finding::Modified { expected, actual, .. } => {
                    item["expected_sha256"] = expected.as_str().into();
                    item["actual_sha256"] = actual.as_str().into();
                }
                Finding::Added { actual, .. } => item["actual_sha256"] = actual.as_str().into(),
                Finding::Deleted { expected, .. } => item["expected_sha256"] = expected.as_str().into(),
                Finding::Unreadable { reason, .. } => item["reason"] = reason.as_str().into(),
            }
            item
        })
        .collect();

    serde_json::to_string_pretty(&serde_json::json!({
        "tool": PRODUCT,
        "version": VERSION,
        "generated_at_ms": generated_at_ms as u64,
        "root": root.display().to_string(),
        "verdict": if findings.is_empty() { "clean" } else { "violations" },
        "count": findings.len(),
        "findings": items,
    }))
    .unwrap_or_default()
}

/// Common Event Format: una línea por finding.
/// `CEF:0|vendor|product|version|signatureId|name|severity|extension`
pub fn to_cef(root: &Path, findings: &[Finding], generated_at_ms: u128) -> String {
    findings
        .iter()
        .map(|finding| {
            let (signature, name, severity) = match finding {
                Finding::Modified { .. } => ("file-modified", "File modified", 7),
                Finding::Deleted { .. } => ("file-deleted", "File deleted", 6),
                Finding::Added { .. } => ("file-added", "File added", 5),
                Finding::Unreadable { .. } => ("file-unreadable", "File unreadable", 4),
            };
            let mut extension = vec![
                ("rt", generated_at_ms.to_string()),
                ("fname", finding.path().display().to_string()),
                ("filePath", root.join(finding.path()).display().to_string()),
            ];
            match finding {
                Finding::Modified { expected, actual, .. } => {
                    extension.push(("oldFileHash", expected.clone()));
                    extension.push(("fileHash", actual.clone()));
                }
                Finding::Added { actual, .. } => extension.push(("fileHash", actual.clone())),
                Finding::Deleted { expected, .. } => extension.push(("oldFileHash", expected.clone())),
                Finding::Unreadable { reason, .. } => extension.push(("reason", reason.clone())),
            }
            let extension = extension
                .iter()
                .map(|(key, value)| format!("{key}={}", cef_value(value)))
                .collect::<Vec<_>>()
                .join(" ");
            format!(
                "CEF:0|{}|{}|{}|{}|{}|{severity}|{extension}",
                cef_header(PRODUCT),
                cef_header(PRODUCT),
                cef_header(VERSION),
                cef_header(signature),
                cef_header(name),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// En la cabecera CEF hay que escapar `\` y `|`.
fn cef_header(value: &str) -> String {
    value.replace('\\', "\\\\").replace('|', "\\|")
}

/// En la extensión CEF hay que escapar `\`, `=` y los saltos de línea. Sin
/// esto, cualquier ruta de Windows (`C:\srv\app`) rompía el evento.
fn cef_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn json_includes_verdict_count_and_hashes() {
        let findings = vec![
            Finding::Added { path: PathBuf::from("new.txt"), actual: "cc".into() },
            Finding::Modified { path: PathBuf::from("m.txt"), expected: "aa".into(), actual: "bb".into() },
        ];
        let json = to_json(Path::new("/x"), &findings, 1_700_000_000_000);
        assert!(json.contains("\"verdict\": \"violations\""));
        assert!(json.contains("\"tool\": \"phosphor\""));
        assert!(json.contains("new.txt"));
        assert!(json.contains("\"expected_sha256\": \"aa\""));
        assert!(json.contains("\"actual_sha256\": \"bb\""));
        assert!(json.contains("\"actual_sha256\": \"cc\""));
    }

    #[test]
    fn json_clean_verdict() {
        assert!(to_json(Path::new("/x"), &[], 0).contains("\"verdict\": \"clean\""));
    }

    #[test]
    fn cef_one_line_per_finding() {
        let findings = vec![
            Finding::Added { path: PathBuf::from("a"), actual: "aa".into() },
            Finding::Deleted { path: PathBuf::from("b"), expected: "bb".into() },
        ];
        let cef = to_cef(Path::new("/x"), &findings, 0);
        assert_eq!(cef.lines().count(), 2);
        assert!(cef.starts_with("CEF:0|phosphor|phosphor|"));
        assert!(cef.contains(" fileHash=aa") && cef.contains(" oldFileHash=bb"));
    }

    #[test]
    fn cef_escapes_windows_paths_and_separators() {
        let findings = vec![Finding::Added { path: PathBuf::from(r"dir\a=b|c.txt"), actual: "aa".into() }];
        let cef = to_cef(Path::new("/x"), &findings, 0);
        assert!(cef.contains(r"fname=dir\\a\=b|c.txt"), "{cef}");
    }

    #[test]
    fn cef_header_escapes_pipes() {
        assert_eq!(cef_header(r"a|b\c"), r"a\|b\\c");
    }
}
