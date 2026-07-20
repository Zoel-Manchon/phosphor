//! Patrones de exclusión estilo .gitignore (subconjunto simple pero útil):
//! - un nombre suelto (`target`, `node_modules`) excluye cualquier componente
//!   de ruta que coincida exactamente,
//! - un patrón con `*` hace glob sobre el nombre de archivo (`*.log`, `*.tmp`).
//! No pretende ser gitignore completo — cubre el 90% de casos reales.

#[derive(Debug, Clone)]
pub struct IgnoreSet {
    patterns: Vec<String>,
}

impl Default for IgnoreSet {
    fn default() -> Self {
        Self {
            patterns: ["target", "node_modules", ".git", "*.log", "*.tmp"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }
}

impl IgnoreSet {
    /// Construye desde texto multilínea (una regla por línea, `#` = comentario).
    pub fn from_text(text: &str) -> Self {
        let patterns = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(String::from)
            .collect();
        Self { patterns }
    }

    pub fn to_text(&self) -> String {
        self.patterns.join("\n")
    }

    /// ¿Debe ignorarse esta ruta relativa? Se comprueba cada componente
    /// (para excluir directorios enteros) y el nombre de archivo (para globs).
    pub fn is_ignored(&self, relative: &std::path::Path) -> bool {
        for pattern in &self.patterns {
            if pattern.contains('*') {
                if let Some(name) = relative.file_name().and_then(|n| n.to_str()) {
                    if glob_match(pattern, name) {
                        return true;
                    }
                }
            } else {
                for component in relative.components() {
                    if component.as_os_str() == pattern.as_str() {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// Glob mínimo: solo soporta `*` (cero o más caracteres). Suficiente para
/// `*.log`, `cache*`, etc. Implementado con dos punteros, sin regex.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn ignores_directory_component() {
        let set = IgnoreSet::from_text("target\nnode_modules");
        assert!(set.is_ignored(Path::new("target/debug/app")));
        assert!(set.is_ignored(Path::new("src/node_modules/x.js")));
        assert!(!set.is_ignored(Path::new("src/main.rs")));
    }

    #[test]
    fn ignores_glob_on_filename() {
        let set = IgnoreSet::from_text("*.log\n*.tmp");
        assert!(set.is_ignored(Path::new("logs/server.log")));
        assert!(set.is_ignored(Path::new("a.tmp")));
        assert!(!set.is_ignored(Path::new("notes.txt")));
    }

    #[test]
    fn glob_matches_basic_patterns() {
        assert!(glob_match("*.log", "x.log"));
        assert!(glob_match("cache*", "cache_2024"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("*.log", "x.txt"));
    }
}
