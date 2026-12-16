//! Patrones de exclusión estilo .gitignore (subconjunto simple pero útil):
//! - un nombre suelto (`target`, `node_modules`) excluye cualquier componente
//!   de ruta que coincida exactamente,
//! - un patrón con `*` hace glob sobre el nombre de archivo (`*.log`, `*.tmp`).
//!
//! No pretende ser gitignore completo — cubre el 90% de casos reales.

use std::ffi::OsStr;
use std::path::Path;

/// Exclusiones por defecto: artefactos de compilación, dependencias y ruido.
pub const DEFAULT_PATTERNS: [&str; 5] = ["target", "node_modules", ".git", "*.log", "*.tmp"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreSet {
    patterns: Vec<String>,
}

impl Default for IgnoreSet {
    fn default() -> Self {
        Self::from_patterns(DEFAULT_PATTERNS.iter().map(ToString::to_string).collect())
    }
}

impl IgnoreSet {
    /// Construye desde texto multilínea (una regla por línea, `#` = comentario).
    pub fn from_text(text: &str) -> Self {
        Self::from_patterns(text.lines().map(String::from).collect())
    }

    /// Construye desde una lista de reglas, descartando vacías y comentarios.
    pub fn from_patterns(patterns: Vec<String>) -> Self {
        let patterns = patterns
            .into_iter()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        Self { patterns }
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn to_text(&self) -> String {
        self.patterns.join("\n")
    }

    /// ¿Debe ignorarse esta ruta relativa? Se comprueba cada componente
    /// (para excluir directorios enteros) y el nombre de archivo (para globs).
    pub fn is_ignored(&self, relative: &Path) -> bool {
        let name = relative.file_name().and_then(OsStr::to_str);
        self.patterns.iter().any(|pattern| {
            if pattern.contains('*') {
                name.is_some_and(|name| glob_match(pattern, name))
            } else {
                relative.components().any(|component| component.as_os_str() == pattern.as_str())
            }
        })
    }

    /// ¿Se puede podar un directorio con este nombre sin descender en él?
    /// Solo por nombre exacto: es justo el caso en que `is_ignored` excluiría
    /// todo lo que contiene, así que podar no cambia el resultado.
    pub fn prunes_dir(&self, name: &OsStr) -> bool {
        self.patterns
            .iter()
            .any(|pattern| !pattern.contains('*') && name == pattern.as_str())
    }
}

/// Glob mínimo: solo soporta `*` (cero o más caracteres). Suficiente para
/// `*.log`, `cache*`, etc. Implementado con dos punteros, sin regex.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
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

    #[test]
    fn comments_and_blank_lines_are_dropped() {
        let set = IgnoreSet::from_text("# build output\n\n  target  \n");
        assert_eq!(set.patterns(), ["target".to_string()]);
    }

    #[test]
    fn prunes_only_exact_directory_names() {
        let set = IgnoreSet::from_text("node_modules\ncache*");
        assert!(set.prunes_dir(OsStr::new("node_modules")));
        assert!(!set.prunes_dir(OsStr::new("cache_dir")));
        assert!(!set.prunes_dir(OsStr::new("src")));
    }
}
