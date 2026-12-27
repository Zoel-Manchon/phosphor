//! Patrones de exclusión estilo .gitignore (subconjunto simple pero útil):
//! - un nombre suelto (`target`, `node_modules`) excluye cualquier componente
//!   de ruta que coincida exactamente,
//! - un patrón con `*` hace glob sobre el nombre de archivo (`*.log`, `*.tmp`),
//! - una barra final (`target/`, `cache*/`) limita el patrón a carpetas,
//! - una barra en medio o al principio (`docs/private`, `/build`) ancla el
//!   patrón a la raíz; `*` no cruza carpetas y `**` cubre cualquier número.
//!
//! No pretende ser gitignore completo (no hay negación con `!`), pero sí
//! cumplir lo que cualquiera espera al escribir `target/`.

use std::path::{Component, Path};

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

    /// ¿Debe ignorarse este archivo (ruta relativa a la raíz)?
    pub fn is_ignored(&self, relative: &Path) -> bool {
        let parts = components(relative);
        self.patterns.iter().any(|pattern| Rule::parse(pattern).matches_file(&parts))
    }

    /// ¿Queda excluido todo lo que hay bajo esta carpeta, sea cual sea su
    /// nombre? Entonces se puede podar sin descender en ella. Un glob sobre el
    /// nombre de archivo (`*.log`) no poda: una carpeta `x.log` puede contener
    /// archivos que sí se vigilan.
    pub fn prunes_dir(&self, relative: &Path) -> bool {
        let parts = components(relative);
        self.patterns.iter().any(|pattern| Rule::parse(pattern).covers_dir(&parts))
    }
}

/// Los nombres que componen una ruta relativa. Un nombre que no es UTF-8 pasa a
/// ser una cadena que ningún patrón razonable casa: el escaneo lo informa aparte.
fn components(relative: &Path) -> Vec<&str> {
    relative
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .map(|c| c.as_os_str().to_str().unwrap_or("\u{fffd}"))
        .collect()
}

/// Un patrón ya interpretado.
enum Rule<'a> {
    /// Sin barras: un nombre o un glob, en cualquier nivel.
    Name { glob: &'a str, dirs_only: bool },
    /// Con barras: segmentos anclados a la raíz.
    Path { segments: Vec<&'a str>, dirs_only: bool },
}

impl<'a> Rule<'a> {
    fn parse(pattern: &'a str) -> Self {
        // En Windows es natural escribir `docs\private`. En el resto de sistemas
        // `\` es un carácter válido de nombre de archivo y no se toca.
        let slash = |c: char| c == '/' || (cfg!(windows) && c == '\\');
        let body = pattern.trim_end_matches(slash);
        let dirs_only = body.len() < pattern.len();
        if body.contains(slash) {
            let segments = body.split(slash).filter(|s| !s.is_empty() && *s != ".").collect();
            Rule::Path { segments, dirs_only }
        } else {
            Rule::Name { glob: body, dirs_only }
        }
    }

    fn matches_file(&self, parts: &[&str]) -> bool {
        let Some((name, dirs)) = parts.split_last() else { return false };
        match self {
            Rule::Name { glob, dirs_only: true } => dirs.iter().any(|part| glob_match(glob, part)),
            Rule::Name { glob, .. } if glob.contains('*') => glob_match(glob, name),
            Rule::Name { glob, .. } => parts.contains(glob),
            Rule::Path { segments, dirs_only } => match_prefix(segments, if *dirs_only { dirs } else { parts }),
        }
    }

    fn covers_dir(&self, dirs: &[&str]) -> bool {
        match self {
            Rule::Name { glob, dirs_only: true } => dirs.iter().any(|part| glob_match(glob, part)),
            Rule::Name { glob, .. } => !glob.contains('*') && dirs.contains(glob),
            Rule::Path { segments, .. } => match_prefix(segments, dirs),
        }
    }
}

/// ¿Casan los segmentos con el principio de la ruta? Casar con una carpeta
/// excluye también todo lo que contiene.
fn match_prefix(segments: &[&str], parts: &[&str]) -> bool {
    match segments.split_first() {
        // Un patrón vacío (`/`) no excluye nada: excluirlo todo por una errata
        // dejaría la carpeta sin vigilar.
        None => false,
        Some((&"**", [])) => !parts.is_empty(),
        Some((&"**", rest)) => (0..=parts.len()).any(|skip| match_prefix(rest, &parts[skip..])),
        Some((first, rest)) => parts
            .split_first()
            .is_some_and(|(part, others)| glob_match(first, part) && (rest.is_empty() || match_prefix(rest, others))),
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
    fn prunes_only_directories_excluded_whole() {
        let set = IgnoreSet::from_text("node_modules\ncache*");
        assert!(set.prunes_dir(Path::new("web/node_modules")));
        assert!(!set.prunes_dir(Path::new("cache_dir")));
        assert!(!set.prunes_dir(Path::new("src")));
    }

    #[test]
    fn a_trailing_slash_excludes_the_directory_but_not_a_file() {
        let set = IgnoreSet::from_text("target/\ncache*/");
        assert!(set.is_ignored(Path::new("target/debug/app")));
        assert!(set.is_ignored(Path::new("web/cache_v2/x.bin")));
        assert!(set.prunes_dir(Path::new("target")));
        assert!(!set.is_ignored(Path::new("target")));
        assert!(!set.is_ignored(Path::new("cache_notes.txt")));
    }

    #[test]
    fn a_path_pattern_is_anchored_to_the_root() {
        let set = IgnoreSet::from_text("docs/private\n/build\nlogs/*.txt");
        assert!(set.is_ignored(Path::new("docs/private/key.pem")));
        assert!(set.prunes_dir(Path::new("docs/private")));
        assert!(!set.is_ignored(Path::new("other/docs/private/key.pem")));
        assert!(set.is_ignored(Path::new("build/out.o")));
        assert!(!set.is_ignored(Path::new("src/build/out.o")));
        assert!(set.is_ignored(Path::new("logs/a.txt")));
        assert!(!set.is_ignored(Path::new("logs/old/a.txt")));
    }

    #[test]
    fn double_star_spans_directories() {
        let set = IgnoreSet::from_text("**/generated/*.rs\nassets/**");
        assert!(set.is_ignored(Path::new("generated/a.rs")));
        assert!(set.is_ignored(Path::new("a/b/generated/c.rs")));
        assert!(!set.is_ignored(Path::new("a/generated.rs")));
        assert!(set.is_ignored(Path::new("assets/img/logo.png")));
        assert!(!set.is_ignored(Path::new("assets")));
    }

    #[test]
    fn a_lone_slash_does_not_exclude_everything() {
        let set = IgnoreSet::from_text("/\n./");
        assert!(!set.is_ignored(Path::new("a.txt")));
        assert!(!set.prunes_dir(Path::new("src")));
    }

    #[cfg(windows)]
    #[test]
    fn backslashes_separate_folders_on_windows() {
        let set = IgnoreSet::from_text(r"docs\private");
        assert!(set.is_ignored(Path::new("docs/private/key.pem")));
    }
}
