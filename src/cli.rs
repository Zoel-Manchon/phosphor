//! Modo sin ventana: una verificación suelta para tareas programadas, CI o un
//! servidor sin escritorio. El veredicto va en el código de salida.
//!
//! Aquí se es más estricto que en la UI: no hay nadie delante para leer un
//! aviso, así que cualquier duda sobre el baseline cuenta como fallo.

use crate::core::baseline::Baseline;
use crate::core::ignore::IgnoreSet;
use crate::core::integrity::diff;
use crate::core::store::{self, Loaded};
use crate::core::{report, BASELINE_FILENAME};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const KEY_VARIABLE: &str = "PHOSPHOR_KEY";

/// Todo coincide.
pub const CLEAN: u8 = 0;
/// Hay cambios, o archivos que no se pudieron leer.
pub const CHANGED: u8 = 1;
/// No se pudo verificar: no hay baseline, no es de fiar o falta la clave.
pub const UNTRUSTED: u8 = 2;

pub const HELP: &str = "\
phosphor: desktop file integrity monitor

Usage:
  phosphor [FOLDER]                     open the app, optionally on a folder
  phosphor --check FOLDER [--json|--cef]  check a folder once, without a window
  phosphor --help | --version

--check compares FOLDER with the baseline anchored in the app. If the baseline
is signed, set its key in the PHOSPHOR_KEY environment variable.

Exit codes:
  0  every file matches the baseline
  1  something changed, or a file couldn't be read
  2  couldn't check: no baseline, wrong or missing key, or a baseline that
     can't be trusted
";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    Text,
    Json,
    Cef,
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Gui(Option<PathBuf>),
    Check { folder: PathBuf, format: Format },
    Help,
    Version,
    /// Algo que no se entiende: se explica y se sale con error.
    Invalid(String),
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Command {
    let mut folder = None;
    let mut check = false;
    let mut format = None;
    let mut only_paths = false;

    for arg in args {
        match arg.to_str() {
            Some("--") if !only_paths => only_paths = true,
            Some("--help" | "-h") if !only_paths => return Command::Help,
            Some("--version" | "-V") if !only_paths => return Command::Version,
            Some("--check") if !only_paths => check = true,
            Some(flag @ ("--json" | "--cef")) if !only_paths => {
                let wanted = if flag == "--json" { Format::Json } else { Format::Cef };
                if format.replace(wanted).is_some_and(|earlier| earlier != wanted) {
                    return Command::Invalid("choose either --json or --cef".into());
                }
            }
            Some(flag) if !only_paths && flag.starts_with('-') => return Command::Invalid(format!("unknown option {flag}")),
            _ if folder.is_some() => return Command::Invalid("only one folder at a time".into()),
            _ => folder = Some(PathBuf::from(arg)),
        }
    }

    match (check, folder, format) {
        (true, Some(folder), format) => Command::Check { folder, format: format.unwrap_or(Format::Text) },
        (true, None, _) => Command::Invalid("--check needs a folder".into()),
        (false, _, Some(_)) => Command::Invalid("--json and --cef go with --check".into()),
        (false, folder, None) => Command::Gui(folder),
    }
}

/// Verifica `folder` y devuelve el código de salida. El informe va a `out` y
/// las explicaciones a `err`, para poder redirigir uno sin las otras.
pub fn check(folder: &Path, key: &[u8], format: Format, out: &mut impl Write, err: &mut impl Write) -> io::Result<u8> {
    let root = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
    let baseline = match store::load(&root.join(BASELINE_FILENAME), key) {
        Loaded::Trusted { baseline, signed, .. } => {
            if !signed {
                writeln!(err, "note: this baseline isn't signed, so anyone who can write to the folder can rewrite it")?;
            }
            baseline
        }
        problem => {
            let reason = match problem {
                Loaded::Unsigned(_) => "a key is set, but the baseline isn't signed".to_string(),
                Loaded::KeyRequired => format!("the baseline is signed: set its key in {KEY_VARIABLE}"),
                Loaded::Tampered => "the baseline's signature doesn't match: it was edited, or the key is wrong".into(),
                Loaded::Corrupt(reason) => format!("the baseline can't be read: {reason}"),
                Loaded::Absent | Loaded::Trusted { .. } => format!("no baseline in {}: anchor one in the app first", root.display()),
            };
            writeln!(err, "phosphor: {reason}")?;
            return Ok(UNTRUSTED);
        }
    };

    let scan = match Baseline::scan(&root, &baseline.ignore_set(&IgnoreSet::default())) {
        Ok(scan) => scan,
        Err(error) => {
            writeln!(err, "phosphor: couldn't read the folder: {error}")?;
            return Ok(UNTRUSTED);
        }
    };
    let findings = diff(&baseline, &scan);

    match format {
        Format::Json => writeln!(out, "{}", report::to_json(&root, &findings, report::now_ms()))?,
        // Sin hallazgos no hay eventos: ni siquiera una línea en blanco.
        Format::Cef if findings.is_empty() => {}
        Format::Cef => writeln!(out, "{}", report::to_cef(&root, &findings, report::now_ms()))?,
        Format::Text => {
            for finding in &findings {
                writeln!(out, "{:<10}  {}", finding.kind().label().to_lowercase(), finding.path().display())?;
            }
            let total = scan.baseline.entries.len();
            let plural = |n: usize, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
            if findings.is_empty() {
                writeln!(out, "ok: checked {}, everything matches", plural(total, "file"))?;
            } else {
                writeln!(out, "{} (checked {})", plural(findings.len(), "finding"), plural(total, "file"))?;
            }
        }
    }
    Ok(if findings.is_empty() { CLEAN } else { CHANGED })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::baseline::tests::temp_dir;
    use std::fs;

    fn args(list: &[&str]) -> Command {
        parse(list.iter().map(OsString::from))
    }

    fn anchored(name: &str, key: &[u8]) -> PathBuf {
        let dir = temp_dir(name);
        fs::write(dir.join("a.txt"), b"aaa").unwrap();
        let scan = Baseline::scan(&dir, &IgnoreSet::default()).unwrap();
        store::save(&dir.join(BASELINE_FILENAME), &scan.baseline, key).unwrap();
        dir
    }

    fn run(dir: &Path, key: &[u8], format: Format) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = check(dir, key, format, &mut out, &mut err).unwrap();
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn a_plain_folder_still_opens_the_app() {
        assert_eq!(args(&[]), Command::Gui(None));
        assert_eq!(args(&["site"]), Command::Gui(Some("site".into())));
        assert_eq!(args(&["--", "--check"]), Command::Gui(Some("--check".into())));
    }

    #[test]
    fn check_takes_a_folder_and_a_format() {
        assert_eq!(args(&["--check", "site"]), Command::Check { folder: "site".into(), format: Format::Text });
        assert_eq!(args(&["--json", "--check", "site"]), Command::Check { folder: "site".into(), format: Format::Json });
        assert!(matches!(args(&["--check"]), Command::Invalid(_)));
        assert!(matches!(args(&["--check", "a", "b"]), Command::Invalid(_)));
        assert!(matches!(args(&["--check", "a", "--json", "--cef"]), Command::Invalid(_)));
        assert!(matches!(args(&["--jsno", "a"]), Command::Invalid(_)));
        assert!(matches!(args(&["a", "--json"]), Command::Invalid(_)));
    }

    #[test]
    fn exit_code_tells_clean_from_changed() {
        let dir = anchored("cli_changed", b"");
        let (code, out, err) = run(&dir, b"", Format::Text);
        assert_eq!(code, CLEAN);
        assert_eq!(out, "ok: checked 1 file, everything matches\n");
        assert!(err.contains("isn't signed"));

        fs::write(dir.join("a.txt"), b"changed").unwrap();
        fs::write(dir.join("new.txt"), b"new").unwrap();
        let (code, out, _) = run(&dir, b"", Format::Text);
        assert_eq!(code, CHANGED);
        assert!(out.contains("modified    a.txt"), "{out}");
        assert!(out.contains("added       new.txt"), "{out}");
        assert!(out.ends_with("2 findings (checked 2 files)\n"), "{out}");
    }

    #[test]
    fn reports_go_to_stdout_alone() {
        let dir = anchored("cli_json", b"");
        let (_, out, _) = run(&dir, b"", Format::Json);
        assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
        assert_eq!(run(&dir, b"", Format::Cef).1, "");
    }

    #[test]
    fn an_untrustworthy_baseline_never_passes() {
        let signed = anchored("cli_signed", b"k");
        assert_eq!(run(&signed, b"k", Format::Text).0, CLEAN);
        assert_eq!(run(&signed, b"", Format::Text).0, UNTRUSTED);
        assert_eq!(run(&signed, b"other", Format::Text).0, UNTRUSTED);

        let unsigned = anchored("cli_unsigned", b"");
        assert_eq!(run(&unsigned, b"k", Format::Text).0, UNTRUSTED);
        assert_eq!(run(&temp_dir("cli_absent"), b"", Format::Text).0, UNTRUSTED);
    }
}
