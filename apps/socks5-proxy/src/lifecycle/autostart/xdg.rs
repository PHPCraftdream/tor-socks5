//! Linux backend: an XDG autostart desktop entry for the current user.
//!
//! Writes `$XDG_CONFIG_HOME/autostart/tor-socks5-lc-<hash>.desktop`
//! (falling back to `$HOME/.config/autostart/…`). This is a plain
//! per-user file: no admin rights, no session bus, no unit manager, and
//! no start/stop semantics — the desktop session merely launches it at
//! logon.
//!
//! `Exec=` wraps every argument in double quotes, with the Desktop Entry
//! Specification's own escaping inside the quotes — *not* POSIX shell
//! quoting — so any path or validated upstream override is stored
//! losslessly; the entry is written
//! atomically (temp file + rename in the same directory) and marked
//! `Hidden`-free with `X-GNOME-Autostart-enabled` left at its default
//! (enabled).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::Platform;

/// One argument in Desktop Entry `Exec=` quoting: surrounded by double
/// quotes, with backslash escapes for the reserved characters (`\`,
/// `"`, `$`, `` ` ``) doubled (`\\` before them, `\\\\` for a literal
/// backslash) and `%` doubled to `%%` (field codes). No `\s` unquoted
/// escapes — whitespace lives safely inside the quotes.
fn exec_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for c in arg.chars() {
        match c {
            '\\' => out.push_str("\\\\\\\\"),
            '"' | '$' | '`' => {
                out.push_str("\\\\");
                out.push(c);
            }
            '%' => out.push_str("%%"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `Exec=` payload for the given argv, Desktop Entry quoting.
fn exec_line(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| exec_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Collapse doubled backslashes (level-one unescape).
fn unescape_backslash_doubles(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.next_if(|&n| n == '\\').is_some() {
            out.push('\\');
        } else {
            out.push(c);
        }
    }
    out
}

/// Decode an `Exec=` payload back into its argv (inverse of
/// [`exec_line`]): whitespace separates quoted arguments, the doubled
/// backslash layer is unescaped first, then reserved-character escapes
/// and `%%` are resolved.
fn exec_args(line: &str) -> Vec<String> {
    let once = unescape_backslash_doubles(line);
    let mut args = Vec::new();
    let mut current = String::new();
    let mut chars = once.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(n) = chars.next() {
                    current.push(n);
                }
            }
            '%' if in_quotes => {
                chars.next_if(|&n| n == '%');
                current.push('%');
            }
            ' ' | '\t' if !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            other => current.push(other),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

/// `$XDG_CONFIG_HOME` (set, non-empty, absolute) or `$HOME/.config`.
fn config_home() -> Result<PathBuf> {
    if let Some(value) = std::env::var_os("XDG_CONFIG_HOME") {
        let dir = PathBuf::from(value);
        if !dir.as_os_str().is_empty() && dir.is_absolute() {
            return Ok(dir);
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| !h.as_os_str().is_empty())
        .context("neither XDG_CONFIG_HOME nor HOME is set")?;
    Ok(home.join(".config"))
}

/// The entry file path for this canonical config (not created).
fn entry_path(canonical_config: &Path) -> Result<PathBuf> {
    Ok(config_home()?.join("autostart").join(format!(
        "tor-socks5-{}.desktop",
        super::entry_id(canonical_config)
    )))
}

/// The full desktop entry text for the given argv.
fn entry_text(argv: &[String]) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=tor-socks5 proxy\n\
         Description=Local SOCKS5 + HTTP CONNECT proxy tunnelled through Tor\n\
         Terminal=false\nExec={}\n",
        exec_line(argv)
    )
}

/// The stored `Exec=` line of this config's entry, when it exists.
fn stored_exec(canonical_config: &Path) -> Result<Option<String>> {
    let path = entry_path(canonical_config)?;
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(None);
    };
    Ok(text
        .lines()
        .find_map(|line| line.strip_prefix("Exec="))
        .map(|s| s.trim().to_owned()))
}

/// Write `text` atomically: temp file in the same directory, then rename
/// (which replaces the destination on every supported platform).
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let dir = path
        .parent()
        .context("autostart entry has no parent directory")?;
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating autostart directory {}", dir.display()))?;
    let temp = dir.join(format!(
        ".{}.tmp",
        path.file_name()
            .context("autostart entry has no file name")?
            .to_string_lossy()
    ));
    std::fs::write(&temp, text).with_context(|| format!("writing {}", temp.display()))?;
    std::fs::rename(&temp, path).with_context(|| format!("installing {}", path.display()))?;
    Ok(())
}

pub(super) struct XdgAutostart;

impl Platform for XdgAutostart {
    fn stored_argv(&self, canonical_config: &Path) -> Result<Option<Vec<String>>> {
        Ok(stored_exec(canonical_config)?.map(|line| exec_args(&line)))
    }

    fn install(&self, canonical_config: &Path, argv: &[String]) -> Result<()> {
        write_atomic(&entry_path(canonical_config)?, &entry_text(argv))
    }

    fn remove(&self, canonical_config: &Path) -> Result<()> {
        let path = entry_path(canonical_config)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("removing {}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_quotes_per_desktop_entry_spec_not_shell() {
        assert_eq!(exec_quote("/bin/exe"), "\"/bin/exe\"");
        assert_eq!(exec_quote("/a b.ktav"), "\"/a b.ktav\"");
        assert_eq!(
            exec_quote("a'b\"c$d`e\\f%g"),
            "\"a'b\\\\\"c\\\\$d\\\\`e\\\\\\\\f%%g\""
        );
    }

    #[test]
    fn exec_line_round_trips_through_exec_args() {
        let argv = vec![
            "/bin/exe".into(),
            "--config".into(),
            "/a b'c.ktav".into(),
            "--upstream".into(),
            "[::1]:9050".into(),
            "--field=%f\\\\d\"$`".into(),
        ];
        assert_eq!(exec_args(&exec_line(&argv)), argv);
    }

    #[test]
    fn entry_text_embeds_the_exec_line() {
        let text = entry_text(&["/bin/exe".into(), "--config".into(), "/x.ktav".into()]);
        assert!(text.starts_with("[Desktop Entry]\nType=Application\n"));
        assert!(text.contains("Exec=\"/bin/exe\" \"--config\" \"/x.ktav\"\n"));
    }
}
