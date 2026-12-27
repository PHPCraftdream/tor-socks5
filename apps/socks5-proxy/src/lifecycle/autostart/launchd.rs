//! macOS backend: a per-user LaunchAgent.
//!
//! Writes `$HOME/Library/LaunchAgents/app.tor-socks5.lc-<hash>.plist`
//! with `RunAtLoad` so the proxy launches at desktop logon for the
//! current user only: no `sudo`, no `/Library/LaunchDaemons`, and no
//! `launchctl` start/stop is ever invoked by this module — the file is
//! picked up by launchd on the next logon, which keeps this module free
//! of process control.
//!
//! Arguments are stored as a `ProgramArguments` array (one `<string>`
//! per argv element), so no shell quoting is involved; only XML
//! character escaping (`&`, `<`, `>`, quotes in text) is applied. The
//! file is written atomically (temp file + rename).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::Platform;

/// The launchd label and file stem for this canonical config.
fn label(canonical_config: &Path) -> String {
    format!("app.tor-socks5.{}", super::entry_id(canonical_config))
}

fn agents_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| !h.as_os_str().is_empty())
        .context("HOME is not set")?;
    Ok(home.join("Library").join("LaunchAgents"))
}

fn plist_path(canonical_config: &Path) -> Result<PathBuf> {
    Ok(agents_dir()?.join(format!("{}.plist", label(canonical_config))))
}

/// Escape XML text/attribute content. `&` first, then the brackets.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The full plist text for the given argv.
fn plist_text(label: &str, argv: &[String]) -> String {
    let mut items = String::new();
    for arg in argv {
        items.push_str(&format!("      <string>{}</string>\n", xml_escape(arg)));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \x20 <key>Label</key>\n    <string>{}</string>\n\
         \x20 <key>ProgramArguments</key>\n    <array>\n{}    </array>\n\
         \x20 <key>RunAtLoad</key>\n    <true/>\n\
         </dict>\n\
         </plist>\n",
        xml_escape(label),
        items
    )
}

/// The stored `ProgramArguments` array of this config's plist, when it
/// exists and is well-formed enough to parse.
fn stored_arguments(canonical_config: &Path) -> Result<Option<Vec<String>>> {
    let path = plist_path(canonical_config)?;
    match std::fs::read_to_string(&path) {
        Ok(text) => arguments_from_text(&text),
        Err(_) => Ok(None),
    }
}

/// Parse the `ProgramArguments` array out of plist text; `None` when the
/// array is absent, `Err`-as-`None` semantics per malformed elements.
fn arguments_from_text(text: &str) -> Result<Option<Vec<String>>> {
    let Some((_before, rest)) = text.split_once("<array>") else {
        return Ok(None);
    };
    let Some((items, _after)) = rest.split_once("</array>") else {
        return Ok(None);
    };
    let mut arguments = Vec::new();
    for piece in items.split("<string>").skip(1) {
        let Some((value, _tail)) = piece.split_once("</string>") else {
            return Ok(None);
        };
        arguments.push(
            value
                .replace("&quot;", "\"")
                .replace("&gt;", ">")
                .replace("&lt;", "<")
                .replace("&amp;", "&"),
        );
    }
    Ok(Some(arguments))
}

/// Write `text` atomically: temp file in the same directory, then rename
/// (which replaces the destination on every supported platform).
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let dir = path
        .parent()
        .context("LaunchAgent plist has no parent directory")?;
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating LaunchAgents directory {}", dir.display()))?;
    let temp = dir.join(format!(
        ".{}.tmp",
        path.file_name()
            .context("LaunchAgent plist has no file name")?
            .to_string_lossy()
    ));
    std::fs::write(&temp, text).with_context(|| format!("writing {}", temp.display()))?;
    std::fs::rename(&temp, path).with_context(|| format!("installing {}", path.display()))?;
    Ok(())
}

pub(super) struct LaunchAgent;

impl Platform for LaunchAgent {
    fn stored_argv(&self, canonical_config: &Path) -> Result<Option<Vec<String>>> {
        stored_arguments(canonical_config)
    }

    fn install(&self, canonical_config: &Path, argv: &[String]) -> Result<()> {
        write_atomic(
            &plist_path(canonical_config)?,
            &plist_text(&label(canonical_config), argv),
        )
    }

    fn remove(&self, canonical_config: &Path) -> Result<()> {
        let path = plist_path(canonical_config)?;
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
    fn plist_escapes_xml_and_keeps_one_string_per_arg() {
        let text = plist_text(
            "app.tor-socks5.lc-test",
            &["/bin/exe".into(), "--config".into(), "/a&b.ktav".into()],
        );
        assert!(text.contains("<key>RunAtLoad</key>"), "{text}");
        assert!(text.contains("<string>/bin/exe</string>"), "{text}");
        assert!(text.contains("<string>/a&amp;b.ktav</string>"), "{text}");
        assert!(!text.contains("/a&b.ktav"), "{text}");
    }

    #[test]
    fn stored_arguments_round_trip_xml_escapes() {
        let argv = vec![
            "/bin/exe".to_owned(),
            "--upstream".to_owned(),
            "127.0.0.1:9050".to_owned(),
        ];
        let text = plist_text("lbl", &argv);
        let parsed = arguments_from_text(&text).expect("parse");
        assert_eq!(parsed.as_deref(), Some(argv.as_slice()));
    }
}
