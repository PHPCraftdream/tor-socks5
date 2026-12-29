//! The onion services live in their own file next to the main config:
//! `<stem>.onion.ktav`, the same sibling convention as `<stem>.bridges.ktav`
//! and `<stem>.users.ktav`. It is the only source of the services: nickname,
//! key, address, ports. The file holds secret keys, so it is written with
//! owner-only permissions where the OS has them, and the program edits it
//! when a service gets its key (only the changed values; comments stay).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use ktav::edit::{edit_value_segments, insert_value_segments, remove_value_segments};
use persist_lock::{PathLock, CLI_LOCK_WAIT};

use crate::onion_services::OnionFile;
use crate::{Config, OnionServiceEntry, SAVE_SEQ};

/// Ktav comments are `##` lines (a single `#` is content).
pub(crate) const HEADER: &str =
    "## Onion services of tor-socks5: the only source of the services.\n\
## `key` is the secret identity of a service: keep this file private.\n\
## The program rewrites this file; comments are kept best effort.\n";
/// Header older versions generated. A file that still starts with it exactly
/// gets [`HEADER`] on the next save; any other text, including hand-edited
/// headers, is left alone. Also matched verbatim by the interrupted-migration
/// resume check of `config migrate`.
pub(crate) const OLD_HEADER: &str =
    "## Onion services of tor-socks5: the only source of the services.\n\
## `key` is the secret identity of a service: keep this file private.\n\
## The program rewrites this file; comments are not kept.\n";

impl Config {
    /// Path of the onion services file that belongs to the main config at
    /// `config_path`: same directory, same stem, `.onion.ktav` suffix.
    pub fn onion_path(config_path: &Path) -> PathBuf {
        let dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        let stem = config_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "tor-socks5".to_owned());
        dir.join(format!("{stem}.onion.ktav"))
    }

    /// The services stored for the main config at `config_path`; none when
    /// the file does not exist.
    pub fn read_onion_services(config_path: &Path) -> Result<Vec<OnionServiceEntry>> {
        load(config_path)
    }

    /// Replace the services of the main config at `config_path` with
    /// `services`, after the same validation a load applies.
    pub fn write_onion_services(config_path: &Path, services: &[OnionServiceEntry]) -> Result<()> {
        let path = Config::onion_path(config_path);
        let _lock = acquire_writer_lock(&path)?;
        Self::write_onion_services_locked(config_path, services)
    }

    /// Write onion services while the caller holds the onion file lock.
    pub(crate) fn write_onion_services_locked(
        config_path: &Path,
        services: &[OnionServiceEntry],
    ) -> Result<()> {
        let path = Config::onion_path(config_path);
        write_private_atomic(&path, &updated_text(&path, services)?)
    }

    /// Save a loaded config's onion snapshot. Empty snapshots clear an
    /// existing sibling, but do not create a file when none existed.
    pub(crate) fn write_onion_snapshot(
        config_path: &Path,
        services: &[OnionServiceEntry],
    ) -> Result<()> {
        let path = Config::onion_path(config_path);
        let _lock =
            PathLock::acquire_bounded(&path, CLI_LOCK_WAIT).context("onion services file lock")?;
        if services.is_empty()
            && !path
                .try_exists()
                .with_context(|| format!("checking onion services file {}", path.display()))?
        {
            return Ok(());
        }
        write_private_atomic(&path, &updated_text(&path, services)?)
    }

    /// Read the services, let `change` edit them, validate the result and
    /// write it back, all under the file's lock, so two writers never lose
    /// each other's edit. Nothing is written when `change` fails.
    pub fn update_onion_services<R>(
        config_path: &Path,
        change: impl FnOnce(&mut Vec<OnionServiceEntry>) -> Result<R>,
    ) -> Result<R> {
        let path = Config::onion_path(config_path);
        let _lock = acquire_writer_lock(&path)?;
        let mut services = load(config_path)?;
        let outcome = change(&mut services)?;
        write_private_atomic(&path, &updated_text(&path, &services)?)?;
        Ok(outcome)
    }
}

#[cfg(test)]
thread_local! {
    static WRITER_LOCK_PROBE: std::cell::RefCell<Option<std::sync::mpsc::Sender<bool>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_writer_lock_probe(sender: Option<std::sync::mpsc::Sender<bool>>) {
    WRITER_LOCK_PROBE.with(|probe| *probe.borrow_mut() = sender);
}

fn acquire_writer_lock(path: &Path) -> Result<PathLock> {
    #[cfg(test)]
    if let Some(sender) = WRITER_LOCK_PROBE.with(|probe| probe.borrow_mut().take()) {
        let locked = PathLock::acquire_bounded(path, std::time::Duration::ZERO).is_err();
        let _ = sender.send(locked);
    }

    PathLock::acquire_bounded(path, CLI_LOCK_WAIT).context("onion services file lock")
}

/// Read the onion services file of the main config at `config_path`. A
/// missing file is not an error: it means no services.
pub(crate) fn load(config_path: &Path) -> Result<Vec<OnionServiceEntry>> {
    let path = Config::onion_path(config_path);
    persist_lock::cleanup_temp_files(&path);
    match fs::read_to_string(&path) {
        Ok(src) => {
            parse(&src).with_context(|| format!("parsing onion services file {}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => {
            Err(error).with_context(|| format!("reading onion services file {}", path.display()))
        }
    }
}

/// Parse and validate the text of an onion services file.
pub(crate) fn parse(src: &str) -> Result<Vec<OnionServiceEntry>> {
    Ok(ktav::from_str::<OnionFile>(src)?.services)
}

/// The text of a file that does not exist yet for `services`, checked by
/// parsing it back: what is written is exactly what a load accepts.
pub(crate) fn onion_text(services: &[OnionServiceEntry]) -> Result<String> {
    render(None, services)
}

/// The text for `services` in the file at `path`: the file as it is, with
/// only the changed values edited, so the comments in it stay. A file that
/// still starts with the exact [`OLD_HEADER`] gets [`HEADER`] instead.
fn updated_text(path: &Path, services: &[OnionServiceEntry]) -> Result<String> {
    let old = fs::read_to_string(path).ok();
    let old = old.map(|text| match text.strip_prefix(OLD_HEADER) {
        Some(rest) => format!("{HEADER}{rest}"),
        None => text,
    });
    render(old.as_deref(), services)
}

fn render(old: Option<&str>, services: &[OnionServiceEntry]) -> Result<String> {
    let text = match old {
        None => fresh(services)?,
        Some(old) => match point_update(old, services) {
            Ok(text) => text,
            Err(UpdateError::Invalid(error)) => return Err(error),
            Err(UpdateError::Unsupported) if !carries_comments(old) => fresh(services)?,
            Err(UpdateError::Unsupported) => anyhow::bail!(
                "the onion services file carries comments that this change \
                 cannot keep: edit the file by hand, or drop the comments"
            ),
        },
    };
    // The text is only written when it loads back to exactly `services`,
    // with the same validation a read applies.
    let loaded = parse(&text).context("the onion services are not valid")?;
    if loaded != services {
        anyhow::bail!("the written onion services file does not round-trip");
    }
    Ok(text)
}

/// `header` followed by the canonical rendering of `services`: what a file
/// that does not exist yet (or one with nothing to preserve) gets.
fn fresh(services: &[OnionServiceEntry]) -> Result<String> {
    let document = OnionFile {
        services: services.to_vec(),
    };
    let body = ktav::to_string(&document).context("serialise the onion services to Ktav")?;
    Ok(format!("{HEADER}{body}"))
}

/// True when the text carries `##` comment lines a fresh rendering would
/// lose. The header is the program's own and is re-generated; anything
/// after it is the operator's.
fn carries_comments(text: &str) -> bool {
    let body = text.strip_prefix(HEADER).unwrap_or(text);
    body.lines().any(|line| line.trim_start().starts_with("##"))
}

/// Why the existing text could not be turned into `services` by point
/// edits: the shape does not admit them ([`UpdateError::Unsupported`]),
/// or the desired state itself failed to serialise
/// ([`UpdateError::Invalid`]).
enum UpdateError {
    Unsupported,
    Invalid(anyhow::Error),
}

/// `old` turned into `services` with ktav point edits: entries are matched
/// by nickname, an untouched entry keeps its bytes exactly (comments,
/// blank lines, omitted default fields, dotted or inline layout), a
/// changed entry is edited member by member, removed entries are cut out
/// back to front, and new entries are appended after the last one. Any
/// step that cannot be made losslessly reports [`UpdateError::Unsupported`]
/// instead of falling back to a whole-file rewrite.
fn point_update(old: &str, services: &[OnionServiceEntry]) -> Result<String, UpdateError> {
    let root = match ktav::parse(old) {
        Ok(ktav::Value::Object(root)) => root,
        _ => return Err(UpdateError::Unsupported),
    };
    let old_entries = match root.get("services") {
        Some(ktav::Value::Array(entries)) => entries.clone(),
        None => Vec::new(),
        Some(_) => return Err(UpdateError::Unsupported),
    };
    let old_typed = parse(old).map_err(|_| UpdateError::Unsupported)?;

    // Greedy in-order match on the nickname. An entry that moved forward
    // in the list becomes a removal plus an append; duplicates are
    // impossible in `old` (a load rejects them) and a `services` that
    // repeats a nickname fails the round-trip check before anything is
    // written.
    let mut matched = Vec::new();
    let mut removed = Vec::new();
    let mut cursor = 0;
    for (index, previous) in old_typed.iter().enumerate() {
        if cursor < services.len() && services[cursor].nickname == previous.nickname {
            matched.push((index, cursor));
            cursor += 1;
        } else {
            removed.push(index);
        }
    }

    let mut text = old.to_owned();
    // Member-wise edits first, while every index is still valid.
    for (index, position) in matched.iter().copied() {
        if old_typed[index] != services[position] {
            text = sync_entry(&text, index, &old_entries[index], &services[position])?;
        }
    }
    // Then removals, back to front, so the cut indices stay valid.
    for index in removed.iter().rev() {
        text = remove_value_segments(&text, &child(&["services"], &index.to_string()))
            .map_err(|_| UpdateError::Unsupported)?;
    }
    // Then the new entries, one after another at the shifting end.
    let mut count = old_entries.len() - removed.len();
    let mut position = cursor;
    while position < services.len() {
        if count == 0 {
            // Nothing to duplicate after: the file has no `services` key
            // yet, or an empty list — insert the key or replace the list.
            let entries = services[position..]
                .iter()
                .map(entry_value)
                .collect::<Result<Vec<_>, _>>()?;
            let list = ktav::Value::Array(entries);
            text = if root.contains_key("services") {
                edit_value_segments(&text, &child::<&str>(&[], "services"), &list)
            } else {
                insert_value_segments(&text, &child::<&str>(&[], "services"), &list)
            }
            .map_err(|_| UpdateError::Unsupported)?;
            break;
        }
        text = append_entry(&text, count, &entry_value(&services[position])?)?;
        count += 1;
        position += 1;
    }
    Ok(text)
}

/// The canonical document value of one entry.
fn entry_value(entry: &OnionServiceEntry) -> Result<ktav::Value, UpdateError> {
    ktav::ser::to_value(entry).map_err(|error| UpdateError::Invalid(error.into()))
}

/// Turn the entry at `index`, whose current value is `old_value`, into
/// `entry`: keys whose value changed are replaced in place, keys the entry
/// did not have are appended, keys it no longer has are cut out — so the
/// comments and layout around and inside the entry survive. A default the
/// operator left implicit (`enabled: true`, `circuit_hops: 4`) is not
/// inserted when it appears only because the canonical rendering states it.
fn sync_entry(
    text: &str,
    index: usize,
    old_value: &ktav::Value,
    entry: &OnionServiceEntry,
) -> Result<String, UpdateError> {
    let ktav::Value::Object(previous) = old_value else {
        return Err(UpdateError::Unsupported);
    };
    let ktav::Value::Object(desired) = entry_value(entry)? else {
        return Err(UpdateError::Invalid(anyhow::anyhow!(
            "an onion service renders as something other than an object"
        )));
    };
    let path = child(&["services"], &index.to_string());
    let mut text = text.to_owned();
    for key in previous.keys() {
        if !desired.contains_key(key) {
            text = remove_value_segments(&text, &child(&path, key))
                .map_err(|_| UpdateError::Unsupported)?;
        }
    }
    for (key, value) in &desired {
        // Only an omitted key may stay omitted: an explicitly stated
        // default is the operator's spelling and is kept or replaced, so
        // the result always round-trips.
        if previous.get(key) == Some(value)
            || (previous.get(key).is_none() && omitted_default(key, value))
        {
            continue;
        }
        let path = child(&path, key);
        text = if previous.contains_key(key) {
            edit_value_segments(&text, &path, value)
        } else {
            insert_value_segments(&text, &path, value)
        }
        .map_err(|_| UpdateError::Unsupported)?;
    }
    Ok(text)
}

/// True when `value` is the default a hand-kept file may leave implicit.
fn omitted_default(key: &str, value: &ktav::Value) -> bool {
    match (key, value) {
        ("enabled", ktav::Value::Bool(true)) => true,
        ("circuit_hops", ktav::Value::Integer(hops)) => hops.as_str() == "4",
        _ => false,
    }
}

/// Add one entry at `index` (the current end of the array) by duplicating
/// the text of the current last element and editing the copy into the new
/// entry — ktav refuses to insert into an array, and this is the only
/// lossless way in. The splice is checked byte for byte against the cut
/// text, and the whole result is verified by the caller's round-trip
/// parse, so a text where the duplication landed badly is refused rather
/// than written.
fn append_entry(text: &str, index: usize, value: &ktav::Value) -> Result<String, UpdateError> {
    let last = index - 1;
    let cut = remove_value_segments(text, &child(&["services"], &last.to_string()))
        .map_err(|_| UpdateError::Unsupported)?;
    let removed = text
        .len()
        .checked_sub(cut.len())
        .ok_or(UpdateError::Unsupported)?;
    let prefix = text
        .bytes()
        .zip(cut.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let start = text.as_bytes()[..prefix]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let end = start + removed;
    if !text.is_char_boundary(end) || text.get(end..) != cut.get(start..) {
        return Err(UpdateError::Unsupported);
    }
    let segment = &text[start..end];
    let duplicated = format!("{}{segment}{segment}{}", &text[..start], &text[end..]);
    edit_value_segments(
        &duplicated,
        &child(&["services"], &index.to_string()),
        value,
    )
    .map_err(|_| UpdateError::Unsupported)
}

fn child<P: AsRef<str>>(path: &[P], key: &str) -> Vec<String> {
    let mut path = path
        .iter()
        .map(|part| part.as_ref().to_string())
        .collect::<Vec<_>>();
    path.push(key.to_owned());
    path
}

/// Atomic write through [`persist_lock::TempFileGuard`] that keeps the key
/// private: the guard creates the temp file restricted to its owner (Unix
/// mode 0600) before any byte of the secret is written, so no chmod here.
/// On Windows there is no chmod; the file inherits the ACL of its directory,
/// like every other file of the config.
pub(crate) fn write_private_atomic(path: &Path, body: &str) -> Result<()> {
    let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut guard = persist_lock::TempFileGuard::create(path, seq)?;
    guard.write_all(body.as_bytes())?;
    guard.finish()?;
    Ok(())
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
