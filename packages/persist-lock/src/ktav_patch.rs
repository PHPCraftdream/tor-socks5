//! Rewrite a Ktav file by editing only the values that changed, so the
//! operator's comments and layout survive a save.
//!
//! [`render_update`] compares the document on disk with the state being saved
//! and applies the difference with `ktav::edit`: a changed leaf is replaced
//! in place, a new key is appended, a removed key or array element is cut
//! out. When a lossless edit does not exist for a part (a comment inside a
//! container that has to be re-rendered, a value split over dotted lines),
//! that part alone is replaced as a whole; when nothing works, or the result
//! does not parse back to the saved state, the file is rendered from scratch
//! exactly as before. The text returned always parses to the saved state.

use anyhow::{Context, Result};
use ktav::edit::{edit_value_segments, insert_value_segments, remove_value_segments, EditError};
use ktav::{ObjectMap, Value};
use serde::Serialize;

/// The text to write for `value`. With the `old` text of the file it edits
/// only what changed and keeps everything else; without it, or when the old
/// text is not a Ktav document, it is `header` followed by the canonical
/// rendering.
pub fn render_update<T: Serialize + ?Sized>(
    old: Option<&str>,
    value: &T,
    header: &str,
) -> Result<String> {
    let body = ktav::to_string(value).context("serialise to Ktav")?;
    if let Some(patched) = old.and_then(|old| patch(old, &body)) {
        return Ok(patched);
    }
    Ok(format!("{header}{body}"))
}

/// `old` edited into `body`, or `None` when the edit cannot be made or
/// verified.
fn patch(old: &str, body: &str) -> Option<String> {
    let before = ktav::parse(old).ok()?;
    let after = ktav::parse(body).ok()?;
    let text = sync(old, &[], &before, &after).ok()?;
    (ktav::parse(&text).ok()? == after).then_some(text)
}

/// Turn `text`, which holds `old` at `path`, into text that holds `new`
/// there. A container is edited member by member; when that fails, or the
/// value is a leaf, the whole value at `path` is replaced.
fn sync(text: &str, path: &[String], old: &Value, new: &Value) -> Result<String, EditError> {
    if old == new {
        return Ok(text.to_owned());
    }
    let members = match (old, new) {
        (Value::Object(old), Value::Object(new)) => Some(sync_object(text, path, old, new)),
        (Value::Array(old), Value::Array(new)) => Some(sync_array(text, path, old, new)),
        _ => None,
    };
    match members {
        Some(Ok(text)) => Ok(text),
        Some(Err(error)) if path.is_empty() => Err(error),
        None if path.is_empty() => Err(EditError::NotFound),
        _ => edit_value_segments(text, path, new),
    }
}

fn sync_object(
    text: &str,
    path: &[String],
    old: &ObjectMap,
    new: &ObjectMap,
) -> Result<String, EditError> {
    let mut current = text.to_owned();
    for key in old.keys().filter(|key| !new.contains_key(*key)) {
        current = remove_value_segments(&current, &child(path, key))?;
    }
    for (key, value) in new {
        if let Some(previous) = old.get(key) {
            current = sync(&current, &child(path, key), previous, value)?;
        }
    }
    for (key, value) in new {
        if !old.contains_key(key) {
            current = insert_value_segments(&current, &child(path, key), value)?;
        }
    }
    Ok(current)
}

/// Same length: element by element. One element fewer: cut it out. Anything
/// else (an element added, several changed in count) has no in-place edit, so
/// the caller replaces the whole array.
fn sync_array(
    text: &str,
    path: &[String],
    old: &[Value],
    new: &[Value],
) -> Result<String, EditError> {
    if old.len() == new.len() {
        let mut current = text.to_owned();
        for (index, (previous, value)) in old.iter().zip(new).enumerate() {
            current = sync(&current, &child(path, &index.to_string()), previous, value)?;
        }
        return Ok(current);
    }
    if old.len() == new.len() + 1 {
        let index = old
            .iter()
            .zip(new)
            .position(|(previous, value)| previous != value)
            .unwrap_or(new.len());
        if old[index + 1..] == new[index..] {
            return remove_value_segments(text, &child(path, &index.to_string()));
        }
    }
    Err(EditError::Unsupported {
        reason: "the array changed in size".to_owned(),
    })
}

fn child(path: &[String], key: &str) -> Vec<String> {
    let mut path = path.to_vec();
    path.push(key.to_owned());
    path
}

#[cfg(test)]
#[path = "ktav_patch_tests.rs"]
mod tests;
