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

// Test-only counters: every entry into `sync`, and how many of those
// entries found nothing to change and stopped, so the tests can assert
// that unchanged members are skipped rather than revisited.
#[cfg(test)]
thread_local! {
    static SYNC_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SYNC_UNCHANGED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_sync(unchanged: bool) {
    SYNC_CALLS.with(|calls| calls.set(calls.get() + 1));
    if unchanged {
        SYNC_UNCHANGED.with(|count| count.set(count.get() + 1));
    }
}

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

/// Keep omitted top-level defaults implicit when updating an existing object.
pub fn render_update_with_defaults<T: Serialize + ?Sized>(
    old: Option<&str>,
    value: &T,
    defaults: &T,
    header: &str,
) -> Result<String> {
    let Some(Value::Object(previous)) = old.and_then(|s| ktav::parse(s).ok()) else {
        return render_update(old, value, header);
    };
    let body = ktav::to_string(value)?;
    let mut desired = ktav::parse(&body)?;
    if let (Value::Object(map), Value::Object(base)) =
        (&mut desired, ktav::parse(&ktav::to_string(defaults)?)?)
    {
        let count = map.len();
        map.retain(|key, current| previous.contains_key(key) || base.get(key) != Some(&*current));
        if count != map.len() {
            let sparse = ktav::emit_canonical(&desired)?;
            return Ok(old
                .and_then(|s| patch(s, &sparse))
                .unwrap_or_else(|| format!("{header}{sparse}")));
        }
    }
    Ok(old
        .and_then(|s| patch(s, &body))
        .unwrap_or_else(|| format!("{header}{body}")))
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
    let unchanged = old == new;
    #[cfg(test)]
    note_sync(unchanged);
    if unchanged {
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
            if previous != value {
                current = sync(&current, &child(path, key), previous, value)?;
            }
        }
    }
    for (key, value) in new {
        if !old.contains_key(key) {
            current = insert_value_segments(&current, &child(path, key), value)?;
        }
    }
    Ok(current)
}

/// Same length: element by element. Fewer elements: the removed
/// subsequence is cut out back to front, so the indices of the remaining
/// cuts stay valid as the array shifts under them. One element more: ktav
/// refuses to insert into an array, so the last element's text is
/// duplicated by byte diff and the copy is edited into the new element;
/// every step is checked to parse back to the expected state. Anything
/// else has no in-place edit, so the caller replaces the whole array.
fn sync_array(
    text: &str,
    path: &[String],
    old: &[Value],
    new: &[Value],
) -> Result<String, EditError> {
    if old.len() == new.len() {
        let mut current = text.to_owned();
        for (index, (previous, value)) in old.iter().zip(new).enumerate() {
            if previous != value {
                current = sync(&current, &child(path, &index.to_string()), previous, value)?;
            }
        }
        return Ok(current);
    }
    if old.len() > new.len() {
        // The kept elements appear in `old` in order: collect greedily which
        // elements of `old` are not part of that subsequence and cut them
        // out back to front, so the indices of the remaining cuts stay
        // valid as the array shifts under them. They need not be adjacent.
        let mut nonmatches = Vec::new();
        let mut cursor = 0;
        for (index, previous) in old.iter().enumerate() {
            if cursor < new.len() && &new[cursor] == previous {
                cursor += 1;
            } else {
                nonmatches.push(index);
            }
        }
        if cursor == new.len() {
            if nonmatches.len() > 1 {
                // Cutting the elements one by one copies the text for each
                // cut; when nothing inside the array has to be preserved
                // (ktav refuses to re-render a container holding comments)
                // one whole-array edit is cheaper. The caller still checks
                // the result parses back to the saved state.
                if let Ok(replaced) = edit_value_segments(text, path, &Value::Array(new.to_vec())) {
                    return Ok(replaced);
                }
            }
            let mut current = text.to_owned();
            for index in nonmatches.into_iter().rev() {
                current = remove_value_segments(&current, &child(path, &index.to_string()))?;
            }
            return Ok(current);
        }
        return Err(EditError::Unsupported {
            reason: "the array changed in size".to_owned(),
        });
    }
    if new.len() == old.len() + 1 && !old.is_empty() && &new[..old.len()] == old {
        return append_element(text, path, old, new);
    }
    Err(EditError::Unsupported {
        reason: "the array changed in size".to_owned(),
    })
}

/// Add `new`'s last element by duplicating the text of the current last
/// element: cut it out, splice an exact copy of the removed span back in
/// directly after it (no extra newline: the span runs from one line start
/// to the next), then edit that copy (one index past the old end) into the
/// new element. The splice is checked byte for byte against the cut text,
/// and the whole result is verified by the caller's round-trip parse, so a
/// text where the duplication landed badly is refused rather than written.
fn append_element(
    text: &str,
    path: &[String],
    old: &[Value],
    new: &[Value],
) -> Result<String, EditError> {
    let last = old.len() - 1;
    let cut = remove_value_segments(text, &child(path, &last.to_string()))?;
    let removed = text
        .len()
        .checked_sub(cut.len())
        .ok_or_else(|| refused("the last element could not be located"))?;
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
        return Err(refused("not a whole-line deletion"));
    }
    let segment = &text[start..end];
    let duplicated = format!("{}{segment}{segment}{}", &text[..start], &text[end..]);
    let current = edit_value_segments(
        &duplicated,
        &child(path, &last.saturating_add(1).to_string()),
        new.last().expect("the new array has one element more"),
    )?;
    Ok(current)
}

fn refused(reason: &str) -> EditError {
    EditError::Unsupported {
        reason: reason.to_owned(),
    }
}

fn child(path: &[String], key: &str) -> Vec<String> {
    let mut path = path.to_vec();
    path.push(key.to_owned());
    path
}

#[cfg(test)]
mod tests;
