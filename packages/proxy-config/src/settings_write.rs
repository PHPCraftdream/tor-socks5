use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use ktav::edit::{edit_value_segments, insert_value_segments, remove_value_segments};
use ktav::{ObjectMap, Value};
use serde::Serialize;

use crate::{Config, ConfigFile};

/// The requested setting already has the requested value (or is already absent).
#[derive(Debug)]
pub struct SettingUnchanged;

impl std::fmt::Display for SettingUnchanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("setting unchanged")
    }
}

impl std::error::Error for SettingUnchanged {}

/// Update one value of the main config while preserving everything else in the
/// file. `key` is the dotted path, at any depth; `null` removes the value,
/// which restores the default. `check` sees the configuration as it would load.
pub fn write_setting<T: Serialize>(
    path: &Path,
    key: &str,
    value: &T,
    check: impl FnOnce(&Config) -> Result<()>,
) -> Result<()> {
    use persist_lock::PathLock;
    let _lock = PathLock::acquire_bounded(path, persist_lock::CLI_LOCK_WAIT)
        .context("config write lock")?;
    let old = fs::read_to_string(path).context("read config")?;
    let replacement = ktav::ser::to_value(value).context("convert Ktav replacement")?;
    let segments: Vec<&str> = key.split('.').collect();
    anyhow::ensure!(segments.iter().all(|s| !s.is_empty()), "empty setting name");

    let mut expected = ktav::parse(&old).context("parse original AST")?;
    let Value::Object(root) = &mut expected else {
        anyhow::bail!("config root is not a Ktav object")
    };
    if matches!(replacement, Value::Null) && !remove(root, &segments) {
        let default =
            ktav::ser::to_value(&Config::default()).context("serialize default config")?;
        let Value::Object(default_root) = default else {
            anyhow::bail!("default config is not a Ktav object")
        };
        validate_known_path(&default_root, &segments)?;
        ConfigFile::Main.check_locked(path, &old, check)?;
        return Err(SettingUnchanged.into());
    }
    let body = if matches!(replacement, Value::Null) {
        remove_value_segments(&old, &segments).context("targeted Ktav removal")?
    } else if let Some(depth) = set(root, &segments, replacement.clone())? {
        // The first missing level comes with everything below it.
        let below = segments[depth + 1..].iter().rev();
        let inserted = below.fold(replacement, |inner, name| {
            let mut map = ObjectMap::default();
            map.insert((*name).into(), inner);
            Value::Object(map)
        });
        // A section written as dotted keys takes no in-place insert; an
        // appended dotted line is equivalent and is verified below.
        match insert_value_segments(&old, &segments[..=depth], &inserted) {
            Ok(body) => body,
            Err(_) => append_dotted(&old, &segments, value)?,
        }
    } else {
        edit_value_segments(&old, &segments, &replacement).context("targeted Ktav edit")?
    };
    let after = ktav::parse(&body).context("parse updated AST")?;
    anyhow::ensure!(
        expected == after,
        "targeted edit changed unrelated Ktav values"
    );
    ConfigFile::Main.write_locked(path, &body, check)
}

/// Sets the value in the tree; tells the first level that was missing.
fn set(node: &mut ObjectMap, segments: &[&str], value: Value) -> Result<Option<usize>> {
    let (name, rest) = segments.split_first().context("empty setting name")?;
    if rest.is_empty() {
        let present = node.insert((*name).into(), value).is_some();
        return Ok((!present).then_some(0));
    }
    let missing = node.get(*name).is_none();
    if missing {
        node.insert((*name).into(), Value::Object(ObjectMap::default()));
    }
    let Some(Value::Object(inner)) = node.get_mut(*name) else {
        anyhow::bail!("{name} is not a section")
    };
    let below = set(inner, rest, value)?;
    Ok(if missing {
        Some(0)
    } else {
        below.map(|depth| depth + 1)
    })
}

fn remove(node: &mut ObjectMap, segments: &[&str]) -> bool {
    match segments {
        [name] => node.shift_remove(*name).is_some(),
        [name, rest @ ..] => match node.get_mut(*name) {
            Some(Value::Object(inner)) => remove(inner, rest),
            _ => false,
        },
        [] => false,
    }
}

fn validate_known_path(root: &ObjectMap, segments: &[&str]) -> Result<()> {
    let mut node = root;
    for (index, name) in segments.iter().enumerate() {
        let value = match node.get(*name) {
            Some(value) => value,
            None if index == 0 && matches!(*name, "pre_proxies" | "post_proxies") => {
                anyhow::ensure!(segments.len() == 1, "{} is not a section", name);
                return Ok(());
            }
            None if index == 2 && segments.starts_with(&["log", "targets"]) => {
                anyhow::ensure!(
                    segments.len() == 3,
                    "{} is not a section",
                    segments[..=index].join(".")
                );
                return Ok(());
            }
            None if index == 1 && segments.first() == Some(&"tor") && *name == "exit_country" => {
                anyhow::ensure!(segments.len() == 2, "tor.exit_country is not a section");
                return Ok(());
            }
            None => anyhow::bail!("unknown setting `{}`", segments[..=index].join(".")),
        };
        if index + 1 < segments.len() {
            let Value::Object(inner) = value else {
                anyhow::bail!("{} is not a section", segments[..=index].join("."));
            };
            node = inner;
        }
    }
    Ok(())
}

fn append_dotted<T: Serialize>(old: &str, segments: &[&str], value: &T) -> Result<String> {
    let (leaf, parents) = segments.split_last().context("empty setting name")?;
    let one = std::collections::BTreeMap::from([(*leaf, value)]);
    let line = ktav::to_string(&one).context("render Ktav leaf")?;
    let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };
    let mut body = old.to_owned();
    if !body.is_empty() && !body.ends_with('\n') {
        body.push_str(newline);
    }
    for parent in parents {
        body.push_str(parent);
        body.push('.');
    }
    body.push_str(line.trim_end());
    body.push_str(newline);
    Ok(body)
}

impl Config {
    /// Update a single setting; see [`write_setting`].
    pub fn write_setting<T: Serialize>(
        path: &Path,
        key: &str,
        value: &T,
        check: impl FnOnce(&Config) -> Result<()>,
    ) -> Result<()> {
        write_setting(path, key, value, check)
    }
}
