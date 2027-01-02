//! `tor-socks5 config migrate`: convert a config written in the old layout to
//! the current one. The `bridges` section moves into the bridges file, the
//! `onion_services` section into the onion services file and
//! `dns_server.overrides[].pattern` becomes `patterns: [..]`. The old file is
//! kept as a backup; nothing is written unless the converted result passes
//! the typed schema.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use ktav::value::Scalar;
use ktav::{ObjectMap, Value};
use persist_lock::{PathLock, CLI_LOCK_WAIT};

use crate::onion_services::OnionFile;
use crate::{BridgesConfig, Config, OnionServiceEntry};

/// What a successful [`migrate_config`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Copy of the config as it was before the migration.
    pub backup: PathBuf,
    /// The bridges file that now holds the bridge pool, if the old config
    /// had a `bridges` section.
    pub bridges_file: Option<PathBuf>,
    /// Bridge lines moved into the bridges file.
    pub bridge_lines: usize,
    /// Bridge sources moved into the bridges file.
    pub bridge_sources: usize,
    /// `pattern` keys rewritten as one-element `patterns` lists.
    pub masks_converted: usize,
    /// The onion services file that now holds the services, if the old
    /// config had an `onion_services` section.
    pub onion_file: Option<PathBuf>,
    /// Onion services moved into the onion services file.
    pub onion_services: usize,
}

/// Result of [`migrate_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// The config is already in the current layout; nothing was touched.
    AlreadyCurrent,
    /// The config was converted.
    Migrated(MigrationReport),
}

/// An interrupted migration may resume into an existing sibling file when
/// it is byte-identical to what would be written, or is exactly a file the
/// previous version generated: the old generated header over the same body
/// the new header would carry. No other comparison is done — anything else
/// is a conflict.
fn resume_matches(existing: &str, wanted: &str, old_header: &str, new_header: &str) -> bool {
    existing == wanted
        || existing
            .strip_prefix(old_header)
            .is_some_and(|body| wanted.strip_prefix(new_header) == Some(body))
}

#[cfg(test)]
thread_local! {
    pub(super) static PREFLIGHT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    pub(super) static MIGRATE_FAULT: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn run_preflight() {
    PREFLIGHT.with(|slot| {
        if let Some(callback) = slot.borrow_mut().take() {
            callback();
        }
    });
}

#[cfg(not(test))]
fn run_preflight() {}

#[cfg(test)]
fn is_test_fault(point: &str) -> bool {
    MIGRATE_FAULT.with(|slot| slot.get() == Some(point))
}

#[cfg(not(test))]
fn is_test_fault(_point: &str) -> bool {
    false
}

fn maybe_fault(point: &'static str) -> Result<()> {
    if is_test_fault(point) {
        bail!("injected migration failure at {point}");
    }
    Ok(())
}

/// Convert the config at `path` to the current layout. Idempotent: a config
/// that is already current is left untouched. Run it while the service is
/// stopped.
pub fn migrate_config(path: &Path) -> Result<MigrationOutcome> {
    let _lock = PathLock::acquire_bounded(path, CLI_LOCK_WAIT)
        .context("config write lock while migrating the config")?;
    let src =
        fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
    let mut root =
        ktav::parse(&src).with_context(|| format!("parsing config {}", path.display()))?;
    let Value::Object(map) = &mut root else {
        bail!("config {} is not a Ktav object", path.display());
    };
    let inline_bridges = map.shift_remove("bridges");
    let inline_onion = map.shift_remove("onion_services");
    let onion_path = Config::onion_path(path);
    let _onion_lock = if inline_onion.is_some() {
        Some(
            PathLock::acquire_bounded(&onion_path, CLI_LOCK_WAIT)
                .context("onion services file lock while migrating the config")?,
        )
    } else {
        None
    };
    let masks_converted = convert_patterns(map)?;
    if inline_bridges.is_none() && inline_onion.is_none() && masks_converted == 0 {
        return Ok(MigrationOutcome::AlreadyCurrent);
    }

    // Validate the converted result before anything is written.
    let bridges: Option<BridgesConfig> = inline_bridges
        .map(ktav::de::from_value)
        .transpose()
        .context("the old `bridges` section does not match the schema")?;
    let onion: Option<Vec<OnionServiceEntry>> = inline_onion
        .map(inline_onion_services)
        .transpose()
        .context("the old `onion_services` section does not match the schema")?;
    let mut config: Config =
        ktav::de::from_value(root).context("the converted config does not match the schema")?;
    let bridges_path = Config::bridges_path(path);
    if let Some(bridges) = &bridges {
        config.bridges = bridges.clone();
        let wanted = config.bridges_text()?;
        match fs::read_to_string(&bridges_path) {
            // A previous run wrote this file and stopped before the main
            // config: the same content — or exactly an old-header file with
            // the same body — is a safe resume.
            Ok(existing)
                if resume_matches(
                    &existing,
                    &wanted,
                    crate::bridges_file::OLD_HEADER,
                    crate::bridges_file::HEADER,
                ) => {}
            // Any other file would be replaced, losing the pool it holds.
            Ok(_) => bail!(
                "{} already exists and differs from the `bridges` section of {}; remove one of them and run the migration again",
                bridges_path.display(),
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading bridges file {}", bridges_path.display()))
            }
        }
    }
    if let Some(services) = &onion {
        config.onion_services = services.clone();
        let wanted = crate::onion_file::onion_text(services)?;
        match fs::read_to_string(&onion_path) {
            // A previous run wrote this file and stopped before the main
            // config: the same content — or exactly an old-header file with
            // the same body — is a safe resume.
            Ok(existing)
                if resume_matches(
                    &existing,
                    &wanted,
                    crate::onion_file::OLD_HEADER,
                    crate::onion_file::HEADER,
                ) => {}
            // Any other file would be replaced, losing the services it holds.
            Ok(_) => bail!(
                "{} already exists and differs from the `onion_services` section of {}; remove one of them and run the migration again",
                onion_path.display(),
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("reading onion services file {}", onion_path.display())
                })
            }
        }
    }

    let main_text = render_main_comment_preserving(&src, &config)?;
    run_preflight();
    maybe_fault("preflight")?;
    let backup = write_backup(path, &src)?;
    let mut completed = Vec::new();

    if bridges.is_some() {
        let context = publication_context(&bridges_path, &backup, &completed);
        maybe_fault("bridges-publication").with_context(|| context.clone())?;
        config.write_bridges(path).with_context(|| context)?;
        completed.push(bridges_path.clone());
    }
    if let Some(services) = &onion {
        let context = publication_context(&onion_path, &backup, &completed);
        maybe_fault("onion-publication").with_context(|| context.clone())?;
        Config::write_onion_services_locked(path, services).with_context(|| context)?;
        completed.push(onion_path.clone());
    }

    let context = publication_context(path, &backup, &completed);
    maybe_fault("main-publication").with_context(|| context.clone())?;
    crate::bridges_file::write_atomic(path, &main_text).with_context(|| context)?;

    Ok(MigrationOutcome::Migrated(MigrationReport {
        backup,
        bridges_file: bridges.is_some().then_some(bridges_path),
        bridge_lines: bridges.as_ref().map_or(0, |b| b.lines.len()),
        bridge_sources: bridges.as_ref().map_or(0, |b| b.sources.len()),
        masks_converted,
        onion_file: onion.is_some().then_some(onion_path),
        onion_services: onion.as_ref().map_or(0, Vec::len),
    }))
}

fn publication_context(target: &Path, backup: &Path, completed: &[PathBuf]) -> String {
    let completed = if completed.is_empty() {
        "none".to_owned()
    } else {
        completed
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "publishing {}; backup {}; completed files: {}; retry migration",
        target.display(),
        backup.display(),
        completed
    )
}

/// The old `onion_services` list as entries, validated by the same rules a
/// load of the onion services file applies.
fn inline_onion_services(section: Value) -> Result<Vec<OnionServiceEntry>> {
    let mut document = ObjectMap::default();
    document.insert(Scalar::from("services"), section);
    let file: OnionFile = ktav::de::from_value(Value::Object(document))?;
    Ok(file.services)
}

/// Rewrite every `dns_server.overrides[].pattern` as `patterns: [..]`.
fn convert_patterns(root: &mut ObjectMap) -> Result<usize> {
    let Some(Value::Object(dns_server)) = root.get_mut("dns_server") else {
        return Ok(0);
    };
    let Some(Value::Array(overrides)) = dns_server.get_mut("overrides") else {
        return Ok(0);
    };
    let mut converted = 0;
    for (index, entry) in overrides.iter_mut().enumerate() {
        let Value::Object(entry) = entry else {
            continue;
        };
        let Some(mask) = entry.shift_remove("pattern") else {
            continue;
        };
        if entry.contains_key("patterns") {
            bail!(
                "dns_server.overrides[{index}] has both `pattern` and `patterns`; keep only `patterns`"
            );
        }
        entry.insert(Scalar::from("patterns"), Value::Array(vec![mask]));
        converted += 1;
    }
    Ok(converted)
}

/// Render the converted main config, keeping the comments of the old file.
/// [`persist_lock::render_update`] cuts the removed sections (`bridges`,
/// `onion_services`) out by point edits; when those fail, the genuine
/// whole-line `##` comments collected by [`comment_header`] are the
/// fallback header of a fresh rendering.
fn render_main_comment_preserving(src: &str, config: &Config) -> Result<String> {
    let header = comment_header(src).unwrap_or_default();
    let canonical = ktav::to_string(config).context("serialise config to Ktav")?;
    let body = persist_lock::render_update(Some(src), config, &header)
        .context("serialise config to Ktav")?;
    // Nothing is published unless the rewritten text parses to the very
    // document the migration produced.
    if ktav::parse(&body)? != ktav::parse(&canonical)? {
        bail!("the rewritten config would not parse to the migrated document; not written");
    }
    Ok(body)
}

/// The genuine whole-line `##` comments of `src`. They are only offered as
/// a header when stripping them from `src` parses to the very same
/// document, so no content — not even a line inside a multiline scalar —
/// can leak into the rewritten file as a comment.
fn comment_header(src: &str) -> Option<String> {
    let is_comment = |line: &str| line.trim_start().starts_with("##");
    let mut header = src
        .lines()
        .filter(|line| is_comment(line))
        .collect::<Vec<_>>()
        .join("\n");
    if header.is_empty() {
        return None;
    }
    header.push('\n');
    let stripped = src
        .lines()
        .filter(|line| !is_comment(line))
        .collect::<Vec<_>>()
        .join("\n");
    (ktav::parse(&stripped).ok()? == ktav::parse(src).ok()?).then_some(header)
}

static BACKUP_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

struct StagedFile {
    path: Option<PathBuf>,
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Write `src` to `<name>.bak-N` next to `path` — the first free N, created
/// without replacing anything, private (0o600 on Unix) and flushed to disk
/// before the migration touches any other file.
fn write_backup(path: &Path, src: &str) -> Result<PathBuf> {
    let name = path.file_name().unwrap_or_default();
    // Declare the cleanup guard before the file so the file is dropped first
    // on every return path. The guard is armed only after create_new succeeds.
    let mut guard = StagedFile { path: None };
    let (stage, mut file) = loop {
        let seq = BACKUP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut stage_name = name.to_os_string();
        stage_name.push(format!(".bak-stage-{}-{seq}", std::process::id()));
        let candidate = path.with_file_name(stage_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => {
                guard.path = Some(candidate.clone());
                break (candidate, file);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("creating backup staging file next to {}", path.display())
                })
            }
        }
    };

    if is_test_fault("backup-partial") {
        file.write_all(&src.as_bytes()[..src.len() / 2])
            .with_context(|| format!("partially writing backup stage {}", stage.display()))?;
        bail!("injected backup-partial failure at {}", stage.display());
    }
    file.write_all(src.as_bytes())
        .with_context(|| format!("writing backup stage {}", stage.display()))?;
    if is_test_fault("backup-sync") {
        bail!("injected backup-sync failure at {}", stage.display());
    }
    file.sync_all()
        .with_context(|| format!("syncing backup stage {}", stage.display()))?;
    drop(file);

    for n in 1.. {
        let mut candidate_name = name.to_os_string();
        candidate_name.push(format!(".bak-{n}"));
        let backup = path.with_file_name(candidate_name);
        if is_test_fault("backup-publication") {
            return Err(std::io::Error::other("injected backup-publication failure")).with_context(
                || {
                    format!(
                        "publishing backup {} from staging file {}",
                        backup.display(),
                        stage.display()
                    )
                },
            );
        }
        match backup_hard_link(&stage, &backup) {
            Ok(()) => return Ok(backup),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            // Filesystems without hard links (FAT/exFAT): write the copy itself.
            Err(_) => {}
        }
        match publish_backup_copy(path, src, &backup) {
            Ok(true) => return Ok(backup),
            Ok(false) => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "publishing backup {} from staging file {}",
                        backup.display(),
                        stage.display()
                    )
                })
            }
        }
    }
    unreachable!("an unbounded range yields a free backup name")
}

#[cfg(test)]
thread_local! {
    pub(super) static BACKUP_LINK_FAULT: std::cell::Cell<Option<std::io::ErrorKind>> =
        const { std::cell::Cell::new(None) };
}

fn backup_hard_link(stage: &Path, backup: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = BACKUP_LINK_FAULT.with(|slot| slot.get()) {
        return Err(std::io::Error::new(kind, "injected hard link failure"));
    }
    fs::hard_link(stage, backup)
}

/// Create `backup` exclusively and write `src` into it, for filesystems that
/// refuse hard links. `Ok(false)` means `backup` already exists. A failed
/// write removes the partial file.
fn publish_backup_copy(path: &Path, src: &str, backup: &Path) -> Result<bool> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(backup) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "creating backup {} next to {}",
                    backup.display(),
                    path.display()
                )
            })
        }
    };
    let written = write_backup_copy(&mut file, src, backup);
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(backup);
        return Err(error);
    }
    Ok(true)
}

fn write_backup_copy(file: &mut fs::File, src: &str, backup: &Path) -> Result<()> {
    if is_test_fault("backup-copy-partial") {
        file.write_all(&src.as_bytes()[..src.len() / 2])
            .with_context(|| format!("partially writing backup {}", backup.display()))?;
        bail!(
            "injected backup-copy-partial failure at {}",
            backup.display()
        );
    }
    file.write_all(src.as_bytes())
        .with_context(|| format!("writing backup {}", backup.display()))?;
    if is_test_fault("backup-copy-sync") {
        bail!("injected backup-copy-sync failure at {}", backup.display());
    }
    file.sync_all()
        .with_context(|| format!("syncing backup {}", backup.display()))?;
    Ok(())
}

#[cfg(test)]
#[path = "migrate_tests.rs"]
mod tests;
