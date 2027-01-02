//! `tor-socks5 onion new|list|show|export|import|remove`: a thin shell over
//! `tor-socks5-onion::keys`. The service logic lives in the crate; what stays
//! here is the CLI surface: clap wiring, port-string parsing, printing and
//! the `--force`/`--yes` confirmations.
//!
//! The services live in the onion services file next to the main config
//! (`<stem>.onion.ktav`): this is where `new` and `import` record a service
//! with its key and address and where `list`, `show`, `export` and `remove`
//! read and change it. Nothing here starts Tor or opens the network. The
//! Arti keystore is only a copy that a launch refreshes from the file; the
//! commands that change a service still take its lock inside the crate, so
//! they refuse while the server runs (the server writes the same file).

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use clap::Subcommand;
use tor_socks5::config::{Config, OnionServicePort};
use tor_socks5::onion::HsNickname;

use super::vanity;
use crate::onion::store;
use tor_socks5::onion::keys;

#[derive(Debug, Subcommand)]
pub(crate) enum OnionAction {
    /// Create a new onion service in the onion services file: a random key,
    /// its address and the given ports.
    ///
    /// With `--vanity PREFIX`, mine a key whose address starts with PREFIX
    /// (base32: a-z, 2-7; up to 8 chars) instead of using a random one.
    New {
        /// Service nickname.
        nick: String,
        /// Port mapping `ONION_PORT=HOST:PORT`, repeatable. With one or more
        /// the service is enabled; without, it is created disabled and the
        /// ports are added to the file by hand.
        #[arg(long = "port", value_name = "ONION_PORT=HOST:PORT")]
        ports: Vec<String>,
        /// Bridge group to place the service in: services of one group are
        /// hosted by their own Tor client on the group's bridges
        /// (`a-z 0-9 _ -`, at most 25 bytes).
        #[arg(long = "bridge-group", value_name = "NAME")]
        bridge_group: Option<String>,
        /// Bridges of the group, 1 to 8 (default 2). Needs `--bridge-group`.
        #[arg(long, value_name = "N")]
        bridges: Option<u8>,
        /// Replace an existing identity. WARNING: the old .onion address
        /// will be lost permanently.
        #[arg(long)]
        force: bool,
        /// Search for an address starting with this prefix (a-z2-7, <= 8 chars).
        #[arg(long)]
        vanity: Option<String>,
        /// Vanity search worker threads; 0 or omitted = all but one core.
        #[arg(long)]
        threads: Option<usize>,
        /// Vanity search time budget, e.g. 30m or 2h (bare number = seconds).
        #[arg(long)]
        timeout: Option<String>,
    },
    /// List the onion services of the file: nickname, address, ports.
    List,
    /// Show a service's address, ports and where its key is (never the secret key).
    Show {
        /// Service nickname.
        nick: String,
    },
    /// Export a service's identity key to a portable file (Arti keystore
    /// format, so `onion import` on another machine accepts the same file).
    Export {
        /// Service nickname.
        nick: String,
        /// Output file path.
        #[arg(long)]
        out: PathBuf,
        /// Overwrite an existing output file.
        #[arg(long)]
        force: bool,
    },
    /// Import an identity key from an exported file into the onion services file.
    Import {
        /// Service nickname to register the key under.
        nick: String,
        /// File previously produced by `onion export`.
        file: PathBuf,
        /// Port mapping `ONION_PORT=HOST:PORT`, repeatable; replaces the
        /// ports of an existing service.
        #[arg(long = "port", value_name = "ONION_PORT=HOST:PORT")]
        ports: Vec<String>,
        /// Bridge group to place the imported service in
        /// (`a-z 0-9 _ -`, at most 25 bytes).
        #[arg(long = "bridge-group", value_name = "NAME")]
        bridge_group: Option<String>,
        /// Bridges of the group, 1 to 8 (default 2). Needs `--bridge-group`.
        #[arg(long, value_name = "N")]
        bridges: Option<u8>,
        /// Replace an existing identity for this nickname. WARNING: the old
        /// .onion address will be lost permanently.
        #[arg(long)]
        force: bool,
    },
    /// Delete a service with its key from the onion services file
    /// (irreversible without a prior `onion export`: the .onion address is lost).
    Remove {
        /// Service nickname.
        nick: String,
        /// Confirm the deletion (refused without this flag).
        #[arg(long)]
        yes: bool,
    },
}

/// Where a command works: the onion services file of the resolved main
/// config, and the keystore copy beside it.
struct Target {
    config: PathBuf,
    keystore: PathBuf,
}

impl Target {
    fn new(config_path: Option<&Path>) -> Self {
        let config = Config::resolve_path(config_path);
        let keystore = tor_socks5::config::arti_keystore_dir(&config);
        Self { config, keystore }
    }

    fn file(&self) -> PathBuf {
        Config::onion_path(&self.config)
    }
}

pub(crate) fn run(action: OnionAction, config_path: Option<&Path>) -> Result<()> {
    let at = Target::new(config_path);
    match action {
        OnionAction::New {
            nick,
            ports,
            bridge_group,
            bridges,
            force,
            vanity,
            threads,
            timeout,
        } => {
            let group = parse_group(bridge_group.as_deref(), bridges)?;
            cmd_new(
                &at,
                &nick,
                NewOpts {
                    ports,
                    force,
                    vanity,
                    threads,
                    timeout,
                    group,
                },
            )
        }
        OnionAction::List => cmd_list(&at),
        OnionAction::Show { nick } => cmd_show(&at, &nick),
        OnionAction::Export { nick, out, force } => cmd_export(&at, &nick, &out, force),
        OnionAction::Import {
            nick,
            file,
            ports,
            bridge_group,
            bridges,
            force,
        } => {
            let group = parse_group(bridge_group.as_deref(), bridges)?;
            cmd_import_group(&at, &nick, &file, &ports, force, group.as_ref())
        }
        OnionAction::Remove { nick, yes } => cmd_remove(&at, &nick, yes),
    }
}

fn parse_ports(raw: &[String]) -> Result<Option<Vec<OnionServicePort>>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut ports: Vec<OnionServicePort> = Vec::with_capacity(raw.len());
    for text in raw {
        let port: OnionServicePort = text.parse().map_err(anyhow::Error::msg)?;
        if ports.iter().any(|seen| seen.onion_port == port.onion_port) {
            bail!("onion port {} is given twice", port.onion_port);
        }
        ports.push(port);
    }
    Ok(Some(ports))
}

/// The `--bridge-group`/`--bridges` pair as a validated group.
fn parse_group(bridge_group: Option<&str>, bridges: Option<u8>) -> Result<Option<keys::GroupSpec>> {
    keys::GroupSpec::from_flags(bridge_group, bridges).map_err(|error| match error {
        keys::KeysError::InvalidBridgeGroup { field, reason } => {
            anyhow::anyhow!("--{}: {reason}", field.replace('_', "-"))
        }
        other => anyhow::Error::new(other),
    })
}

fn print_recorded(at: &Target, nick: &HsNickname, address: &str, enabled_ports: bool) {
    println!("nickname: {nick}");
    println!("address:  {address}");
    println!("file:     {}", at.file().display());
    if !enabled_ports {
        println!(
            "no ports yet: the service is disabled; add `ports: [ 80=127.0.0.1:8080 ]` \
             and `enabled: true` to its entry (or run `onion new --force --port ...`)"
        );
    }
}

fn print_group(group: &keys::GroupSpec) {
    match group.bridges() {
        Some(bridges) => println!("group:    {} ({bridges} bridges)", group.name()),
        None => println!("group:    {}", group.name()),
    }
}

/// The `onion new` options, already parsed from the flags.
struct NewOpts {
    ports: Vec<String>,
    force: bool,
    vanity: Option<String>,
    threads: Option<usize>,
    timeout: Option<String>,
    group: Option<keys::GroupSpec>,
}

fn cmd_new(at: &Target, nick: &str, opts: NewOpts) -> Result<()> {
    let NewOpts {
        ports,
        force,
        vanity,
        threads,
        timeout,
        group,
    } = opts;
    if vanity.is_none() && (threads.is_some() || timeout.is_some()) {
        bail!("--threads/--timeout require --vanity");
    }
    let nick_hs = store::nickname(nick)?;
    let ports = parse_ports(&ports)?;
    // The replace warning must fire (as before) while the caller has decided
    // to force: the crate's `create_service` takes the lock and performs the
    // refuse-without-force check itself, returning the same typed error.
    if force && keys::identity_exists(&at.config, &at.keystore, &nick_hs)? {
        eprintln!(
            "warning: replacing the identity of {:?}: the old .onion address \
             will be lost permanently",
            nick_hs.to_string()
        );
    }
    // The search runs OUTSIDE the keystore lock: it may take minutes and the
    // lock must not be held that whole time. `create_service` takes the lock
    // afterwards and re-checks the replace refusal under it.
    let mut pick =
        || vanity::search_for_cli(vanity.as_deref().unwrap_or(""), threads, timeout.as_deref());
    let source = match vanity.as_deref() {
        Some(_) => keys::NewIdentity::Supplied(&mut pick),
        None => keys::NewIdentity::Random,
    };
    let recorded = keys::create_service_with_group(
        &at.config,
        &at.keystore,
        nick,
        ports,
        force,
        source,
        group.as_ref(),
    )
    .map_err(with_hint)?;
    print_recorded(at, &nick_hs, &recorded.address, recorded.ports_enabled);
    if let Some(group) = &group {
        print_group(group);
    }
    Ok(())
}

fn cmd_list(at: &Target) -> Result<()> {
    let services = keys::list_services(&at.config)?;
    if services.is_empty() {
        println!("no onion services");
        return Ok(());
    }
    println!(
        "{:<24} {:<63} {:<8} PORTS",
        "NICKNAME", "ADDRESS", "ENABLED"
    );
    for service in services {
        let ports = service
            .ports
            .iter()
            .map(|port| format!("{}={}", port.onion_port, port.target))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{:<24} {:<63} {:<8} {}",
            service.nickname,
            service.address.as_deref().unwrap_or("-"),
            if service.enabled { "yes" } else { "no" },
            if ports.is_empty() { "-" } else { &ports },
        );
    }
    Ok(())
}

fn cmd_show(at: &Target, nick: &str) -> Result<()> {
    let nick_hs = store::nickname(nick)?;
    let service = keys::show_service(&at.config, nick).map_err(with_hint)?;
    println!("nickname: {nick_hs}");
    println!(
        "address:  {}",
        service
            .address
            .as_deref()
            .unwrap_or("none yet (created at the first start)")
    );
    println!("enabled:  {}", if service.enabled { "yes" } else { "no" });
    if let Some((group, bridges)) = service.bridge_group_spec() {
        println!("group:    {group} ({bridges} bridges)");
    }
    for port in &service.ports {
        println!("port:     {}={}", port.onion_port, port.target);
    }
    match service.key {
        Some(_) => println!("key:      stored in {}", at.file().display()),
        None => println!("key:      none yet (created at the first start)"),
    }
    Ok(())
}

fn cmd_export(at: &Target, nick: &str, out: &Path, force: bool) -> Result<()> {
    let nick_hs = store::nickname(nick)?;
    keys::export_identity(&at.config, nick, out, force).map_err(with_hint)?;
    println!("exported {} to {}", nick_hs, out.display());
    Ok(())
}

/// `onion import` without a bridge group; the tests keep this entry point.
#[cfg(test)]
fn cmd_import(at: &Target, nick: &str, file: &Path, ports: &[String], force: bool) -> Result<()> {
    cmd_import_group(at, nick, file, ports, force, None)
}

fn cmd_import_group(
    at: &Target,
    nick: &str,
    file: &Path,
    ports: &[String],
    force: bool,
    group: Option<&keys::GroupSpec>,
) -> Result<()> {
    let nick_hs = store::nickname(nick)?;
    let ports = parse_ports(ports)?;
    // The warning moved a little ahead of the file read (the crate reads and
    // parses the file under its own lock): a rare double failure now prints
    // the warning before the parse error.
    if force && keys::identity_exists(&at.config, &at.keystore, &nick_hs)? {
        eprintln!(
            "warning: replacing the identity of {:?}: the old .onion address \
             will be lost permanently",
            nick_hs.to_string()
        );
    }
    let recorded =
        keys::import_identity_with_group(&at.config, &at.keystore, nick, file, ports, force, group)
            .map_err(with_hint)?;
    println!("imported {} from {}", nick_hs, file.display());
    print_recorded(at, &nick_hs, &recorded.address, recorded.ports_enabled);
    if let Some(group) = group {
        print_group(group);
    }
    Ok(())
}

fn cmd_remove(at: &Target, nick: &str, yes: bool) -> Result<()> {
    let nick_hs = store::nickname(nick)?;
    if !yes {
        let target = keys::removal_target(&at.config, &at.keystore, nick).map_err(with_hint)?;
        let listed = target.addresses.join(", ");
        let what = if target.had_entry {
            if listed.is_empty() {
                "no address yet".to_owned()
            } else {
                format!("address {listed}")
            }
        } else {
            format!("leftover key, address {listed}; the service entry is already gone")
        };
        bail!(
            "refusing to remove {:?} ({what}) without --yes: this deletes the \
             identity key and is irreversible — the .onion address is lost \
             unless it was exported first",
            nick_hs.to_string()
        );
    }
    let removed =
        keys::remove_service_reporting(&at.config, &at.keystore, nick).map_err(with_hint)?;
    let listed = removed.addresses.join(", ");
    if removed.had_entry {
        let listed = if listed.is_empty() {
            "none yet".to_owned()
        } else {
            listed
        };
        println!("removed {nick_hs} (the service and its key are deleted; address {listed})");
    } else {
        println!(
            "removed the leftover key of {nick_hs} (address {listed}); \
             it had no service entry"
        );
    }
    Ok(())
}

/// The SDK errors carry no CLI wording; this adds the operator hints.
fn with_hint(error: keys::KeysError) -> anyhow::Error {
    let hint = match &error {
        keys::KeysError::IdentityExists(_) => {
            Some("pass --force to replace it (the old .onion address will be lost)")
        }
        keys::KeysError::ExportExists(_) => Some("pass --force to overwrite it"),
        keys::KeysError::NoKey(_) => {
            Some("it is created at the first start (or by `onion new --force`)")
        }
        _ if error.to_string().contains("keystore lock is busy") => Some("stop tor-socks5 first"),
        _ => None,
    };
    match hint {
        Some(hint) => anyhow::anyhow!("{error}; {hint}"),
        None => anyhow::Error::new(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tor_socks5::config::OnionServiceEntry;

    /// A fresh temp dir + a main config path inside it (the config file
    /// itself never has to exist: only its directory and stem are used).
    fn temp_setup() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = dir.path().join("tor-socks5.ktav");
        (dir, config)
    }

    /// The `onion new` flags as the CLI receives them, before validation.
    #[derive(Default)]
    struct NewFlags {
        ports: Vec<String>,
        force: bool,
        vanity: Option<String>,
        threads: Option<usize>,
        timeout: Option<String>,
        bridge_group: Option<String>,
        bridges: Option<u8>,
    }

    fn run_new_flags(config: &Path, nick: &str, flags: NewFlags) -> Result<()> {
        run(
            OnionAction::New {
                nick: nick.to_owned(),
                ports: flags.ports,
                bridge_group: flags.bridge_group,
                bridges: flags.bridges,
                force: flags.force,
                vanity: flags.vanity,
                threads: flags.threads,
                timeout: flags.timeout,
            },
            Some(config),
        )
    }

    fn run_new(config: &Path, nick: &str, force: bool) -> Result<()> {
        let flags = NewFlags {
            force,
            ..NewFlags::default()
        };
        run_new_flags(config, nick, flags)
    }

    fn run_new_full(
        config: &Path,
        nick: &str,
        ports: &[&str],
        force: bool,
        vanity: Option<&str>,
        threads: Option<usize>,
        timeout: Option<&str>,
    ) -> Result<()> {
        let flags = NewFlags {
            ports: ports.iter().map(|port| (*port).to_owned()).collect(),
            force,
            vanity: vanity.map(str::to_owned),
            threads,
            timeout: timeout.map(str::to_owned),
            ..NewFlags::default()
        };
        run_new_flags(config, nick, flags)
    }

    fn group_of(config: &Path, nick: &str) -> (Option<String>, Option<u8>) {
        let entry = service(config, nick);
        (entry.bridge_group, entry.bridges)
    }

    fn service(config: &Path, nick: &str) -> OnionServiceEntry {
        Config::read_onion_services(config)
            .expect("read the file")
            .into_iter()
            .find(|entry| entry.nickname == nick)
            .unwrap_or_else(|| panic!("no service {nick} in the file"))
    }

    fn address_of(config: &Path, nick: &str) -> String {
        service(config, nick)
            .address
            .expect("the service has an address")
    }

    fn at(config: &Path) -> Target {
        Target::new(Some(config))
    }

    #[test]
    fn onion_new_list_show_export_remove_import_roundtrip() {
        let (_tmp, config) = temp_setup();

        run_new(&config, "svc", false).expect("new");
        let address_before = address_of(&config, "svc");
        assert!(
            service(&config, "svc").key.is_some(),
            "the key is in the file"
        );

        cmd_list(&at(&config)).expect("list");
        cmd_show(&at(&config), "svc").expect("show");
        assert_eq!(address_of(&config, "svc"), address_before);

        let export = _tmp.path().join("svc.id");
        cmd_export(&at(&config), "svc", &export, false).expect("export");
        let bytes = std::fs::read(&export).expect("export bytes");
        assert!(!bytes.is_empty());

        // remove (guarded), then import restores the same address
        assert!(cmd_remove(&at(&config), "svc", false).is_err());
        cmd_remove(&at(&config), "svc", true).expect("remove");
        assert!(Config::read_onion_services(&config).unwrap().is_empty());
        cmd_import(&at(&config), "svc", &export, &[], false).expect("import");
        assert_eq!(address_of(&config, "svc"), address_before);
        cmd_show(&at(&config), "svc").expect("show after import");
    }

    #[test]
    fn a_new_service_with_ports_is_enabled_and_without_ports_disabled() {
        let (_tmp, config) = temp_setup();
        run_new_full(
            &config,
            "web",
            &["80=127.0.0.1:8080", "443=127.0.0.1:8443"],
            false,
            None,
            None,
            None,
        )
        .expect("new with ports");
        let web = service(&config, "web");
        assert!(web.enabled);
        assert_eq!(web.ports.len(), 2);
        assert_eq!(web.ports[1].onion_port, 443);

        run_new(&config, "later", false).expect("new without ports");
        let later = service(&config, "later");
        assert!(!later.enabled, "nothing to forward yet");
        assert!(later.ports.is_empty());
    }

    #[test]
    fn onion_new_refuses_existing_nickname_without_force() {
        let (_tmp, config) = temp_setup();
        run_new(&config, "dup", false).expect("first new");
        let address = address_of(&config, "dup");
        assert!(run_new(&config, "dup", false).is_err(), "must refuse");
        assert_eq!(address_of(&config, "dup"), address, "address unchanged");
        run_new(&config, "dup", true).expect("forced new");
        assert_ne!(address_of(&config, "dup"), address);
    }

    #[test]
    fn a_forced_new_keeps_the_ports_of_the_service() {
        let (_tmp, config) = temp_setup();
        run_new_full(
            &config,
            "keep",
            &["80=127.0.0.1:8080"],
            false,
            None,
            None,
            None,
        )
        .expect("new");
        run_new(&config, "keep", true).expect("forced new without ports");
        let kept = service(&config, "keep");
        assert!(kept.enabled);
        assert_eq!(kept.ports.len(), 1);
    }

    #[test]
    fn onion_new_records_the_bridge_group_and_the_bridge_count() {
        let (_tmp, config) = temp_setup();
        let grouped = NewFlags {
            bridges: Some(2),
            bridge_group: Some("edge-a".to_owned()),
            ..NewFlags::default()
        };
        run_new_flags(&config, "edge", grouped).expect("new in a group");
        assert_eq!(
            group_of(&config, "edge"),
            (Some("edge-a".to_owned()), Some(2))
        );

        let named_only = NewFlags {
            bridge_group: Some("edge-b".to_owned()),
            ..NewFlags::default()
        };
        run_new_flags(&config, "named-only", named_only).expect("new with a name only");
        assert_eq!(
            group_of(&config, "named-only"),
            (Some("edge-b".to_owned()), None),
            "an unstated count stays out of the file"
        );
    }

    #[test]
    fn onion_new_without_group_flags_writes_no_group_fields() {
        let (_tmp, config) = temp_setup();
        let flags = NewFlags {
            ports: vec!["80=127.0.0.1:8080".to_owned()],
            ..NewFlags::default()
        };
        run_new_flags(&config, "plain", flags).expect("new");
        assert_eq!(group_of(&config, "plain"), (None, None));
        let text = std::fs::read_to_string(Config::onion_path(&config)).expect("file text");
        assert!(!text.contains("bridge_group"), "{text}");
        assert!(!text.contains("bridges"), "{text}");
    }

    #[test]
    fn onion_new_refuses_invalid_group_flags_without_side_effects() {
        let (_tmp, config) = temp_setup();
        let long_name = "a".repeat(26);
        let cases: [(Option<&str>, Option<u8>); 7] = [
            (None, Some(2)),
            (Some("Edge-A"), None),
            (Some("with space"), None),
            (Some("dot.ty"), None),
            (Some(long_name.as_str()), None),
            (Some("edge"), Some(0)),
            (Some("edge"), Some(9)),
        ];
        for (name, bridges) in cases {
            let flags = NewFlags {
                bridge_group: name.map(str::to_owned),
                bridges,
                ..NewFlags::default()
            };
            let error = run_new_flags(&config, "svc", flags).expect_err("must refuse");
            let text = error.to_string();
            assert!(
                text.contains("bridge-group")
                    || text.contains("bridge group")
                    || text.contains("bridges"),
                "{name:?} with {bridges:?}: {text}"
            );
            assert!(
                !Config::onion_path(&config).exists(),
                "{name:?} with {bridges:?}: no services file"
            );
            assert!(
                !tor_socks5::config::arti_keystore_dir(&config).exists(),
                "{name:?} with {bridges:?}: no key"
            );
        }
    }

    #[test]
    fn a_forced_new_keeps_the_group_unless_the_flags_replace_it() {
        let (_tmp, config) = temp_setup();
        let grouped = NewFlags {
            bridges: Some(2),
            bridge_group: Some("edge-a".to_owned()),
            ..NewFlags::default()
        };
        run_new_flags(&config, "edge", grouped).expect("new in a group");

        run_new(&config, "edge", true).expect("forced new without group flags");
        assert_eq!(
            group_of(&config, "edge"),
            (Some("edge-a".to_owned()), Some(2)),
            "a forced new keeps the group it cannot name"
        );

        let renamed = NewFlags {
            force: true,
            bridge_group: Some("edge-b".to_owned()),
            ..NewFlags::default()
        };
        run_new_flags(&config, "edge", renamed).expect("forced new in another group");
        assert_eq!(
            group_of(&config, "edge"),
            (Some("edge-b".to_owned()), Some(2)),
            "the name is replaced, the unstated count stays"
        );
    }

    #[test]
    fn a_key_left_in_the_keystore_counts_as_an_existing_identity() {
        let (_tmp, config) = temp_setup();
        let nick = store::nickname("old").expect("nickname");
        let dir = tor_socks5::config::arti_keystore_dir(&config);
        let keymgr = store::open(&dir).expect("keystore");
        store::generate(&keymgr, &nick, false).expect("generate");
        drop(keymgr);
        assert!(run_new(&config, "old", false).is_err(), "must refuse");
        run_new(&config, "old", true).expect("forced new");
        assert!(
            store::identity_file(&dir, &nick).is_none(),
            "the stale keystore copy is dropped: the file is the source"
        );
    }

    #[test]
    fn onion_import_refuses_existing_nickname_without_force() {
        let (_tmp, config) = temp_setup();
        run_new(&config, "imp", false).expect("new");
        let export = _tmp.path().join("imp.id");
        cmd_export(&at(&config), "imp", &export, false).expect("export");
        assert!(cmd_import(&at(&config), "imp", &export, &[], false).is_err());
        cmd_import(&at(&config), "imp", &export, &[], true).expect("forced import");
    }

    #[test]
    fn import_with_ports_replaces_the_ports_and_enables_the_service() {
        let (_tmp, config) = temp_setup();
        run_new(&config, "src", false).expect("new");
        let export = _tmp.path().join("src.id");
        cmd_export(&at(&config), "src", &export, false).expect("export");

        // Moving the identity to another machine: another config, a new name.
        let (_other_tmp, other) = temp_setup();
        cmd_import(
            &at(&other),
            "copy",
            &export,
            &["8080=127.0.0.1:80".to_owned()],
            false,
        )
        .expect("import as a new service");
        let copy = service(&other, "copy");
        assert!(copy.enabled);
        assert_eq!(copy.ports[0].onion_port, 8080);
        assert_eq!(copy.address, service(&config, "src").address);
    }

    #[test]
    fn onion_import_records_the_bridge_group() {
        let (tmp, config) = temp_setup();
        run_new(&config, "src", false).expect("new");
        let export = tmp.path().join("src.id");
        cmd_export(&at(&config), "src", &export, false).expect("export");

        let (_other_tmp, other) = temp_setup();
        let group = keys::GroupSpec::new("edge-a", Some(3)).unwrap();
        cmd_import_group(&at(&other), "copy", &export, &[], false, Some(&group))
            .expect("import into a group");
        assert_eq!(
            group_of(&other, "copy"),
            (Some("edge-a".to_owned()), Some(3))
        );
    }

    #[test]
    fn onion_import_refuses_bad_group_flags_without_side_effects() {
        let (tmp, config) = temp_setup();
        run_new(&config, "src", false).expect("new");
        let export = tmp.path().join("src.id");
        cmd_export(&at(&config), "src", &export, false).expect("export");
        let before = std::fs::read(Config::onion_path(&config)).expect("services file");

        let error = run(
            OnionAction::Import {
                nick: "copy".to_owned(),
                file: export,
                ports: Vec::new(),
                bridge_group: None,
                bridges: Some(2),
                force: false,
            },
            Some(&config),
        )
        .expect_err("--bridges alone");
        let text = error.to_string();
        assert!(
            text.contains("--bridges") && text.contains("needs `bridge_group`"),
            "{text}"
        );
        assert_eq!(
            std::fs::read(Config::onion_path(&config)).expect("services file"),
            before,
            "the file is left as it was"
        );
        assert!(
            Config::read_onion_services(&config)
                .unwrap()
                .iter()
                .all(|entry| entry.nickname != "copy"),
            "nothing was imported"
        );
    }

    #[test]
    fn one_identity_cannot_serve_under_two_nicknames() {
        let (_tmp, config) = temp_setup();
        run_new(&config, "src", false).expect("new");
        let export = _tmp.path().join("src.id");
        cmd_export(&at(&config), "src", &export, false).expect("export");
        let error = cmd_import(&at(&config), "twin", &export, &[], false).expect_err("refused");
        assert!(
            format!("{error:#}").contains("duplicate address"),
            "{error:#}"
        );
        assert!(
            Config::read_onion_services(&config)
                .unwrap()
                .iter()
                .all(|entry| entry.nickname != "twin"),
            "nothing was recorded"
        );
    }

    #[test]
    fn onion_remove_requires_yes() {
        let (_tmp, config) = temp_setup();
        run_new(&config, "gone", false).expect("new");
        let err = cmd_remove(&at(&config), "gone", false).expect_err("must refuse");
        assert!(err.to_string().contains("--yes"), "{err}");
        assert!(cmd_remove(&at(&config), "nosuch", true).is_err());
    }

    #[test]
    fn onion_invalid_nickname_is_rejected() {
        let (_tmp, config) = temp_setup();
        for bad in ["UPPER", "with space", "", "sla/sh"] {
            assert!(
                run_new(&config, bad, false).is_err(),
                "nickname {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn invalid_or_repeated_ports_are_rejected_before_anything_is_created() {
        let (_tmp, config) = temp_setup();
        for ports in [&["80"][..], &["80=127.0.0.1:1", "80=127.0.0.1:2"][..]] {
            assert!(run_new_full(&config, "p", ports, false, None, None, None).is_err());
        }
        assert!(!Config::onion_path(&config).exists());
    }

    #[test]
    fn onion_import_of_garbage_fails() {
        let (_tmp, config) = temp_setup();
        let garbage = _tmp.path().join("garbage.id");
        std::fs::write(&garbage, b"definitely not an ssh key").expect("write garbage");
        assert!(cmd_import(&at(&config), "svc", &garbage, &[], false).is_err());
        // Nothing was created for the failed import.
        assert!(!Config::onion_path(&config).exists());
    }

    #[test]
    fn onion_list_without_a_file_is_empty_not_error() {
        let (_tmp, config) = temp_setup();
        cmd_list(&at(&config)).expect("list without a file must succeed");
    }

    #[test]
    fn onion_export_refuses_to_overwrite_without_force() {
        let (_tmp, config) = temp_setup();
        run_new(&config, "exp", false).expect("new");
        let out = _tmp.path().join("existing.id");
        std::fs::write(&out, b"old").expect("seed output file");
        assert!(cmd_export(&at(&config), "exp", &out, false).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"old");
        cmd_export(&at(&config), "exp", &out, true).expect("forced export");
        assert_ne!(std::fs::read(&out).unwrap(), b"old");
    }

    /// Circuit length a new entry starts with (the config default).
    const DEFAULT_CIRCUIT_HOPS: u8 = 4;

    #[test]
    fn export_of_a_service_without_a_key_explains_itself() {
        let (_tmp, config) = temp_setup();
        Config::write_onion_services(
            &config,
            &[OnionServiceEntry {
                nickname: "fresh".to_owned(),
                enabled: false,
                address: None,
                key: None,
                circuit_hops: DEFAULT_CIRCUIT_HOPS,
                bridge_group: None,
                bridges: None,
                ports: Vec::new(),
            }],
        )
        .expect("write");
        let err = cmd_export(&at(&config), "fresh", &_tmp.path().join("x.id"), false)
            .expect_err("no key yet");
        assert!(err.to_string().contains("no key yet"), "{err}");
    }

    #[test]
    fn onion_show_errors_on_unknown_service() {
        let (_tmp, config) = temp_setup();
        assert!(cmd_show(&at(&config), "nosuch").is_err());
        run_new(&config, "known", false).expect("new");
        assert!(cmd_show(&at(&config), "nosuch").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn onion_export_file_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, config) = temp_setup();
        run_new(&config, "perm", false).expect("new");
        let out = _tmp.path().join("perm.id");
        cmd_export(&at(&config), "perm", &out, false).expect("export");
        let mode = std::fs::metadata(&out).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn onion_new_vanity_flags_require_vanity() {
        let (_tmp, config) = temp_setup();
        let err = run_new_full(&config, "svc", &[], false, None, Some(2), None)
            .expect_err("threads without vanity");
        assert!(err.to_string().contains("--vanity"), "{err}");
        let err = run_new_full(&config, "svc", &[], false, None, None, Some("30s"))
            .expect_err("timeout without vanity");
        assert!(err.to_string().contains("--vanity"), "{err}");
        assert!(!Config::onion_path(&config).exists());
    }

    #[test]
    fn onion_new_vanity_finds_prefix_end_to_end() {
        let (_tmp, config) = temp_setup();
        run_new_full(&config, "van", &[], false, Some("a"), Some(2), Some("30s"))
            .expect("vanity new");
        let address = address_of(&config, "van");
        assert!(address.starts_with('a'), "{address}");
        cmd_show(&at(&config), "van").expect("show");
    }

    #[test]
    fn onion_new_vanity_times_out_saves_nothing() {
        let (_tmp, config) = temp_setup();
        let err = run_new_full(
            &config,
            "slow",
            &[],
            false,
            Some("abcdefgh"),
            Some(2),
            Some("1s"),
        )
        .expect_err("8-char prefix must time out");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(!Config::onion_path(&config).exists());
    }

    #[test]
    fn onion_new_vanity_requires_timeout_for_long_estimate() {
        let (_tmp, config) = temp_setup();
        let err = run_new_full(&config, "slow", &[], false, Some("abcdefgh"), Some(2), None)
            .expect_err("long estimate without --timeout");
        assert!(err.to_string().contains("--timeout"), "{err}");
        assert!(!Config::onion_path(&config).exists());
    }
}
