//! Command-line interface definition (clap derive).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config_cmd::ConfigAction;
use crate::service::ServiceAction;
use crate::users_cli::UsersAction;

#[derive(Parser)]
#[command(
    name = "tor-socks5",
    bin_name = "tor-socks5",
    version,
    disable_help_subcommand = true,
    about = "A local same-port SOCKS5 + HTTP CONNECT proxy that tunnels TCP through Tor and fetches/probes its own bridges.",
    long_about = "tor-socks5 is a local proxy supporting SOCKS5 (RFC 1928) and HTTP CONNECT on \
the same listening port. HTTP support is CONNECT-only: ordinary HTTP forwarding (such as GET) \
is not supported. By default it bootstraps an \
embedded Tor client (arti) over pluggable-transport bridges (obfs4 / webtunnel) and forwards \
every CONNECT through the Tor network.\n\n\
It manages its own bridges: configured bridges are probed for reachability at startup (dead \
ones are skipped, live ones sorted fastest-first and cached), and `bridges fetch` pulls fresh \
bridges from public collectors over Tor and merges the working ones into the config.\n\n\
Optional extras: RFC 1929 username/password auth for SOCKS5 clients (with trust-on-first-use \
provisioning), routing egress through an upstream SOCKS5 proxy instead of Tor, and installation \
as an OS service (systemd / launchd / Windows SCM / rc.d).\n\n\
An optional local DNS server (`dns_server.*` config section, default off) answers clients' plain \
DNS queries over DNS-over-HTTPS with every exchange tunnelled through the Tor network; per-host \
`dns_server.overrides` masks can opt selected names out to the OS resolver or a plain DNS server \
— see `tor-socks5 help dns-server`.\n\n\
With no subcommand, the proxy server runs. Configuration is read from a Ktav file: `--config <path>` first, then \
`$TOR_SOCKS5_CONFIG`, then an existing `tor-socks5.ktav` in the current \
directory, then the per-user default path. When resolution falls through to
the per-user default and that file is missing, a default template is created
there — this applies to a bare foreground run as well, and to `start`/`enable`
under the default resolution; explicit `--config` / `$TOR_SOCKS5_CONFIG`
paths are never created.",
    after_help = "EXAMPLES:\n  \
tor-socks5                              # run the proxy (creates the per-user default config on first run)\n  \
tor-socks5 --config /etc/tor-socks5.ktav\n  \
tor-socks5 users add alice              # add a SOCKS5 user (prompts for a password)\n  \
tor-socks5 users add --init alice       # add a user whose first login sets the password\n  \
tor-socks5 users add --allow-onion bob  # add a user permitted to reach .onion services\n  \
tor-socks5 users allow-onion alice      # grant .onion access to an existing user\n  \
tor-socks5 onion new myservice          # create a new onion service identity\n  \
tor-socks5 bridges fetch                # fetch & merge fresh bridges over Tor\n  \
tor-socks5 config migrate               # convert a config written in the old layout\n  \
tor-socks5 --upstream 127.0.0.1:9050    # egress via an upstream SOCKS5 instead of Tor\n  \
tor-socks5 service install              # install as a system service\n  \
tor-socks5 start                        # launch a detached background instance\n  \
tor-socks5 status                       # is the instance for this config running?\n  \
tor-socks5 restart                      # gracefully restart this config's instance\n  \
tor-socks5 stop                         # gracefully stop this config's instance\n  \
tor-socks5 --angel --pid-file /run/tor-socks5.pid   # run in the background (Unix only)\n  \
tor-socks5 help --all                   # print the full bundled documentation\n\n\
Run `tor-socks5 <command> --help` for command-specific options, or \
`tor-socks5 help` to browse the bundled manuals."
)]
pub(crate) struct Cli {
    /// Override the main-config path used to resolve auxiliary files.
    #[arg(long, global = true)]
    pub(crate) config: Option<PathBuf>,

    /// Route egress through this upstream SOCKS5 proxy (`host:port`)
    /// instead of Tor. Enables the upstream and overrides the config.
    #[arg(long, value_name = "HOST:PORT")]
    pub(crate) upstream: Option<String>,

    /// Username for the upstream proxy (RFC 1929). Overrides the config.
    #[arg(long)]
    pub(crate) upstream_user: Option<String>,

    /// Password for the upstream proxy (RFC 1929). Overrides the config.
    #[arg(long)]
    pub(crate) upstream_pass: Option<String>,

    /// Force-disable the upstream proxy even if enabled in the config
    /// (falls back to the Tor egress).
    #[arg(long)]
    pub(crate) no_upstream: bool,

    #[cfg(not(target_os = "android"))]
    /// Run in the background as an angel (Unix, not Android): detach from
    /// the controlling terminal, redirect stdio to /dev/null. On Windows,
    /// install as a service instead (`tor-socks5 service install`).
    #[arg(long, short = 'a')]
    pub(crate) angel: bool,

    #[cfg(not(target_os = "android"))]
    /// Path to write the angel's PID file (Unix, not Android; used with --angel).
    #[arg(long, value_name = "PATH")]
    pub(crate) pid_file: Option<PathBuf>,

    #[cfg(not(target_os = "android"))]
    /// Service-managed marker: present only in the args pinned by
    /// `service install` (Unix; on Windows the SCM marker plays this role).
    /// Tells the process worker that an OS supervisor owns the lifecycle, so
    /// it must not register as a lifecycle owner. Hidden: never for users.
    #[arg(long, hide = true)]
    pub(crate) service_managed: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

impl Cli {
    /// The CLI upstream overrides (`--upstream`, `--upstream-user`,
    /// `--upstream-pass`, `--no-upstream`) exactly as startup validation
    /// consumes them.
    pub(crate) fn upstream_overrides(&self) -> tor_socks5_server::UpstreamOverrides<'_> {
        tor_socks5_server::UpstreamOverrides {
            address: self.upstream.as_deref(),
            user: self.upstream_user.as_deref(),
            pass: self.upstream_pass.as_deref(),
            no_upstream: self.no_upstream,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Manage user accounts for SOCKS5 authentication.
    Users {
        #[command(subcommand)]
        action: UsersAction,
    },
    /// Fetch and manage bridges.
    Bridges {
        #[command(subcommand)]
        action: BridgesAction,
    },
    /// Manage the onion services of the onion services file, with their keys
    /// and addresses (`onion new`, `onion list`, `onion show`, `onion export`,
    /// `onion import`, `onion remove`).
    #[cfg(feature = "onion-service")]
    Onion {
        #[command(subcommand)]
        action: crate::onion::commands::OnionAction,
    },
    /// Manage mcp-jack credentials (`init`, `info`) or run `mcp-jack help` for management commands.
    #[cfg(not(target_os = "android"))]
    #[command(disable_help_flag = true, disable_help_subcommand = true)]
    McpJack {
        #[command(subcommand)]
        local: Option<McpJackLocal>,
        /// Forward the management command and its options verbatim to mcp-jack.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Maintain the config files (convert a config written in the old
    /// layout with `config migrate`).
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Launch a detached background instance for this config (`start`),
    /// becoming the single lifecycle owner. Own-process only: an installed
    /// OS service is never started here — a start failure advises
    /// `tor-socks5 service start` instead.
    #[cfg(not(target_os = "android"))]
    Start,
    /// Gracefully stop the running instance for this config. Idempotent:
    /// stopping a non-running instance is a no-op success (an installed OS
    /// service is never touched; `tor-socks5 service stop` is advised).
    #[cfg(not(target_os = "android"))]
    Stop,
    /// Gracefully restart the running instance for this config: stop the
    /// current owner, then spawn a detached replacement carrying the same
    /// launch overrides (secrets stay in memory, never on disk).
    #[cfg(not(target_os = "android"))]
    Restart,
    /// Report whether an instance is running for this config. Own-process
    /// only: reports the lifecycle owner when one exists, else "not
    /// running" (an installed OS service is never queried;
    /// `tor-socks5 service status` is advised).
    #[cfg(not(target_os = "android"))]
    Status,
    /// Enable launch at login/boot for this config. Idempotent: enabling an
    /// already-enabled config is a no-op. Does not start anything unless
    /// `--now` is passed.
    #[cfg(not(target_os = "android"))]
    Enable {
        /// Also start the instance now (after enabling autostart).
        #[arg(long)]
        now: bool,
    },
    /// Disable launch at login/boot for this config. Idempotent: disabling
    /// a disabled config is a no-op. Does not stop the running instance
    /// unless `--now` is passed.
    #[cfg(not(target_os = "android"))]
    Disable {
        /// Also stop the running instance now (after disabling autostart).
        #[arg(long)]
        now: bool,
    },
    /// Install/manage tor-socks5 as an OS service (systemd, launchd,
    /// Windows SCM, rc.d).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
        /// Operate on a per-user service instead of a system-wide one
        /// (systemd `--user`, launchd LaunchAgent). Not all platforms
        /// support this.
        #[arg(long)]
        user: bool,
    },
    /// Print the bundled documentation (the `docs/` manuals, embedded in
    /// the binary). With no arguments it lists the topics; `--all` prints
    /// every topic; pass a topic name (e.g. `bridges`) for just that one.
    Help {
        /// Print every documentation topic, end to end.
        #[arg(long)]
        all: bool,
        /// A specific topic to print (e.g. `bridges`, `auth`, `webtunnel`).
        topic: Option<String>,
    },
}

#[cfg(not(target_os = "android"))]
#[derive(Subcommand)]
pub(crate) enum McpJackLocal {
    /// Initialize the mcp-jack server credentials.
    Init,
    /// Show the mcp-jack server's public connection information.
    Info,
    /// Add a client credential for the mcp-jack server, writing its ready
    /// client config (JSON) and the sibling `.seed` file to disk (offline;
    /// keep both private).
    Add {
        /// Name recorded for the new client credential.
        name: String,
        /// Invitation file to write (JSON; keep it private).
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Grant the new client the admin role (default: false).
        #[arg(long)]
        admin: bool,
        /// Address the client will use: writes one credential file for an
        /// app instead of the config and `.seed` pair.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
    },
    /// Register a key its owner made (offline), such as the one the Android
    /// app shows: only the public half is given. Prints what the client needs.
    Import {
        /// Name recorded for the key.
        name: String,
        /// The public key, unpadded base64url.
        #[arg(long, value_name = "KEY", allow_hyphen_values = true)]
        public_key: String,
        /// Grant the key the admin role (default: false).
        #[arg(long)]
        admin: bool,
        /// Address the client will use (default: mcp-jack.listen).
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Also prepare the management and turn it on if it is off, so no
        /// file has to be edited: always encrypted, listening where --url
        /// leads. Restart the proxy afterwards.
        #[arg(long)]
        enable: bool,
        /// With --enable: reach the management through an onion service of
        /// this proxy instead of --url. It is made here; no port is opened.
        #[cfg(feature = "onion-service")]
        #[arg(long, requires = "enable", conflicts_with = "url")]
        onion: bool,
    },
    /// Import an SDK transfer credential (offline, with no server config), validating its parts agree;
    /// writes a private client config and sibling `.seed` file without overwrite.
    ImportCredential {
        /// Transfer credential from `add --url`, `recover-admin --url`, or netivri.
        file: PathBuf,
        /// Client config destination (the sibling `.seed` is also created).
        #[arg(long, value_name = "CONFIG")]
        out: PathBuf,
    },
    /// Re-issue the mcp-jack server's admin credential (offline), appending
    /// a fresh admin config and sibling `.seed` file without replacing the
    /// existing admin identities.
    RecoverAdmin {
        /// Name recorded for the recovered admin credential.
        name: String,
        /// Invitation file to write (JSON; keep it private).
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Address the client will use, as for `add`.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
    },
}

/// One-line summaries of the subcommands parsed locally by tor-socks5,
/// printed above the forwarded SDK help for `tor-socks5 mcp-jack help`.
#[cfg(not(target_os = "android"))]
pub(crate) const MCP_JACK_LOCAL_HELP: &str = "Local commands handled by tor-socks5 itself \
(use the global --config for the server config):\n  \
init                              initialize the server credentials\n  \
info                              show the server's public connection info\n  \
add <name> --out <file> [--admin] add a client config + .seed file (offline)\n  \
recover-admin <name> --out <file> append a fresh admin config + .seed (offline)\n  \
import <name> --public-key <key>  register a key made by its owner (offline; --admin, --url)\n  \
import-credential <file> --out <config> validate SDK transfer and write config + .seed (no --config)\n  \
import ... --enable [--onion]     also turn the management on, no config to edit\n  \
add and recover-admin take --url <url>: one credential file for an app instead of the pair\n";

#[derive(Subcommand)]
pub(crate) enum BridgesAction {
    /// Fetch new bridges from configured HTTPS sources via Tor,
    /// probe them, and merge the live ones into the config.
    Fetch {
        /// Print the merge plan without writing the config.
        #[arg(long)]
        dry_run: bool,
        /// Skip bridge reachability probing.
        #[arg(long)]
        no_probe: bool,
        /// Per-source HTTPS fetch timeout in seconds.
        #[arg(long, default_value = "30")]
        timeout_secs: u64,
        /// Stop after collecting this many reachable new bridges. Probing
        /// is lazy (one bridge at a time, no concurrent burst), so a large
        /// fetched list is never hammered all at once. Ignored with
        /// `--no-probe`.
        #[arg(long, default_value = "10")]
        count: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("arguments parse")
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_local_accepts_global_config_and_rejects_extra_args() {
        let cli = parse(&["tor-socks5", "mcp-jack", "init", "--config", "node.ktav"]);
        assert_eq!(cli.config, Some(PathBuf::from("node.ktav")));
        assert!(matches!(
            cli.command,
            Some(Command::McpJack {
                local: Some(McpJackLocal::Init),
                ..
            })
        ));
        assert!(Cli::try_parse_from(["tor-socks5", "mcp-jack", "info", "extra"]).is_err());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_add_defaults_admin_off_and_parses_flags() {
        let cli = parse(&[
            "tor-socks5",
            "mcp-jack",
            "add",
            "alice",
            "--out",
            "alice.invite",
        ]);
        let Some(Command::McpJack {
            local: Some(McpJackLocal::Add {
                name, out, admin, ..
            }),
            ..
        }) = cli.command
        else {
            panic!("expected `add`");
        };
        assert_eq!(name, "alice");
        assert_eq!(out, PathBuf::from("alice.invite"));
        assert!(!admin);

        let cli = parse(&[
            "tor-socks5",
            "mcp-jack",
            "add",
            "bob",
            "--out",
            "b",
            "--admin",
        ]);
        let Some(Command::McpJack {
            local: Some(McpJackLocal::Add { admin, .. }),
            ..
        }) = cli.command
        else {
            panic!("expected `add --admin`");
        };
        assert!(admin);
    }

    // One key in 64 begins with a dash.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_import_takes_a_key_that_begins_with_a_dash() {
        let cli = parse(&[
            "tor-socks5",
            "mcp-jack",
            "import",
            "phone",
            "--public-key",
            "-abc",
            "--admin",
        ]);
        assert!(matches!(
            cli.command,
            Some(Command::McpJack {
                local: Some(McpJackLocal::Import { public_key, admin: true, url: None, .. }),
                ..
            }) if public_key == "-abc"
        ));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_import_credential_parses_source_and_required_config() {
        let cli = parse(&[
            "tor-socks5",
            "mcp-jack",
            "import-credential",
            "transfer.json",
            "--out",
            "client.json",
        ]);
        assert!(matches!(
            cli.command,
            Some(Command::McpJack {
                local: Some(McpJackLocal::ImportCredential { file, out }),
                ..
            }) if file == std::path::Path::new("transfer.json") && out == std::path::Path::new("client.json")
        ));
        assert!(Cli::try_parse_from([
            "tor-socks5",
            "mcp-jack",
            "import-credential",
            "transfer.json"
        ])
        .is_err());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_recover_admin_has_no_admin_flag_and_requires_out() {
        let cli = parse(&[
            "tor-socks5",
            "mcp-jack",
            "recover-admin",
            "op",
            "--out",
            "op.invite",
        ]);
        assert!(matches!(
            cli.command,
            Some(Command::McpJack {
                local: Some(McpJackLocal::RecoverAdmin { .. }),
                ..
            })
        ));
        // `--admin` is not an option of `recover-admin` (it is always admin).
        assert!(Cli::try_parse_from([
            "tor-socks5",
            "mcp-jack",
            "recover-admin",
            "op",
            "--out",
            "o",
            "--admin"
        ])
        .is_err());
        // `--out` is mandatory for both credential-writing commands.
        for args in [&["add", "alice"][..], &["recover-admin", "op"][..]] {
            assert!(Cli::try_parse_from([&["tor-socks5", "mcp-jack"][..], args].concat()).is_err());
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_subcommand_list_documents_the_local_commands() {
        use clap::CommandFactory;
        let mut command = Cli::command();
        let help = command
            .find_subcommand_mut("mcp-jack")
            .expect("mcp-jack is a subcommand")
            .render_help()
            .to_string();
        for command in ["init", "info", "add", "recover-admin", "import-credential"] {
            assert!(help.contains(command), "{help}");
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_local_help_lists_all_local_commands() {
        let help = MCP_JACK_LOCAL_HELP;
        for command in [
            "init",
            "info",
            "add <name> --out <file> [--admin]",
            "recover-admin",
            "import-credential <file> --out <config>",
        ] {
            assert!(help.contains(command), "{help}");
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_forwards_help_and_management_flags() {
        for args in [
            &["help"][..],
            &["--help"][..],
            &["keygen", "--out", "init"][..],
        ] {
            let cli = parse(&[&["tor-socks5", "mcp-jack"][..], args].concat());
            let Some(Command::McpJack {
                local: None,
                args: forwarded,
            }) = cli.command
            else {
                panic!("expected an mcp-jack management command");
            };
            assert_eq!(
                forwarded.iter().map(String::as_str).collect::<Vec<_>>(),
                args
            );
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_forwards_client_config_flag() {
        // The forwarded client `--config` (an mcp-jack credential file) stays
        // in the forwarded args; only the *leading* global --config is
        // consumed by tor-socks5 itself.
        let cli = parse(&["tor-socks5", "mcp-jack", "user-list", "--config", "op.json"]);
        let Some(Command::McpJack {
            local: None,
            args: forwarded,
        }) = cli.command
        else {
            panic!("expected an mcp-jack management command");
        };
        assert_eq!(
            forwarded,
            ["user-list", "--config", "op.json"].map(String::from)
        );
    }

    #[test]
    fn config_flag_is_accepted_after_a_subcommand() {
        // The hint printed for an old-layout config uses this form.
        let cli = parse(&[
            "tor-socks5",
            "config",
            "migrate",
            "--config",
            "etc/node.ktav",
        ]);
        assert_eq!(cli.config, Some(PathBuf::from("etc/node.ktav")));
        assert!(matches!(cli.command, Some(Command::Config { .. })));
    }

    #[test]
    fn config_flag_is_accepted_before_a_subcommand() {
        let cli = parse(&[
            "tor-socks5",
            "--config",
            "etc/node.ktav",
            "config",
            "migrate",
        ]);
        assert_eq!(cli.config, Some(PathBuf::from("etc/node.ktav")));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn lifecycle_verbs_parse_with_global_config() {
        for verb in ["start", "stop", "restart", "status"] {
            let cli = parse(&["tor-socks5", verb, "--config", "etc/node.ktav"]);
            assert_eq!(cli.config, Some(PathBuf::from("etc/node.ktav")));
            assert!(matches!(
                cli.command,
                Some(Command::Start)
                    | Some(Command::Stop)
                    | Some(Command::Restart)
                    | Some(Command::Status)
            ));
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn autostart_verbs_parse_with_now_and_global_config() {
        let cli = parse(&["tor-socks5", "enable", "--config", "etc/node.ktav"]);
        assert_eq!(cli.config, Some(PathBuf::from("etc/node.ktav")));
        assert!(matches!(cli.command, Some(Command::Enable { now: false })));

        let cli = parse(&["tor-socks5", "enable", "--now", "--config", "x.ktav"]);
        assert!(matches!(cli.command, Some(Command::Enable { now: true })));

        let cli = parse(&["tor-socks5", "disable", "--config", "etc/node.ktav"]);
        assert!(matches!(cli.command, Some(Command::Disable { now: false })));

        let cli = parse(&["tor-socks5", "disable", "--now", "--config", "x.ktav"]);
        assert!(matches!(cli.command, Some(Command::Disable { now: true })));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn angel_flag_is_parsed() {
        let cli = parse(&["tor-socks5", "--angel"]);
        assert!(cli.angel);
        assert!(cli.command.is_none());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn angel_short_flag_is_parsed() {
        let cli = parse(&["tor-socks5", "-a"]);
        assert!(cli.angel);
        assert!(cli.command.is_none());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn angel_flag_accepts_pid_file() {
        let cli = parse(&["tor-socks5", "--angel", "--pid-file", "/run/tor-socks5.pid"]);
        assert!(cli.angel);
        assert_eq!(cli.pid_file, Some(PathBuf::from("/run/tor-socks5.pid")));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn angel_flag_is_absent_by_default() {
        let cli = parse(&["tor-socks5"]);
        assert!(!cli.angel);
    }

    #[cfg(feature = "onion-service")]
    fn onion_action(cli: Cli) -> crate::onion::commands::OnionAction {
        match cli.command {
            Some(Command::Onion { action }) => action,
            _ => panic!("not an onion command"),
        }
    }

    #[cfg(feature = "onion-service")]
    #[test]
    fn onion_new_bridge_group_flags_parse() {
        let cli = parse(&[
            "tor-socks5",
            "onion",
            "new",
            "svc",
            "--bridge-group",
            "edge-a",
            "--bridges",
            "2",
        ]);
        match onion_action(cli) {
            crate::onion::commands::OnionAction::New {
                bridge_group,
                bridges,
                ..
            } => {
                assert_eq!(bridge_group.as_deref(), Some("edge-a"));
                assert_eq!(bridges, Some(2));
            }
            other => panic!("not `onion new`: {other:?}"),
        }
    }

    #[cfg(feature = "onion-service")]
    #[test]
    fn onion_import_bridge_group_flags_parse() {
        let cli = parse(&[
            "tor-socks5",
            "onion",
            "import",
            "svc",
            "key.id",
            "--bridge-group",
            "edge-b",
            "--bridges",
            "3",
        ]);
        match onion_action(cli) {
            crate::onion::commands::OnionAction::Import {
                bridge_group,
                bridges,
                ..
            } => {
                assert_eq!(bridge_group.as_deref(), Some("edge-b"));
                assert_eq!(bridges, Some(3));
            }
            other => panic!("not `onion import`: {other:?}"),
        }
    }

    #[cfg(feature = "onion-service")]
    #[test]
    fn onion_new_help_documents_the_bridge_group_flags() {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let new = cmd
            .find_subcommand_mut("onion")
            .and_then(|onion| onion.find_subcommand_mut("new"))
            .expect("onion new is a subcommand");
        let help = new.render_long_help().to_string();
        assert!(help.contains("--bridge-group"), "{help}");
        assert!(help.contains("--bridges"), "{help}");
    }
}
