//! Path derivation of the per-user default config. Pure-input tests: no
//! process-environment mutation (the libtest harness is parallel), the
//! env-reading wrapper is a one-line adapter over
//! [`user_config_home_from`](super::user_config_home_from).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::user_config_home_from;
use crate::Config;

fn home(p: &str) -> Option<&OsStr> {
    Some(OsStr::new(p))
}

#[test]
#[cfg(not(windows))]
fn xdg_absolute_wins_over_home() {
    let got = user_config_home_from(home("/xdg"), home("/srv/u"));
    assert_eq!(got, Some(PathBuf::from("/xdg")));
    assert_eq!(
        Config::user_default_config_path_anchor(got),
        Some(PathBuf::from("/xdg/tor-socks5/tor-socks5.ktav"))
    );
}

#[test]
#[cfg(not(windows))]
fn empty_or_relative_xdg_is_unset() {
    // An empty value counts as unset per the XDG spec; a relative one is
    // never trusted as a configuration home.
    assert_eq!(
        user_config_home_from(Some(OsStr::new("")), home("/srv/u")),
        Some(PathBuf::from("/srv/u/.config"))
    );
    assert_eq!(
        user_config_home_from(Some(OsStr::new("rel/xdg")), home("/srv/u")),
        Some(PathBuf::from("/srv/u/.config"))
    );
    assert_eq!(
        Config::user_default_config_path_anchor(user_config_home_from(
            Some(OsStr::new("rel/xdg")),
            home("/srv/u")
        )),
        Some(PathBuf::from("/srv/u/.config/tor-socks5/tor-socks5.ktav"))
    );
}

#[test]
#[cfg(not(windows))]
fn home_only_gets_dot_config() {
    assert_eq!(
        Config::user_default_config_path_anchor(user_config_home_from(None, home("/srv/u"))),
        Some(PathBuf::from("/srv/u/.config/tor-socks5/tor-socks5.ktav"))
    );
}

#[test]
#[cfg(not(windows))]
fn empty_home_is_none() {
    assert_eq!(
        user_config_home_from(None, Some(OsStr::new(""))),
        None,
        "an empty HOME must not resolve into the filesystem root"
    );
    assert_eq!(
        user_config_home_from(None, None),
        None,
        "no platform variable at all means no per-user location"
    );
}

#[test]
#[cfg(windows)]
fn appdata_is_the_config_home() {
    let got = user_config_home_from(home("C:\\Users\\u\\AppData\\Roaming"), None);
    assert_eq!(
        Config::user_default_config_path_anchor(got),
        Some(PathBuf::from(
            "C:\\Users\\u\\AppData\\Roaming\\tor-socks5\\tor-socks5.ktav"
        ))
    );
    // An empty %APPDATA% must not resolve into the filesystem root.
    assert_eq!(user_config_home_from(Some(OsStr::new("")), None), None);
    assert_eq!(user_config_home_from(None, None), None);
}

#[test]
fn per_user_default_is_below_the_config_home() {
    // Structural guarantee independent of platform: the per-user default is
    // exactly `<config-home>/tor-socks5/tor-socks5.ktav`.
    let anchor = user_config_home_from(home("/cfg"), home("/srv/u")).expect("config home");
    let path = Config::user_default_config_path_anchor(Some(anchor)).expect("default path");
    assert_eq!(path.parent(), Some(Path::new("/cfg/tor-socks5")));
    assert_eq!(path.file_name(), Some(OsStr::new("tor-socks5.ktav")));
}
