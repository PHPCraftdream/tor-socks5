//! Permission seam for the system-level (`!user`) service install: refuse
//! paths an ordinary user could modify before the service definition is
//! written.

use std::path::Path;

#[cfg(windows)]
use windows_sys::Win32::Security::{ACL, PSID};

use anyhow::{bail, Result};

/// Probe answering whether an ordinary (non-privileged) user can modify a
/// path. The production implementation is [`SystemProbe`]; tests inject a
/// fake so the decision logic is verifiable regardless of real permissions.
pub(crate) trait WritableProbe: Send + Sync {
    /// true when an ordinary (non-privileged) user can modify this path.
    fn user_writable(&self, path: &Path) -> bool;

    /// true when an ordinary user can tamper with a protected file through
    /// `path`, given whether `path` is that file's immediate parent
    /// directory (creating a sibling/replacement matters there, and the
    /// Windows check distinguishes it). Platforms without that distinction
    /// keep the plain [`Self::user_writable`] answer.
    fn user_writable_in_context(
        &self,
        path: &Path,
        _is_immediate_parent_of_protected: bool,
    ) -> bool {
        self.user_writable(path)
    }
}

/// Real filesystem probe: Unix ownership/mode bits, Windows security
/// descriptor (owner + DACL). Unknown platforms refuse (cannot verify).
pub(crate) struct SystemProbe;

/// Refuse installation when any of `paths` or one of its ancestors is
/// writable by an ordinary user. The immediate parent directory of each
/// protected path is probed in that context (sibling/replacement creation).
pub(crate) fn ensure_protected(probe: &dyn WritableProbe, paths: &[&Path]) -> Result<()> {
    for path in paths {
        walk_ancestors(probe, path, path.parent())?;
    }
    Ok(())
}

/// Refuse when `path`'s parent directory (or one of its ancestors) is
/// writable by an ordinary user. Used before creating `path` itself, which
/// does not exist yet and therefore cannot be probed.
pub(crate) fn ensure_ancestors_protected(probe: &dyn WritableProbe, path: &Path) -> Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            walk_ancestors(probe, parent, Some(parent))
        }
        _ => Ok(()),
    }
}

fn walk_ancestors(
    probe: &dyn WritableProbe,
    start: &Path,
    immediate_parent: Option<&Path>,
) -> Result<()> {
    let mut current = start;
    loop {
        let is_immediate_parent = immediate_parent == Some(current);
        if probe.user_writable_in_context(current, is_immediate_parent) {
            bail!(
                "refusing to install the system service: {} can be modified by ordinary users; \
                 install the executable and configuration into a protected location and retry \
                 (on Unix: owned by root, no group/other write bits; on Windows: owned by \
                 SYSTEM/Administrators/TrustedInstaller and not writable by other principals), \
                 or use `service install --user`",
                current.display()
            );
        }
        match current.parent() {
            Some(parent) if parent != current && !parent.as_os_str().is_empty() => {
                current = parent;
            }
            _ => break,
        }
    }
    Ok(())
}

/// Pure decision: group/other write bits, or a file not owned by root.
#[cfg(unix)]
pub(super) fn unix_mode_uid_user_writable(mode: u32, uid: u32) -> bool {
    (mode & 0o022) != 0 || uid != 0
}

#[cfg(unix)]
impl WritableProbe for SystemProbe {
    fn user_writable(&self, path: &Path) -> bool {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Ok(meta) = std::fs::metadata(path) else {
            // Cannot verify (missing or unreadable metadata) => refuse.
            return true;
        };
        unix_mode_uid_user_writable(meta.permissions().mode(), meta.uid())
    }
}

/// Classification of the principals that appear in Windows DACLs. Only the
/// first three are treated as able to own a protected path; every other
/// principal (including unrecognized custom SIDs) counts as an ordinary
/// user.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Trustee {
    System,
    Administrators,
    TrustedInstaller,
    CreatorOwner,
    Everyone,
    AuthenticatedUsers,
    Users,
    Other,
}

/// One DACL entry reduced to what the pure decision needs.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AceEntry {
    pub(super) trustee: Trustee,
    pub(super) allow: bool,
    pub(super) mask: u32,
    pub(super) inherit_only: bool,
}

// File access rights (stable ABI values; the windows-sys constants live in
// the `Win32_Storage_FileSystem` feature, which this crate does not enable).
#[cfg(windows)]
const FILE_WRITE_DATA: u32 = 0x0000_0002; // also FILE_ADD_FILE on a directory
#[cfg(windows)]
const FILE_APPEND_DATA: u32 = 0x0000_0004; // also FILE_ADD_SUBDIRECTORY
#[cfg(windows)]
const FILE_DELETE_CHILD: u32 = 0x0000_0040;
#[cfg(windows)]
const DELETE: u32 = 0x0001_0000;
#[cfg(windows)]
const WRITE_DAC: u32 = 0x0004_0000;
#[cfg(windows)]
const WRITE_OWNER: u32 = 0x0008_0000;
#[cfg(windows)]
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
#[cfg(windows)]
const GENERIC_ALL: u32 = 0x1000_0000;
#[cfg(windows)]
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Rights that let a non-privileged trustee tamper with the protected
/// object, its ancestry, or its access control.
#[cfg(windows)]
const TAMPER_RIGHTS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | MAXIMUM_ALLOWED
    | GENERIC_ALL
    | GENERIC_WRITE;

/// Creation rights that matter only on the protected file's own directory
/// (bits 2/4 mean create-file/create-subdirectory on a directory).
#[cfg(windows)]
const CREATE_CHILD_RIGHTS: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;

#[cfg(windows)]
fn trustee_is_privileged(trustee: Trustee) -> bool {
    matches!(
        trustee,
        Trustee::System | Trustee::Administrators | Trustee::TrustedInstaller
    )
}

/// Pure decision over a parsed security descriptor: true when an ordinary
/// user can modify the protected path.
///
/// - Unreadable owner (`None`) and any owner that is not SYSTEM,
///   Administrators or TrustedInstaller are refused (an ordinary user who
///   owns the path can rewrite its DACL).
/// - Only non-inherit-only ALLOW ACEs apply to the object itself; DENY
///   ACEs grant nothing and are ignored here.
/// - `TAMPER_RIGHTS` are checked on every object kind; create-child rights
///   count only on a directory (and for ancestors only when it is the
///   immediate parent of the protected file).
#[cfg(windows)]
pub(super) fn windows_descriptor_user_writable(
    owner: Option<Trustee>,
    entries: &[AceEntry],
    is_dir: bool,
    is_immediate_parent: bool,
) -> bool {
    let Some(owner) = owner else {
        return true; // unreadable owner cannot be verified
    };
    if !trustee_is_privileged(owner) {
        return true; // ordinary user (or unknown principal) owns the path
    }
    let mut relevant = TAMPER_RIGHTS;
    if is_dir && !is_immediate_parent {
        // On a higher ancestor, creating a file/subdirectory cannot tamper
        // with the protected object itself.
        relevant &= !CREATE_CHILD_RIGHTS;
    }
    entries.iter().any(|ace| {
        ace.allow
            && !ace.inherit_only
            && !trustee_is_privileged(ace.trustee)
            && (ace.mask & relevant) != 0
    })
}

/// Well-known SID string of the TrustedInstaller service account (Windows
/// has no `WELL_KNOWN_SID_TYPE` constant for it).
#[cfg(windows)]
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Classify a SID string (from `ConvertSidToStringSidW`) into a [`Trustee`].
#[cfg(windows)]
pub(super) fn classify_trustee_sid(sid: &str) -> Trustee {
    match sid {
        "S-1-5-18" => Trustee::System,
        "S-1-5-32-544" => Trustee::Administrators,
        TRUSTED_INSTALLER_SID => Trustee::TrustedInstaller,
        // CREATOR OWNER / CREATOR GROUP: an ordinary user is the creator.
        "S-1-3-0" | "S-1-3-1" => Trustee::CreatorOwner,
        "S-1-1-0" => Trustee::Everyone,
        "S-1-5-11" => Trustee::AuthenticatedUsers,
        "S-1-5-32-545" => Trustee::Users,
        _ => Trustee::Other,
    }
}

/// Outcome of reading a path's security descriptor.
#[cfg(windows)]
pub(super) enum DescriptorRead {
    /// No DACL at all: every principal has full access.
    NullDacl,
    /// Owner and DACL parsed successfully.
    Parsed {
        owner: Option<Trustee>,
        entries: Vec<AceEntry>,
    },
    /// The descriptor could not be queried or parsed.
    Error,
}

#[cfg(windows)]
impl DescriptorRead {
    /// Pure decision over a read outcome: a null DACL (everyone full
    /// control) and an unreadable descriptor are both treated as writable.
    pub(super) fn user_writable(self, is_dir: bool, is_immediate_parent: bool) -> bool {
        match self {
            DescriptorRead::Parsed { owner, entries } => {
                windows_descriptor_user_writable(owner, &entries, is_dir, is_immediate_parent)
            }
            DescriptorRead::NullDacl | DescriptorRead::Error => true,
        }
    }
}

#[cfg(windows)]
impl WritableProbe for SystemProbe {
    fn user_writable(&self, path: &Path) -> bool {
        self.user_writable_in_context(path, false)
    }

    fn user_writable_in_context(&self, path: &Path, is_immediate_parent: bool) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            // Cannot verify (missing or unreadable metadata) => refuse.
            return true;
        };
        read_windows_descriptor(path).user_writable(meta.is_dir(), is_immediate_parent)
    }
}

/// Whether a DACL entry of this type grants (`Some(true)`) or denies
/// (`Some(false)`) access. `None` for a layout this code cannot read
/// (object and compound entries), which may well be a grant.
#[cfg(windows)]
pub(super) fn ace_grants(ace_type: u32) -> Option<bool> {
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
        ACCESS_DENIED_CALLBACK_ACE_TYPE,
    };
    match ace_type {
        // A condition can only narrow the grant of a callback entry.
        ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => Some(true),
        ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_CALLBACK_ACE_TYPE => Some(false),
        _ => None,
    }
}

/// Query the owner and DACL of `path` and reduce them to trustees/ACE
/// entries. Any API failure yields [`DescriptorRead::Error`] (refuse).
#[cfg(windows)]
pub(super) fn read_windows_descriptor(path: &Path) -> DescriptorRead {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; the out-pointers are valid locals
    // and `sd` owns the buffers `owner_sid`/`dacl` point into until freed.
    unsafe {
        let err = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        );
        if err != ERROR_SUCCESS {
            return DescriptorRead::Error;
        }
        let parsed = parse_descriptor(owner_sid, dacl);
        if !sd.is_null() {
            LocalFree(sd as HLOCAL);
        }
        parsed
    }
}

/// Parse the queried owner SID and DACL into trustees/ACE entries.
///
/// # Safety
/// `owner_sid` (when non-null) and `dacl` (when non-null) must be valid
/// SIDs/ACLs as returned by `GetNamedSecurityInfoW` for the call duration.
#[cfg(windows)]
unsafe fn parse_descriptor(owner_sid: PSID, dacl: *const ACL) -> DescriptorRead {
    use std::ffi::c_void;

    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, ACE_HEADER, ACL_SIZE_INFORMATION,
        INHERIT_ONLY_ACE,
    };

    if dacl.is_null() {
        return DescriptorRead::NullDacl;
    }
    let owner = if owner_sid.is_null() {
        None
    } else {
        sid_to_string(owner_sid).map(|sid| classify_trustee_sid(&sid))
    };
    let mut info = ACL_SIZE_INFORMATION::default();
    if GetAclInformation(
        dacl,
        &mut info as *mut ACL_SIZE_INFORMATION as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == 0
    {
        return DescriptorRead::Error;
    }
    let mut entries = Vec::with_capacity(info.AceCount as usize);
    for index in 0..info.AceCount {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if GetAce(dacl, index, &mut ace_ptr) == 0 || ace_ptr.is_null() {
            return DescriptorRead::Error;
        }
        let base = ace_ptr as *const u8;
        let header = std::ptr::read_unaligned(base as *const ACE_HEADER);
        // The entries read below are ACE_HEADER, a 32-bit access mask and the
        // trustee SID; any other layout refuses the whole descriptor.
        let Some(allow) = ace_grants(u32::from(header.AceType)) else {
            return DescriptorRead::Error;
        };
        let mask = std::ptr::read_unaligned(base.add(4) as *const u32);
        let sid = base.add(8) as PSID;
        let trustee = match sid_to_string(sid) {
            Some(text) => classify_trustee_sid(&text),
            // An unreadable trustee SID is unknown -> treated as Other.
            None => Trustee::Other,
        };
        entries.push(AceEntry {
            trustee,
            allow,
            mask,
            inherit_only: (u32::from(header.AceFlags) & INHERIT_ONLY_ACE) != 0,
        });
    }
    DescriptorRead::Parsed { owner, entries }
}

/// Convert a SID to its `S-1-...` string form.
///
/// # Safety
/// `sid` must point to a valid SID.
#[cfg(windows)]
unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    use windows_sys::core::PWSTR;
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut raw: PWSTR = std::ptr::null_mut();
    if ConvertSidToStringSidW(sid, &mut raw) == 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *raw.add(len) != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(std::slice::from_raw_parts(raw, len));
    LocalFree(raw as HLOCAL);
    Some(text)
}

#[cfg(not(any(unix, windows)))]
impl WritableProbe for SystemProbe {
    fn user_writable(&self, _path: &Path) -> bool {
        // Unknown platform: cannot verify ownership/permissions => refuse.
        true
    }
}
