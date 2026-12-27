//! Windows backend: a per-user logon Run value under `HKCU`.
//!
//! Only `HKCU` is touched — never `HKLM`, no service, no scheduled task —
//! so registration never needs elevation and never affects other users.
//! The registry access is implemented with direct `advapi32` FFI because
//! the manifest's `windows-sys` dependency set does not enable the
//! Registry feature, and no new dependencies may be added here.
//!
//! The stored value is a REG_SZ command line in standard Windows
//! command-line quoting: every argument is wrapped in `"..."`. Windows
//! paths cannot contain `"` and the upstream override is validated in
//! [`super`] to exclude quoting characters, so this quoting is lossless.

use std::ffi::c_void;
use std::path::Path;

use anyhow::{bail, Result};

use super::Platform;

const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const KEY_READ: u32 = 0x0002_0019; // KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY | STANDARD_RIGHTS_READ
const KEY_WRITE: u32 = 0x0002_0006; // KEY_SET_VALUE | STANDARD_RIGHTS_WRITE
const REG_SZ: u32 = 1;

type Hkey = *mut c_void;
type PcWstr = *const u16;
const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as i32 as isize as Hkey;

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        key: Hkey,
        sub_key: PcWstr,
        reserved: u32,
        class: PcWstr,
        options: u32,
        desired: u32,
        security_attributes: *mut c_void,
        result: *mut Hkey,
        disposition: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        key: Hkey,
        sub_key: PcWstr,
        options: u32,
        desired: u32,
        result: *mut Hkey,
    ) -> i32;
    fn RegQueryValueExW(
        key: Hkey,
        value_name: PcWstr,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        key: Hkey,
        value_name: PcWstr,
        reserved: u32,
        kind: u32,
        data: *const u8,
        data_len: u32,
    ) -> i32;
    fn RegDeleteValueW(key: Hkey, value_name: PcWstr) -> i32;
    fn RegCloseKey(key: Hkey) -> i32;
}

/// UTF-16 with a terminating NUL, as every `Reg*W` call expects.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(op: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{op} failed (os error {})",
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    )
}

/// One argument in Windows command-line quoting. `"` cannot appear in a
/// Windows path, and validated overrides exclude it too, so plain
/// wrapping is sufficient and lossless.
fn quote_arg(arg: &str) -> String {
    format!("\"{arg}\"")
}

/// The REG_SZ payload for the given argv: the quoted command line.
fn command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `Some(text)` when the value exists and is REG_SZ, `None` when absent.
fn read_value(value_name: &str) -> Result<Option<String>> {
    let name = wide(value_name);
    let mut key: Hkey = std::ptr::null_mut();
    // SAFETY: key out-pointer is valid; the path string is NUL-terminated UTF-16.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(RUN_KEY_PATH).as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(last_error("opening HKCU Run"));
    }
    let result = (|| {
        let mut kind: u32 = 0;
        let mut len: u32 = 0;
        // SAFETY: size query with a null data pointer is the documented pattern.
        let status = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(last_error("sizing the Run value"));
        }
        if kind != REG_SZ {
            return Ok(None);
        }
        let mut buffer = vec![0u8; len as usize];
        // SAFETY: buffer is sized to the reported byte length.
        let status = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                &mut len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(last_error("reading the Run value"));
        }
        buffer.truncate(len as usize);
        let units: Vec<u16> = buffer
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let text = String::from_utf16_lossy(&units);
        Ok(Some(text.trim_end_matches('\0').to_owned()))
    })();
    // SAFETY: key is a handle opened above.
    let close = unsafe { RegCloseKey(key) };
    if close != ERROR_SUCCESS {
        bail!("closing HKCU Run failed (os error {})", close);
    }
    result
}

pub(super) struct HkcuRun;

impl Platform for HkcuRun {
    fn stored_argv(&self, canonical_config: &Path) -> Result<Option<Vec<String>>> {
        let value_name = super::entry_id(canonical_config);
        let Some(stored) = read_value(&value_name)? else {
            return Ok(None);
        };
        // The quoting is lossless for validated argv (no `"` in Windows
        // paths or overrides), so the payload splits on the quoted gaps.
        let args: Option<Vec<String>> = stored
            .split('"')
            .enumerate()
            .filter(|(i, part)| i % 2 == 1 && !part.is_empty())
            .map(|(_, part)| Some(part.to_owned()))
            .collect();
        Ok(args)
    }

    fn install(&self, canonical_config: &Path, argv: &[String]) -> Result<()> {
        let value_name = super::entry_id(canonical_config);
        let line = command_line(argv);
        let encoded = wide(&line);
        // SAFETY: casting the UTF-16 buffer to bytes for the byte-count API;
        // the pointer stays valid for the slice's lifetime.
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(encoded.as_ptr().cast::<u8>(), encoded.len() * 2) };
        let mut key: Hkey = std::ptr::null_mut();
        // SAFETY: key out-pointer is valid; sub-key string is NUL-terminated.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY_PATH).as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null_mut(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(last_error("opening HKCU Run for writing"));
        }
        // SAFETY: key handle and NUL-terminated value name are valid; the
        // byte slice is sized to the encoded buffer.
        let status = unsafe {
            RegSetValueExW(
                key,
                wide(&value_name).as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        // SAFETY: key handle opened above.
        let close = unsafe { RegCloseKey(key) };
        if status != ERROR_SUCCESS {
            return Err(last_error("writing the Run value"));
        }
        if close != ERROR_SUCCESS {
            bail!("closing HKCU Run failed (os error {})", close);
        }
        Ok(())
    }

    fn remove(&self, canonical_config: &Path) -> Result<()> {
        let value_name = super::entry_id(canonical_config);
        let mut key: Hkey = std::ptr::null_mut();
        // SAFETY: key out-pointer is valid; sub-key string is NUL-terminated.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY_PATH).as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null_mut(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(last_error("opening HKCU Run for writing"));
        }
        // SAFETY: key handle and NUL-terminated value name are valid.
        let status = unsafe { RegDeleteValueW(key, wide(&value_name).as_ptr()) };
        // SAFETY: key handle opened above.
        let close = unsafe { RegCloseKey(key) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(last_error("deleting the Run value"));
        }
        if close != ERROR_SUCCESS {
            bail!("closing HKCU Run failed (os error {})", close);
        }
        Ok(())
    }
}
