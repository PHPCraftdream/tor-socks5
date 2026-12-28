# Android cross-compilation (NDK + cargo-ndk)

> This page covers the `socks5-proxy` **program**. An app embeds the engine as the JNI
> library `libtorsocks5.so` instead:
>
> ```powershell
> cargo ndk -t arm64-v8a build -p android-ffi --release
> ```
>
> The library lands in `<target dir>/aarch64-linux-android/release/`. Its contract is in
> [embedding.md](embedding.md).

## Status

All 4 ABIs build in release mode on Windows host (branch `android-ffi`).

| ABI | Rust triple | cargo-ndk -t value | Status |
|-----|-------------|-------------------|--------|
| aarch64-linux-android | aarch64-linux-android | arm64-v8a | verified built & ELF-checked |
| armv7-linux-androideabi | armv7-linux-androideabi | armeabi-v7a | verified built & ELF-checked |
| x86_64-linux-android | x86_64-linux-android | x86_64 | verified built & ELF-checked |
| i686-linux-android | i686-linux-android | x86 | verified built & ELF-checked |

ELF check (`file`) for each binary confirms the expected architecture, PIE,
dynamic linking against `/system/bin/linker(64)`, `for Android 21`, and
`built by NDK r27c (12479018)`.

## Toolchain

- NDK r27c (27.2.12479018, latest 27.x LTS)
- cargo-ndk 4.1.2
- Rust 1.97.0 (tested environment; workspace MSRV is 1.92)
- SDK: machine-specific; the Android SDK root is provided via the `ANDROID_HOME` / `ANDROID_NDK_HOME` environment variables
- Min API level: 21 (cargo-ndk default)

## Working command

```powershell
# The SDK root is machine-specific: point ANDROID_HOME at the local SDK
# installation and derive the NDK home from it (NDK r27c: ndk\27.2.12479018).
$env:ANDROID_HOME = '<local Android SDK root>'
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\27.2.12479018"
cargo ndk -t arm64-v8a build -p socks5-proxy --release
```

The wrapper script `scripts/build-android.ps1` automates building all four ABIs (or a selected ABI).

## Why no .cargo/config.toml

cargo-ndk injects `CARGO_TARGET_<TRIPLE>_LINKER` plus `CC`/`AR`/`CXX` environment variables pointing at the NDK clang wrappers per invocation. This also covers `cc`-based build scripts (ring, libsqlite3-sys bundled sqlite, zstd-sys). A static config would hardcode machine-specific absolute NDK paths and is unnecessary.

## Pitfall

`cargo ndk -o <dir>` is intended for cdylib crates (jniLibs). With the socks5-proxy *binary* crate the build succeeds but cargo-ndk then fails with "No usable artifacts produced by cargo". Omit `-o` for this crate.

## Risk items verified by real build

These items were the focus of this task, confirmed by compiling all 4 ABIs and ELF-checking each `socks5-proxy` binary (e.g. aarch64: "ELF 64-bit LSB pie executable, ARM aarch64, ... for Android 21, built by NDK r27c"):

- ring 0.17.14 (pregenerated asm + NDK clang) — OK
- libsqlite3-sys/rusqlite bundled sqlite3.c via cc — OK
- zstd-sys via cc — OK
- angelize (alias for the external package) 0.5 + service-manager 0.11 compile under cfg(unix) — OK (Android is cfg(unix); runtime behaviour untested)
- vendored crates: tor-dirclient, tor-dirmgr, tor-chanmgr, tor-guardmgr, arti-client, saturating-time — OK
- ptrs-gesher: lyrebird/obfs4/webtunnel 0.6.x — OK

## Artifacts note

Builds land in the shared target directory configured globally on the build machine (`CARGO_TARGET_DIR` in the global cargo config, outside the repo; per-triple binaries under `<triple>\release\socks5-proxy`), not `target\` in the repo.

## Runtime testing

None done — compile/link validation only (per task scope).
