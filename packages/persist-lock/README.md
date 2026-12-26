# persist-lock

Cross-process file-lock plumbing for crash-safe whole-file persistence: transaction locks on a target's sibling `.lock` file, temp-file save guards whose ownership is proven by an advisory lock, reader-side stale-temp cleanup, and parent-directory fsync.

It exists for applications where a long-lived angel and short-lived CLI tools save to the same state files and a torn or lost save is unacceptable. The core rule: **pids never infer liveness** — an embedded pid belongs to a live process just as often as to a dead one. Instead, every writer holds an advisory exclusive lock on its own temp file for the whole create→rename span; the kernel releases the lock when the holder dies, so a cleanup sweep deletes a temp file if and only if it can acquire that lock.

## Usage

The atomic save pattern the crate is built around:

```rust
use anyhow::Result;
use persist_lock::{PathLock, TempFileGuard};

fn save_state(target: &std::path::Path) -> Result<()> {
    // 1. Transaction lock: overlapping writers queue instead of
    //    publishing over each other's snapshot. `PathLock::acquire`
    //    waits up to 15s by default; CLI-side saves use
    //    `PathLock::acquire_bounded(target, CLI_LOCK_WAIT)` (60s), so
    //    every bounded caller fails with a clear busy error instead of
    //    hanging behind a stuck holder.
    let tx = PathLock::acquire(target)?;

    // 2. Stage the new content in a lock-owned temp file.
    let mut guard = TempFileGuard::create(target, 0)?;
    guard.write_all(b"{\"ok\": true}\n")?;

    // 3. Publish: fsync + atomic temp-to-target rename. Readers
    //    see the old or the new file, never a torn one.
    guard.finish()?;
    drop(tx);
    Ok(())
}
```

On the read side, `cleanup_temp_files` sweeps temps left behind by provably dead writers, and `temp_file_name`/`parse_temp_name` form an exact builder/recogniser pair so writers and readers cannot drift apart.

## Privacy and bounds

On Unix every file the crate creates — temp files, their companion `.lock` files, the permanent `<target>.templock` and the sibling transaction locks — is owner-only (`0600`). Stale temp files are unlinked and recreated owner-only rather than reused, so a stale temp never publishes a new save under a dead writer's broad permissions; permanent files that are reused (companion `.lock` files, the `<target>.templock`) are tightened to owner-only on the open handle. On Windows, directory ACLs govern access as usual.

Lock waits:

- `PathLock::acquire` — the default transaction lock wait is **15 s**; the temporary
  (temp-file naming) lock uses the same 15 s bound.
- CLI-side store transactions and the production bridge writer wait **60 s**
  (`CLI_LOCK_WAIT`); the candidate-pool transactions wait **120 s** (`POOL_LOCK_WAIT`);
  the DNS statistics store waits **2 s**.
- First-time auth provisioning takes the registry transaction lock with
  `PathLock::acquire_unbounded`, which waits **without any bound** on purpose: an init
  login must not lose its transaction to a busy sibling process.

Every bounded wait that expires fails with a `io::ErrorKind::WouldBlock` "busy" error
(downcastable to `io::Error`), while real lock errors (e.g. locks unsupported on a
filesystem) surface with their own error kind — busy and broken are distinguishable.

## Publication reports

After the temp-to-target rename succeeds the save **is** in place. `guard.finish()` therefore never fails on a post-rename parent-directory `fsync` problem; callers that care use `finish_reported()` / `rename_into_target_reported()`, which return a `PublishReport` with a `durability_warning` (`Some` on filesystems that refuse directory fsyncs — log it, do not retry the save).

## Editing a Ktav file in place

`render_update(old, &state, header)` builds the text for a save of a Ktav file: with the old text it edits only the values that differ from `state` (a changed value is replaced, a new key appended, a removed key or array element cut out, using `ktav` point editing), so comments and layout survive. A single new key becomes one append. A run of removals is not always one edit: when the
affected part carries no comments it may be replaced as a whole (including the whole
array), while removals touching commented elements are cut one element at a time; where a lossless edit does not exist it replaces that part as a whole, and as a last resort it renders the file from scratch; the returned text always parses to exactly `state`.

## Example

`cargo run --example atomic_save` walks the full pattern against a scratch file: lock acquisition, temp-name round-trip, guarded save, cleanup sweep.
