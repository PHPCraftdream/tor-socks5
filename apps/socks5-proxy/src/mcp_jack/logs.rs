//! Read only the current `host::logging::make_writer` file sink and its
//! `.1`–`.6` rotated archives (rename-only rotation; missing slots are
//! skipped). The bridge and candidate .log files are persistence databases,
//! not tracing output. Each call pages a fresh snapshot, newest physical
//! record first.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use regex::RegexBuilder;
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::config::{LogConfig, LogOutput};

const WINDOW: usize = 1024 * 1024;
const MAX_LINES: usize = 8192;
const MAX_LINE: usize = 16 * 1024;
const MAX_LIMIT: usize = 100;
const DEFAULT_LIMIT: usize = 25;
const MAX_PATTERN: usize = 256;
const LEVELS: [&str; 5] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"];
const UNAVAILABLE: &str = "Current log file unavailable";
const INVALID: &str = "Invalid log arguments";

mod redact;

// credentials sets a 1 MiB response limit. Reserve room for the RPC/tool
// envelope, page metadata and request id outside both copies of the entries.
const PAGE_BYTES: usize = 896 * 1024;

pub(super) fn schema(tail: bool) -> Value {
    let mut schema = json!({
        "type":"object", "additionalProperties":false,
        "description":"Newest first across the active file and its .1-.6 rotated archives (missing slots skipped). Each call reads a fresh aggregate window of at most 1 MiB / 8192 complete lines in total, shared across all files. Repeat filters with next_offset; appends and rotations may shift offsets.",
        "properties":{
            "offset":{"type":"integer", "minimum":0, "maximum":MAX_LINES, "default":0},
            "limit":{"type":"integer", "minimum":1, "maximum":MAX_LIMIT, "default":DEFAULT_LIMIT},
            "level":{"type":"string", "description":"Exact severity: trace, debug, info, warn or error (case insensitive)"},
            "since":{"type":"string", "format":"date-time", "description":"Inclusive RFC3339 lower bound"},
            "until":{"type":"string", "format":"date-time", "description":"Inclusive RFC3339 upper bound"}
        }
    });
    if !tail {
        let pattern = json!({"type":"string", "minLength":1, "maxLength":MAX_PATTERN,
            "description":"Case-insensitive match on redacted tracing lines; max 256 UTF-8 bytes"});
        schema["properties"]["text"] = pattern.clone();
        schema["properties"]["regex"] = pattern;
        schema["oneOf"] = json!([{"required":["text"]}, {"required":["regex"]}]);
    }
    schema
}

struct Filter {
    level: Option<&'static str>,
    since: Option<OffsetDateTime>,
    until: Option<OffsetDateTime>,
    limit: usize,
    offset: usize,
    pattern: Option<regex::Regex>,
}

fn timestamp(value: &str) -> Result<OffsetDateTime, &'static str> {
    if value.len() > 40 {
        return Err(INVALID);
    }
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| "Invalid RFC3339 timestamp")
}

fn filter(args: &Value, tail: bool) -> Result<Filter, &'static str> {
    let mut filter = Filter {
        level: None,
        since: None,
        until: None,
        limit: DEFAULT_LIMIT,
        offset: 0,
        pattern: None,
    };
    let mut pattern = None;
    for (key, value) in args.as_object().ok_or(INVALID)? {
        let string = || value.as_str().ok_or(INVALID);
        let number = || {
            value
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(INVALID)
        };
        match key.as_str() {
            "level" => {
                let level = string()?;
                filter.level = Some(
                    LEVELS
                        .into_iter()
                        .find(|l| l.eq_ignore_ascii_case(level))
                        .ok_or(INVALID)?,
                );
            }
            "since" => filter.since = Some(timestamp(string()?)?),
            "until" => filter.until = Some(timestamp(string()?)?),
            "offset" => filter.offset = number()?,
            "limit" => filter.limit = number()?,
            "text" | "regex" if !tail && pattern.is_none() => {
                let input = string()?;
                if input.is_empty() || input.len() > MAX_PATTERN {
                    return Err(INVALID);
                }
                pattern = Some(if key == "text" {
                    regex::escape(input)
                } else {
                    input.to_owned()
                });
            }
            _ => return Err(INVALID),
        }
    }
    if !(1..=MAX_LIMIT).contains(&filter.limit)
        || filter.offset > MAX_LINES
        || matches!((filter.since, filter.until), (Some(a), Some(b)) if a > b)
    {
        return Err(INVALID);
    }
    if let Some(pattern) = pattern {
        let regex = RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .nest_limit(32)
            .build()
            .map_err(|_| "Invalid or too complex log pattern")?;
        filter.pattern = Some(regex);
    } else if !tail {
        return Err("Specify either text or regex");
    }
    Ok(filter)
}

struct Event<'a> {
    time: OffsetDateTime,
    level: &'static str,
    payload: &'a str,
}

fn project(line: &[u8]) -> Option<Event<'_>> {
    // Default tracing_subscriber::fmt, plain file output, e.g.
    // 2026-01-02T03:04:05.123456Z  INFO target::module: message field=value
    let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let (stamp, rest) = line.split_once(' ')?;
    if !stamp.ends_with('Z') {
        return None;
    }
    // Only emit canonical UTC timestamps, never an input string.
    let time = timestamp(stamp).ok()?;
    let (severity, rest) = rest.trim_start_matches(' ').split_once(' ')?;
    let level = LEVELS.into_iter().find(|&l| l == severity)?;
    // Keep span context, target, message and structured fields together:
    // even a span can contain a credential or a literal `: `.
    Some(Event {
        time,
        level,
        payload: rest,
    })
}

const SLOTS: u32 = 6;
const SCAN_PASSES: usize = 3;

struct Window {
    data: Vec<u8>,
    clipped: bool,
    partial: bool,
}

fn archive(log: &LogConfig, n: u32) -> PathBuf {
    let mut path = OsString::from(log.file.as_str());
    path.push(format!(".{n}"));
    PathBuf::from(path)
}

fn handle(path: &Path) -> Result<Option<(File, u64)>, &'static str> {
    // Mirror rotation's trusted-directory precheck: a known symlink or
    // special file is refused outright, only a missing slot is skipped.
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(UNAVAILABLE),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(UNAVAILABLE),
    }
    // The slot may be unlinked between the precheck and the open.
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(UNAVAILABLE),
    };
    let meta = file.metadata().map_err(|_| UNAVAILABLE)?;
    if !meta.is_file() {
        return Err(UNAVAILABLE);
    }
    Ok(Some((file, meta.len())))
}

// A plain function pointer, not a closure: production always passes
// `handle`; tests inject a deterministic rotation between slot opens.
type Opener = fn(&Path) -> Result<Option<(File, u64)>, &'static str>;

fn windows(log: &LogConfig, open: Opener) -> Result<Vec<Window>, &'static str> {
    if log.output != LogOutput::File || log.file.trim().is_empty() {
        return Err("File logging is not configured");
    }
    // Oldest slot first, active last: renames only move entries to higher
    // slot numbers, so this order never opens the same content twice. The
    // active file is looked up lazily in sequence, only after every rotated
    // slot has been opened, so an interleaved rotation is observed exactly
    // once at its position in the chain.
    // A first rotation can rename the only file between two lookups, so an
    // empty pass is repeated before the log counts as unavailable.
    let mut slots = Vec::new();
    for _ in 0..SCAN_PASSES {
        slots.clear();
        for n in (0..=SLOTS).rev() {
            let path = if n == 0 {
                PathBuf::from(log.file.as_str())
            } else {
                archive(log, n)
            };
            slots.push(open(&path)?);
        }
        if slots.iter().any(Option::is_some) {
            break;
        }
    }
    if slots.iter().all(Option::is_none) {
        return Err(UNAVAILABLE);
    }
    // One lookbehind byte distinguishes a clipped record from an exact
    // boundary; read_exact freezes the end even if the writer keeps
    // appending. The 1 MiB bound is aggregate: a shared budget shrinks
    // newest to oldest, never concatenating bytes across files.
    let mut handles = Vec::new();
    let mut remaining = WINDOW;
    for (mut file, len) in slots.into_iter().rev().flatten() {
        if len == 0 {
            continue;
        }
        if remaining == 0 {
            // Budget exhausted: flag truncation without reading bytes.
            handles.push(Window {
                data: Vec::new(),
                clipped: true,
                partial: false,
            });
            break;
        }
        let size = usize::try_from(len)
            .unwrap_or(usize::MAX)
            .min(remaining + 1);
        // The lookbehind byte may be swallowed by a newer file's window, so
        // `clipped` derives from the budget, not the file's own length.
        let clipped = size > remaining;
        file.seek(SeekFrom::Start(len - size as u64))
            .map_err(|_| UNAVAILABLE)?;
        let mut data = vec![0; size];
        file.read_exact(&mut data).map_err(|_| UNAVAILABLE)?;
        remaining -= size.min(remaining);
        let partial = data
            .rsplit(|&b| b == b'\n')
            .next()
            .is_some_and(|last| !last.is_empty());
        handles.push(Window {
            data,
            clipped,
            partial,
        });
    }
    Ok(handles)
}

// Each file contributes only its complete lines: the trailing segment may be
// a record the writer has not finished, and at the lookbehind boundary the
// leading segment may be clipped.
fn segments(window: &Window) -> impl Iterator<Item = &[u8]> + '_ {
    let mut lines = window.data.rsplit(|&b| b == b'\n');
    // Always drop the trailing segment: it is empty when the file is
    // newline-terminated, and an unfinished record when it is not.
    lines.next();
    if window.clipped {
        lines.next_back();
    }
    lines
}

pub(super) fn query(log: &LogConfig, args: Value, tail: bool) -> Result<Value, &'static str> {
    query_with(log, args, tail, handle)
}

fn query_with(
    log: &LogConfig,
    args: Value,
    tail: bool,
    open: Opener,
) -> Result<Value, &'static str> {
    let filter = filter(&args, tail)?;
    let windows = windows(log, open)?;
    let mut truncated = windows
        .iter()
        .any(|window| window.clipped || window.partial);
    let lines = windows.iter().flat_map(segments);
    let mut entries = Vec::with_capacity(filter.limit);
    let mut matched = 0;
    let mut remaining = PAGE_BYTES;
    for (index, line) in lines.enumerate() {
        if index == MAX_LINES {
            truncated = true;
            break;
        }
        if line.len() > MAX_LINE {
            truncated = true;
            continue;
        }
        // Once a lookahead confirms a next page, only physical bounds
        // still matter for the truncation flag.
        if matched > filter.offset + filter.limit {
            continue;
        }
        let Some(event) = project(line) else { continue };
        if filter.level.is_some_and(|level| level != event.level)
            || filter.since.is_some_and(|since| event.time < since)
            || filter.until.is_some_and(|until| event.time > until)
        {
            continue;
        }
        let message = redact::line(event.payload);
        if filter
            .pattern
            .as_ref()
            .is_some_and(|re| !re.is_match(&message))
        {
            continue;
        }
        matched += 1;
        if matched > filter.offset && entries.len() < filter.limit {
            let entry = json!({
                "timestamp":event.time.format(&Rfc3339).map_err(|_| UNAVAILABLE)?,
                "level":event.level, "message":message
            });
            // tools also embeds the serialized JSON as a JSON string. Charge
            // both representations and both commas, not just message bytes.
            let raw = entry.to_string();
            let cost = raw.len() + Value::String(raw).to_string().len() + 2;
            if cost > remaining {
                // Never return a stationary cursor, even if limits change.
                if entries.is_empty() {
                    return Err("Log entry exceeds response budget");
                }
                truncated = true;
                break;
            }
            remaining -= cost;
            entries.push(entry);
        }
    }
    let end = filter.offset + entries.len();
    Ok(
        json!({"entries":entries, "next_offset":(end < matched).then_some(end), "truncated":truncated}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTEN: &str = "2026-03-04T10:11:12.123456Z  INFO tor_socks5_server::server::binding: SOCKS5 proxy is listening listen_addr=127.0.0.1:1080\n";
    const PROBE: &str = "2026-03-04T10:11:13.000001Z  INFO tor_socks5_runtime::tor_setup: startup bridge probe attempt attempt=1\n";
    const WARN: &str = "2026-03-04T10:11:14.123456Z  WARN tor_socks5_runtime::tor_setup: could not update bridge health store error=hidden-value\r\n";
    const FRESH: &str =
        "2026-03-04T10:11:15Z  INFO tor_socks5_runtime::rotation: fresh active file\n";

    fn fixture(data: impl AsRef<[u8]>) -> (tempfile::TempDir, LogConfig) {
        let dir = tempfile::tempdir().unwrap();
        let log = LogConfig {
            output: LogOutput::File,
            file: dir.path().join("current.log").to_str().unwrap().to_owned(),
            ..Default::default()
        };
        fs::write(&log.file, data).unwrap();
        (dir, log)
    }

    fn slot(log: &LogConfig, n: u32, data: impl AsRef<[u8]>) {
        fs::write(format!("{}.{}", log.file, n), data).unwrap();
    }

    #[test]
    fn archive_chain_spans_gaps_and_stops_at_slot_six() {
        let (_dir, log) = fixture(LISTEN);
        slot(
            &log,
            7,
            "2026-03-04T10:10:00Z  INFO slot::seven: out of reach\n",
        );
        slot(&log, 6, WARN);
        slot(&log, 1, PROBE);
        let page = query(&log, json!({}), true).unwrap();
        let messages: Vec<&str> = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert_eq!(
            messages,
            [
                LISTEN.trim_end().split_once("INFO ").unwrap().1,
                PROBE.trim_end().split_once("INFO ").unwrap().1,
                WARN.trim_end().split_once("WARN ").unwrap().1,
            ]
        );
        assert!(!page.to_string().contains("slot::seven"));
        // A missing active file only removes its records, not the query.
        fs::remove_file(&log.file).unwrap();
        let page = query(&log, json!({}), true).unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn pagination_and_redaction_cross_the_rotation_boundary() {
        let (_dir, log) = fixture(LISTEN);
        slot(
            &log,
            1,
            "2026-03-04T10:11:13Z  INFO tor_socks5_runtime::tor_setup: Cookie: sid=needle status=200\n",
        );
        let first = query(&log, json!({"limit":1}), true).unwrap();
        assert_eq!(
            first["entries"][0]["message"],
            LISTEN.trim_end().split_once("INFO ").unwrap().1
        );
        assert_eq!(first["next_offset"], 1);
        let second = query(&log, json!({"limit":1, "offset":1}), true).unwrap();
        assert_eq!(
            second["entries"][0]["message"],
            "tor_socks5_runtime::tor_setup: Cookie: [redacted] status=200"
        );
        assert_eq!(second["next_offset"], Value::Null);
        // Search across the boundary is positive for the redacted text and
        // negative for the secret itself.
        let found = query(&log, json!({"text":"Cookie"}), false).unwrap();
        assert_eq!(
            found["entries"][0]["message"],
            "tor_socks5_runtime::tor_setup: Cookie: [redacted] status=200"
        );
        assert_eq!(found["next_offset"], Value::Null);
        let secret = query(&log, json!({"regex":"needle"}), false).unwrap();
        assert!(secret["entries"].as_array().unwrap().is_empty());
        assert_eq!(secret["next_offset"], Value::Null);
    }

    #[test]
    fn byte_window_is_aggregate_across_files() {
        let listen_msg = LISTEN.trim_end().split_once("INFO ").unwrap().1;
        // Each file alone is below the byte bound; together they exceed it.
        let pad = WINDOW - 100 - LISTEN.len() - 1;
        let (_dir, log) = fixture([&"x".repeat(pad), "\n", LISTEN].concat());
        let old = "2026-03-04T10:10:00Z  INFO slot::one: old beyond window\n";
        let survivor = "2026-03-04T10:11:13Z  INFO slot::one: survivor\n";
        let fill = (WINDOW - 50) - old.len() - 1 - survivor.len() - 1;
        slot(&log, 1, [old, &"x".repeat(fill), "\n", survivor].concat());
        let page = query(&log, json!({}), true).unwrap();
        assert_eq!(page["truncated"], true);
        let messages: Vec<&str> = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        // The archive contributes only its newest complete line: the valid
        // older line falls outside the shared window remainder.
        assert_eq!(messages, [listen_msg, "slot::one: survivor"]);
        assert!(!page.to_string().contains("old beyond window"));
    }

    #[test]
    fn rotation_between_slot_opens_is_ordered_and_deduplicated() {
        let (_dir, log) = fixture(LISTEN);
        let listen_msg = LISTEN.trim_end().split_once("INFO ").unwrap().1;
        let fresh_msg = FRESH.trim_end().split_once("INFO ").unwrap().1;
        let page = query_with(&log, json!({}), true, rotating_opener).unwrap();
        let messages: Vec<&str> = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        // Newest active first, original active content exactly once, no
        // duplicate from the rename, all without any sleep.
        assert_eq!(messages, [fresh_msg, listen_msg]);
        assert_eq!(page["truncated"], false);
    }

    // The whole first pass observes nothing, as during a first rotation.
    fn vanishing_opener(path: &Path) -> Result<Option<(File, u64)>, &'static str> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        if CALLS.fetch_add(1, Ordering::Relaxed) <= SLOTS as usize {
            return Ok(None);
        }
        handle(path)
    }

    #[test]
    fn an_empty_first_pass_is_retried() {
        let (_dir, log) = fixture(LISTEN);
        let page = query_with(&log, json!({}), true, vanishing_opener).unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn partial_last_record_in_archive_is_dropped_and_flags_truncation() {
        // .1 ends with a complete PROBE plus an unterminated record; only
        // the complete lines surface and the partial flags truncation.
        let (_dir, log) = fixture(WARN);
        slot(&log, 1, [PROBE, LISTEN.trim_end()].concat());
        let page = query(&log, json!({}), true).unwrap();
        assert_eq!(page["truncated"], true);
        let messages: Vec<&str> = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert_eq!(
            messages,
            [
                WARN.trim_end().split_once("WARN ").unwrap().1,
                PROBE.trim_end().split_once("INFO ").unwrap().1,
            ]
        );
    }

    #[test]
    fn line_cap_masks_deep_archive_markers_but_recovers() {
        let marker = "2026-03-04T10:11:13Z  INFO slot::one: marker\n";
        let (_dir, log) = fixture("\n".repeat(MAX_LINES));
        slot(&log, 1, marker);
        let page = query(&log, json!({}), true).unwrap();
        // The line cap is hit on the blank active lines alone: no match,
        // line-cap truncation only, archive never scanned.
        assert!(page["entries"].as_array().unwrap().is_empty());
        assert_eq!(page["next_offset"], Value::Null);
        assert_eq!(page["truncated"], true);
        assert!(!page.to_string().contains("marker"));
        // One line of headroom recovers the archive.
        fs::write(&log.file, "\n".repeat(MAX_LINES - 1)).unwrap();
        let page = query(&log, json!({}), true).unwrap();
        assert_eq!(page["truncated"], false);
        let messages: Vec<&str> = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert_eq!(messages, ["slot::one: marker"]);
    }

    fn rotating_opener(path: &Path) -> Result<Option<(File, u64)>, &'static str> {
        // Deterministic rename-only rotation, triggered while .1 is opened
        // but before the active slot is reached: the original active becomes
        // .1 and a real temp file is renamed into the fresh active path.
        if path.to_str().is_some_and(|p| p.ends_with(".log.1")) {
            let active = PathBuf::from(path.to_str().unwrap().strip_suffix(".1").unwrap());
            fs::rename(&active, path).map_err(|_| UNAVAILABLE)?;
            let temp = active.with_extension("fresh");
            fs::write(&temp, FRESH).map_err(|_| UNAVAILABLE)?;
            fs::rename(&temp, &active).map_err(|_| UNAVAILABLE)?;
        }
        handle(path)
    }

    #[test]
    fn non_regular_slots_are_hard_refused() {
        let (_dir, log) = fixture(LISTEN);
        slot(&log, 1, PROBE);
        fs::create_dir(format!("{}.2", log.file)).unwrap();
        assert_eq!(query(&log, json!({}), true), Err(UNAVAILABLE));
        fs::remove_dir(format!("{}.2", log.file)).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&log.file, format!("{}.2", log.file)).unwrap();
            assert_eq!(query(&log, json!({}), true), Err(UNAVAILABLE));
        }
    }

    #[test]
    fn text_and_regex_page_filtered_events_newest_first() {
        let (_dir, log) = fixture([PROBE, LISTEN, WARN].concat());
        let first = query(&log, json!({"text":"BRIDGE", "limit":1}), false).unwrap();
        assert_eq!(
            first,
            json!({
                "entries":[{"timestamp":"2026-03-04T10:11:14.123456Z", "level":"WARN",
                            "message":WARN.trim_end().split_once("WARN ").unwrap().1}],
                "next_offset":1, "truncated":false
            })
        );
        let second = query(
            &log,
            json!({"text":"bridge", "limit":1, "offset":first["next_offset"]}),
            false,
        )
        .unwrap();
        assert_eq!(
            second["entries"][0]["message"],
            PROBE.trim_end().split_once("INFO ").unwrap().1
        );
        assert_eq!(second["next_offset"], Value::Null);
        let pattern = ": (startup|socks5).*";
        let result = query(&log, json!({"regex":pattern}), false).unwrap();
        assert_eq!(result["entries"].as_array().unwrap().len(), 2);
        assert_eq!(
            result["entries"][0]["message"],
            LISTEN.trim_end().split_once("INFO ").unwrap().1
        );
        assert_eq!(
            query(&log, json!({"text":pattern}), false).unwrap()["entries"],
            json!([])
        );
    }

    #[test]
    fn inclusive_instants_and_exact_level_before_paging() {
        let (_dir, log) = fixture([LISTEN, PROBE, WARN].concat());
        let page = query(
            &log,
            json!({
                "since":"2026-03-04T11:11:12.123456+01:00",
                "until":"2026-03-04T10:11:14.123456Z", "level":"info", "offset":1
            }),
            true,
        )
        .unwrap();
        assert_eq!(
            page["entries"],
            json!([{"timestamp":"2026-03-04T10:11:12.123456Z",
            "level":"INFO", "message":LISTEN.trim_end().split_once("INFO ").unwrap().1}])
        );
        let instant = "2026-03-04T10:11:13.000001Z";
        let page = query(&log, json!({"since":instant, "until":instant}), true).unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["timestamp"], instant);
    }

    #[test]
    fn production_span_target_and_fields_are_searchable() {
        let body =
            "bridge_group{group=west}: tor_socks5_server::onion::groups: bridge group stopped";
        let (_dir, log) = fixture(format!("{LISTEN}2026-03-04T10:11:15Z  INFO {body}\n"));
        for term in ["group=west", "::onion::groups", "bridge group stopped"] {
            let page = query(&log, json!({"text":term}), false).unwrap();
            assert_eq!(page["entries"][0]["message"], body);
        }
        let page = query(
            &log,
            json!({"regex":r"listen_addr=127\.0\.0\.1:1080$"}),
            false,
        )
        .unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn targetless_public_fields_survive_search() {
        let body =
            "url=https://example.org/docs hash=ordinary Cookie: sid=needle; lang=needle status=200";
        let (_dir, log) = fixture(format!("2026-03-04T10:11:14Z  INFO {body}\n"));
        let result = query(
            &log,
            json!({"regex":"docs hash=ordinary.*status=200"}),
            false,
        )
        .unwrap();
        assert_eq!(
            result["entries"][0]["message"],
            "url=https://example.org/docs hash=ordinary Cookie: [redacted] status=200"
        );
    }

    #[test]
    fn public_addresses_and_keys_survive_tail_and_search() {
        let body = "listen_addr=[2001:db8:1234::1]:1080 peer=2001:db8:1234::1 public_key=visible";
        let (_dir, log) = fixture(format!("2026-03-04T10:11:14Z  INFO {body}\n"));
        for (args, tail) in [
            (json!({}), true),
            (json!({"text":body}), false),
            (json!({"regex":regex::escape(body)}), false),
        ] {
            let page = query(&log, args, tail).unwrap();
            assert_eq!(page["entries"][0]["message"], body);
        }
    }

    #[test]
    fn secrets_are_removed_before_either_matcher_or_paging() {
        for sample in [
            r#"password="needle with spaces""#,
            r#"password="Bearer a prefix needle""#,
            r#"Bearer "prefix needle""#,
            "Basic 'prefix needle'",
            r#"Authorization: "Basic prefix needle""#,
            r#"debug="{\"password\":\"prefix \\\"inner\\\" needle\",\"token\":\"needle\"}""#,
            "192.0.2.1:1080|user name:pass needle",
            "192.0.2.1:1080|user:abc@needle",
            "192.0.2.1:1080|user:abc'needle",
            r#"192.0.2.1:1080|user:abc"needle"#,
            "192.0.2.1:1080|user:abc status=needle",
            "proxy.example:1080:user:needle",
            "192.0.2.1:1080:user:needle",
            "--upstream-pass needle",
            "--upstream-pass=needle",
            "--upstream-pass 'prefix'needle",
            r#"--upstream-pass="prefix"needle"#,
            "private_key=-----BEGIN PRIVATE KEY----- needle -----END PRIVATE KEY-----",
            "private_key=-----BEGIN PRIVATE KEY----- needle",
            "key: needle",
            "key:: needle",
            r#"{"key":"needle"}"#,
            r#"debug="{\"key\":\"prefix needle\"}""#,
            "http://[::1]:80|needle name:pass word",
            "https://example.org/?api_key=needle&user=public",
            "https://example.org/?key=needle",
            "https://example.org/?access_token=needle&sig=needle",
            "https://example.org/?code=needle",
            "obfs4 192.0.2.1:443 shared-secret=needle",
            "webtunnel password=needle",
            "invite needle",
            "token needle",
            "secret needle",
            "--password needle",
            "--password='prefix needle'",
            "Cookie: sid=one; other=needle status=200",
            r#"{"password_hash":"needle"}"#,
            "hash=$argon2id$v=19$m=123,t=2,p=1$salt$needle",
            "$argon2id$v=19$m=123,t=2,p=1$salt$needle",
            "private_key=needle",
            "signing_seed=needle",
            "access_token=needle",
            "-----BEGIN PRIVATE KEY----- needle -----END PRIVATE KEY-----",
            "Bearer needle",
            "Authorization: Bearer needle",
            "Proxy-Authorization: Basic needle",
            "X-API-Key: needle",
            "Jack-Auth: kid=public, sig=needle",
            "Cookie: sid=needle",
            "invite_code=needle",
            "One-time admin invite (valid for 15 minutes): needle",
            "socks5://needle:needle@127.0.0.1:1080",
            "needle:needle@proxy.example:1080",
            "http://[2001:db8::1]:80|needle:needle",
            "192.0.2.1:1080|needle:needle",
            "socks5://192.0.2.1:1080|needle:needle",
            "credentials=needle:needle",
            "obfs4 192.0.2.1:443 cert=abc+needle/== iat-mode=0",
            "bridge_secret=needle",
            "webtunnel 192.0.2.1:443 url=https://edge.example/needle ver=0.0.3",
            "https://example.org/api?token=needle",
            "secret_url=https://needle.example/path",
        ] {
            let (_dir, log) = fixture(format!(
                "2026-03-04T10:11:14Z  WARN bridge_group{{group=west}}: tor_socks5_runtime::tor_setup: could not update bridge health store error={sample}\n"
            ));
            let page = query(&log, json!({}), true).unwrap();
            let message = page["entries"][0]["message"].as_str().unwrap();
            assert!(message.contains("group=west") && message.contains("health store"));
            assert!(!page.to_string().contains("needle"), "{sample}");
            for args in [json!({"text":"needle"}), json!({"regex":"n[e]{2}dle"})] {
                let result = query(&log, args, false).unwrap();
                assert_eq!(result["entries"], json!([]), "{sample}");
                assert_eq!(result["next_offset"], Value::Null);
            }
        }
    }

    #[test]
    fn escaped_tool_response_fits_and_resumes_at_first_unreturned_match() {
        let data: String = (0..40)
            .map(|n| {
                format!(
                    "2026-03-04T10:11:14Z DEBUG other: id={n} {}\n",
                    "\"\\".repeat(7500)
                )
            })
            .collect();
        let (_dir, log) = fixture(data);
        let page = query(&log, json!({"limit":100}), true).unwrap();
        let count = page["entries"].as_array().unwrap().len();
        assert!((1..40).contains(&count));
        assert_eq!(page["next_offset"], count);
        assert_eq!(page["truncated"], true);
        let wire = json!({"result":{"structuredContent":page,"content":[{"type":"text","text":page.to_string()}]}});
        assert!(wire.to_string().len() < 1 << 20);
        let next = query(&log, json!({"offset":count,"limit":1}), true).unwrap();
        assert!(next["entries"][0]["message"]
            .as_str()
            .unwrap()
            .starts_with(&format!("other: id={} ", 39 - count)));
    }

    #[test]
    fn clipped_overlong_partial_and_invalid_records_are_not_events() {
        let data = [
            LISTEN,
            &"x".repeat(WINDOW),
            "\n",
            PROBE.trim_end(),
            &"x".repeat(MAX_LINE),
            "\n",
            WARN,
            LISTEN.trim_end(),
        ]
        .concat();
        let (_dir, log) = fixture(data);
        let result = query(&log, json!({}), true).unwrap();
        assert_eq!(result["truncated"], true);
        assert_eq!(result["entries"].as_array().unwrap().len(), 1);
        assert_eq!(result["entries"][0]["level"], "WARN");
        fs::write(
            &log.file,
            [LISTEN.as_bytes(), b"\xff\n", &vec![b'\n'; MAX_LINES]].concat(),
        )
        .unwrap();
        let page = query(&log, json!({}), true).unwrap();
        assert_eq!(page["entries"], json!([]));
        assert_eq!(page["truncated"], true);
    }

    #[test]
    fn invalid_requests_and_unavailable_sinks_fail_closed() {
        let (dir, mut log) = fixture(LISTEN);
        for args in [
            json!({}),
            json!({"text":"a", "regex":"b"}),
            json!({"regex":"("}),
            json!({"text":""}),
            json!({"regex":"a".repeat(MAX_PATTERN + 1)}),
        ] {
            assert!(query(&log, args, false).is_err());
        }
        for args in [
            json!({"path":"other"}),
            json!({"level":"all"}),
            json!({"offset":-1}),
            json!({"limit":0}),
            json!({"limit":MAX_LIMIT+1}),
            json!({"since":"yesterday"}),
            json!({"since":"2026-01-02T00:00:00Z", "until":"2026-01-01T00:00:00Z"}),
        ] {
            assert!(query(&log, args, true).is_err());
        }
        log.output = LogOutput::Stderr;
        assert!(query(&log, json!({}), true).is_err());
        log.output = LogOutput::File;
        log.file = dir.path().join("secret-path").to_str().unwrap().to_owned();
        assert_eq!(query(&log, json!({}), true), Err(UNAVAILABLE));
    }
}
