//! Read only the current `host::logging::make_writer` file sink. The bridge
//! and candidate .log files are persistence databases, not tracing output.
//! Each call pages a fresh snapshot, newest physical record first.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};

use regex::RegexBuilder;
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::config::{Config, LogOutput};

const WINDOW: usize = 1024 * 1024;
const MAX_LINES: usize = 8192;
const MAX_LINE: usize = 16 * 1024;
const MAX_LIMIT: usize = 100;
const DEFAULT_LIMIT: usize = 25;
const MAX_PATTERN: usize = 256;
const LEVELS: [&str; 5] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"];
const UNAVAILABLE: &str = "Current log file unavailable";
const INVALID: &str = "Invalid log arguments";

// Only these literals can become searchable messages. Match at the message
// boundary, never within a formatted field, error chain, target or span.
const EVENTS: &[&str] = &[
    "SOCKS5 proxy is listening",
    "SOCKS5 listener binding summary",
    "skipping SOCKS5 listen address",
    "SOCKS5 proxy listener recovered",
    "SOCKS5 will require USER/PASS authentication",
    "no users file — SOCKS5 will accept anonymous clients",
    "no users configured — SOCKS5 will accept anonymous clients",
    "egress via upstream SOCKS5 proxy — Tor is disabled",
    "forwarding through upstream SOCKS5",
    "tor connection established",
    "connection finished with error",
    "conn-health summary armed",
    "conn-health summary disabled",
    "startup bridge probe attempt",
    "no bridge responded; retrying startup probe",
    "probing active bridge pool for reachability",
    "no reachable WebTunnel bridges; probing obfs4 fallback",
    "bootstrapping Tor to fetch fresh bridges",
    "bridge health store updated",
    "could not update bridge health store",
    "could not prune dead bridges from config",
    "bridge health store published on shutdown",
    "maintenance: preferred bridge health",
    "rechecking active bridges after a Tor failure",
    "bridge warm-pool disabled",
    "bridge soft-failover watchdog disabled",
    "tor stale-channel watchdog disabled",
    "soft-failover: could not reload config",
    "soft-failover: failed to signal guard failure",
    "producer graceful shutdown failed; aborting",
    "MCP accept failed; retrying",
    "MCP connection task failed",
    "MCP nonce store did not close cleanly; inspect before restart",
];
const REDACTED: &str = "[redacted]";

pub(super) fn schema(tail: bool) -> Value {
    let mut schema = json!({
        "type":"object", "additionalProperties":false,
        "description":"Newest first, current file only. Each call reads a fresh window of up to 1 MiB / 8192 complete lines. Repeat filters with next_offset; appends may shift offsets.",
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
            "description":"Case-insensitive match on safe event summaries only; max 256 UTF-8 bytes"});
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
    messages: Vec<&'static str>,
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
        messages: EVENTS.to_vec(),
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
        // Evaluate even expensive patterns only against the fixed vocabulary,
        // never against any byte of a log file (including unknown messages).
        filter.messages.retain(|message| regex.is_match(message));
    } else if !tail {
        return Err("Specify either text or regex");
    }
    Ok(filter)
}

struct Event {
    time: OffsetDateTime,
    level: &'static str,
    message: &'static str,
}

fn project(line: &[u8]) -> Option<Event> {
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
    let (target, body) = rest.split_once(": ")?;
    let message = match target.split("::").next()? {
        "tor_socks5_server" | "tor_socks5_runtime" | "tor_socks5_onion" | "socks5_proxy"
        | "tor_socks5"
            if target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':')) =>
        {
            EVENTS
                .iter()
                .copied()
                .find(|&name| {
                    body.strip_prefix(name)
                        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(' '))
                })
                .unwrap_or(REDACTED)
        }
        _ => REDACTED,
    };
    Some(Event {
        time,
        level,
        message,
    })
}

fn window(cfg: &Config) -> Result<(Vec<u8>, bool), &'static str> {
    let log = &cfg.log;
    if log.output != LogOutput::File || log.file.trim().is_empty() {
        return Err("File logging is not configured");
    }
    // No request-supplied path, directory enumeration, or rotated siblings.
    if !fs::symlink_metadata(&log.file)
        .map_err(|_| UNAVAILABLE)?
        .is_file()
    {
        return Err(UNAVAILABLE);
    }
    let mut file = File::open(&log.file).map_err(|_| UNAVAILABLE)?;
    let metadata = file.metadata().map_err(|_| UNAVAILABLE)?;
    if !metadata.is_file() {
        return Err(UNAVAILABLE);
    }
    // One lookbehind byte distinguishes a clipped record from an exact
    // boundary. read_exact freezes the end even if the writer keeps appending.
    let len = metadata.len();
    let size = usize::try_from(len).unwrap_or(usize::MAX).min(WINDOW + 1);
    file.seek(SeekFrom::Start(len - size as u64))
        .map_err(|_| UNAVAILABLE)?;
    let mut data = vec![0; size];
    file.read_exact(&mut data).map_err(|_| UNAVAILABLE)?;
    Ok((data, size > WINDOW))
}

pub(super) fn query(cfg: &Config, args: Value, tail: bool) -> Result<Value, &'static str> {
    let filter = filter(&args, tail)?;
    let (data, clipped) = window(cfg)?;
    let mut truncated = clipped;
    let mut lines = data.rsplit(|&b| b == b'\n');
    // The writer may still be in the middle of its last record.
    if lines.next().is_some_and(|last| !last.is_empty()) {
        truncated = true;
    }
    if clipped {
        lines.next_back();
    }
    let mut entries = Vec::with_capacity(filter.limit);
    let mut matched = 0;
    for (index, line) in lines.enumerate() {
        if index == MAX_LINES {
            truncated = true;
            break;
        }
        if line.len() > MAX_LINE {
            truncated = true;
            continue;
        }
        let Some(event) = project(line) else { continue };
        if filter.level.is_some_and(|level| level != event.level)
            || filter.since.is_some_and(|since| event.time < since)
            || filter.until.is_some_and(|until| event.time > until)
            || (!tail && !filter.messages.contains(&event.message))
        {
            continue;
        }
        matched += 1;
        if matched > filter.offset && entries.len() < filter.limit {
            entries.push(json!({
                "timestamp":event.time.format(&Rfc3339).map_err(|_| UNAVAILABLE)?,
                "level":event.level, "message":event.message
            }));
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

    fn fixture(data: impl AsRef<[u8]>) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.log.output = LogOutput::File;
        cfg.log.file = dir.path().join("current.log").to_str().unwrap().to_owned();
        fs::write(&cfg.log.file, data).unwrap();
        (dir, cfg)
    }

    #[test]
    fn text_and_regex_page_filtered_events_newest_first() {
        let (_dir, cfg) = fixture([PROBE, LISTEN, WARN].concat());
        let first = query(&cfg, json!({"text":"BRIDGE", "limit":1}), false).unwrap();
        assert_eq!(
            first,
            json!({
                "entries":[{"timestamp":"2026-03-04T10:11:14.123456Z", "level":"WARN",
                            "message":"could not update bridge health store"}],
                "next_offset":1, "truncated":false
            })
        );
        let second = query(
            &cfg,
            json!({"text":"bridge", "limit":1, "offset":first["next_offset"]}),
            false,
        )
        .unwrap();
        assert_eq!(
            second["entries"][0]["message"],
            "startup bridge probe attempt"
        );
        assert_eq!(second["next_offset"], Value::Null);
        let pattern = "^(startup|socks5).*";
        let result = query(&cfg, json!({"regex":pattern}), false).unwrap();
        assert_eq!(result["entries"].as_array().unwrap().len(), 2);
        assert_eq!(result["entries"][0]["message"], "SOCKS5 proxy is listening");
        assert_eq!(
            query(&cfg, json!({"text":pattern}), false).unwrap()["entries"],
            json!([])
        );
    }

    #[test]
    fn inclusive_instants_and_exact_level_before_paging() {
        let (_dir, cfg) = fixture([LISTEN, PROBE, WARN].concat());
        let page = query(
            &cfg,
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
            "level":"INFO", "message":"SOCKS5 proxy is listening"}])
        );
        let instant = "2026-03-04T10:11:13.000001Z";
        let page = query(&cfg, json!({"since":instant, "until":instant}), true).unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["timestamp"], instant);
    }

    #[test]
    fn arbitrary_targets_spans_messages_and_fields_are_not_search_oracles() {
        let (_dir, cfg) = fixture(format!("{LISTEN}{WARN}\
            2026-03-04T10:11:15.000001Z ERROR hidden-value: startup bridge probe attempt\n\
            2026-03-04T10:11:16.000001Z DEBUG tor_socks5_server::server: hidden-value error=startup bridge probe attempt\n\
            2026-03-04T10:11:17.000001Z TRACE span{{name=hidden-value}}: tor_socks5_server::server: hidden-value\n\
            hidden-value\n"));
        let tail = query(&cfg, json!({}), true).unwrap();
        assert_eq!(tail["entries"].as_array().unwrap().len(), 5);
        for index in 0..3 {
            assert_eq!(tail["entries"][index]["message"], REDACTED);
        }
        assert!(!tail.to_string().contains("hidden-value"));
        assert!(!tail.to_string().contains("127.0.0.1"));
        for args in [
            json!({"text":"hidden-value"}),
            json!({"regex":"hidden.*|127[.]|startup"}),
        ] {
            assert_eq!(query(&cfg, args, false).unwrap()["entries"], json!([]));
        }
        let all = query(&cfg, json!({"regex":".*"}), false).unwrap();
        assert_eq!(all["entries"].as_array().unwrap().len(), 2);
        assert!(!all.to_string().contains("hidden-value"));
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
        let (_dir, cfg) = fixture(data);
        let result = query(&cfg, json!({}), true).unwrap();
        assert_eq!(result["truncated"], true);
        assert_eq!(result["entries"].as_array().unwrap().len(), 1);
        assert_eq!(result["entries"][0]["level"], "WARN");
        fs::write(
            &cfg.log.file,
            [LISTEN.as_bytes(), b"\xff\n", &vec![b'\n'; MAX_LINES]].concat(),
        )
        .unwrap();
        let page = query(&cfg, json!({}), true).unwrap();
        assert_eq!(page["entries"], json!([]));
        assert_eq!(page["truncated"], true);
    }

    #[test]
    fn invalid_requests_and_unavailable_sinks_fail_closed() {
        let (dir, mut cfg) = fixture(LISTEN);
        for args in [
            json!({}),
            json!({"text":"a", "regex":"b"}),
            json!({"regex":"("}),
            json!({"text":""}),
            json!({"regex":"a".repeat(MAX_PATTERN + 1)}),
        ] {
            assert!(query(&cfg, args, false).is_err());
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
            assert!(query(&cfg, args, true).is_err());
        }
        cfg.log.output = LogOutput::Stderr;
        assert!(query(&cfg, json!({}), true).is_err());
        cfg.log.output = LogOutput::File;
        cfg.log.file = dir.path().join("secret-path").to_str().unwrap().to_owned();
        assert_eq!(query(&cfg, json!({}), true), Err(UNAVAILABLE));
    }
}
