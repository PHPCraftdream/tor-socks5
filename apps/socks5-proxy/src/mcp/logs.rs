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

mod redact;

// credentials sets a 1 MiB response limit. Reserve room for the RPC/tool
// envelope, page metadata and request id outside both copies of the entries.
const PAGE_BYTES: usize = 896 * 1024;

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
                            "message":WARN.trim_end().split_once("WARN ").unwrap().1}],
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
            PROBE.trim_end().split_once("INFO ").unwrap().1
        );
        assert_eq!(second["next_offset"], Value::Null);
        let pattern = ": (startup|socks5).*";
        let result = query(&cfg, json!({"regex":pattern}), false).unwrap();
        assert_eq!(result["entries"].as_array().unwrap().len(), 2);
        assert_eq!(
            result["entries"][0]["message"],
            LISTEN.trim_end().split_once("INFO ").unwrap().1
        );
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
            "level":"INFO", "message":LISTEN.trim_end().split_once("INFO ").unwrap().1}])
        );
        let instant = "2026-03-04T10:11:13.000001Z";
        let page = query(&cfg, json!({"since":instant, "until":instant}), true).unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["timestamp"], instant);
    }

    #[test]
    fn production_span_target_and_fields_are_searchable() {
        let body =
            "bridge_group{group=west}: tor_socks5_server::onion::groups: bridge group stopped";
        let (_dir, cfg) = fixture(format!("{LISTEN}2026-03-04T10:11:15Z  INFO {body}\n"));
        for term in ["group=west", "::onion::groups", "bridge group stopped"] {
            let page = query(&cfg, json!({"text":term}), false).unwrap();
            assert_eq!(page["entries"][0]["message"], body);
        }
        let page = query(
            &cfg,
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
        let (_dir, cfg) = fixture(format!("2026-03-04T10:11:14Z  INFO {body}\n"));
        let result = query(
            &cfg,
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
        let (_dir, cfg) = fixture(format!("2026-03-04T10:11:14Z  INFO {body}\n"));
        for (args, tail) in [
            (json!({}), true),
            (json!({"text":body}), false),
            (json!({"regex":regex::escape(body)}), false),
        ] {
            let page = query(&cfg, args, tail).unwrap();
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
            let (_dir, cfg) = fixture(format!("2026-03-04T10:11:14Z  WARN bridge_group{{group=west}}: tor_socks5_runtime::tor_setup: could not update bridge health store error={sample}\n"));
            let page = query(&cfg, json!({}), true).unwrap();
            let message = page["entries"][0]["message"].as_str().unwrap();
            assert!(message.contains("group=west") && message.contains("health store"));
            assert!(!page.to_string().contains("needle"), "{sample}");
            for args in [json!({"text":"needle"}), json!({"regex":"n[e]{2}dle"})] {
                let result = query(&cfg, args, false).unwrap();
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
        let (_dir, cfg) = fixture(data);
        let page = query(&cfg, json!({"limit":100}), true).unwrap();
        let count = page["entries"].as_array().unwrap().len();
        assert!((1..40).contains(&count));
        assert_eq!(page["next_offset"], count);
        assert_eq!(page["truncated"], true);
        let wire = json!({"result":{"structuredContent":page,"content":[{"type":"text","text":page.to_string()}]}});
        assert!(wire.to_string().len() < 1 << 20);
        let next = query(&cfg, json!({"offset":count,"limit":1}), true).unwrap();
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
