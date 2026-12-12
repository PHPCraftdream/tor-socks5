//! Static contract: no log site renders a bridge outside the safe formatter.

// Static regression contract for bridge-safe logging (moved from the former
// `tor_watchdog_log_tests.rs` module, kept as the tail of this test file):
// no bridge-touching log site in runtime or server code may render a
// `BridgeLine` through its secret-bearing `Display`/`Debug`, and the log
// sites whose error fields were deliberately replaced by static
// `error_class` values must not regress to echoing the raw error chain.

/// Every file that logs bridges or their errors and is covered by this
/// contract. Paths are relative to this file (`src/tor/tor_watchdog/`).
const COVERED: &[(&str, &str)] = &[
    (
        "runtime/src/bridges/bridge_warmer.rs",
        include_str!("../../../bridges/bridge_warmer.rs"),
    ),
    (
        "runtime/src/bridges/bridge_verifier.rs",
        include_str!("../../../bridges/bridge_verifier.rs"),
    ),
    (
        "runtime/src/bridges/bridge_maintenance/bridge_rank.rs",
        include_str!("../../../bridges/bridge_maintenance/bridge_rank.rs"),
    ),
    (
        "runtime/src/tor/tor_watchdog/tor_watchdog_runtime.rs",
        include_str!("../tor_watchdog_runtime.rs"),
    ),
    (
        "server/src/onion/groups.rs",
        include_str!("../../../../../server/src/onion/groups.rs"),
    ),
    (
        "server/src/onion/groups_claim.rs",
        include_str!("../../../../../server/src/onion/groups_claim.rs"),
    ),
    (
        "bridge-fetcher/src/fetch/fetch.rs",
        include_str!("../../../../../../../../packages/bridge-fetcher/src/fetch/fetch.rs"),
    ),
];

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Is the identifier begun by a `%`/`?` render marker the shared safe
/// formatter? The scan consumes the `bridge` of `%bridge...`, so `after`
/// starts mid-identifier. Accepted shapes, checked per field (never blanket
/// over the event): `bridge_log::summary(expr)` and the local `bridge_list`
/// helper, which maps [`tor_socks5_runtime::bridge_log::summary`] over a
/// list. Anything else (`bridge_line`, `bridge_count`, a bare variable …)
/// is a direct render.
fn marker_expression_is_safe(after_marker: &str) -> bool {
    if let Some(rest) = after_marker.strip_prefix("_log::summary(") {
        // `bridge_log::summary(` — the argument is whatever follows; the
        // formatter itself is the safety boundary.
        return rest.contains(')');
    }
    if let Some(rest) = after_marker.strip_prefix("_list(") {
        return rest.contains(')');
    }
    false
}

/// Drop spaces between a `%`/`?` render marker and what follows it.
fn squeeze_marker_spaces(line: &str) -> String {
    let mut text = line.to_owned();
    loop {
        let next = text.replace("% ", "%").replace("? ", "?");
        if next == text {
            return text;
        }
        text = next;
    }
}

fn first_non_word_check(haystack: &str, needle: &str) -> bool {
    // EVERY occurrence counts, not just the first: `{bridge_count}` followed
    // later in the same string by `{bridge:?}` must still be flagged.
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let at = start + pos;
        match bytes.get(at + needle.len()) {
            Some(&byte) if is_word(byte) => {}
            _ => return true,
        }
        start = at + needle.len();
    }
    false
}

/// Every direct (unsafe) rendering of a bridge value found on the given
/// source lines. Three families, each judged per field:
///
/// * `%bridge` / `?bridge` not routed through the safe formatter
///   ([`marker_expression_is_safe`]);
/// * `bridge.to_string()`;
/// * Rust format implicit capture `{bridge`, `{bridge:?}`, `{bridge = …}` —
///   anywhere in the event, the tracing message string included, so
///   `warn!("bridge {bridge:?}")` is caught.
///
/// A safe `bridge_log::summary(...)` elsewhere on the line or in the event
/// does NOT whitelist these — each rendering is judged on its own.
fn unsafe_bridge_renderings<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut unsafe_usages = Vec::new();
    for original in lines {
        // `? bridge` / `%  bridge` render exactly like `?bridge`.
        let squeezed = squeeze_marker_spaces(original);
        let line = squeezed.as_str();
        let mut flagged = false;
        let mut rest = line;
        loop {
            // At each step advance past the EARLIEST of the two markers; a
            // plain `find("%bridge").or_else(find("?bridge"))` would scan for
            // `%bridge` across the whole remaining text first and drop an
            // earlier `?bridge` (e.g. `?bridge ... %bridge` on one line).
            let pos = match (rest.find("%bridge"), rest.find("?bridge")) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => break,
            };
            let after = &rest[pos + "%bridge".len()..];
            let next_word = after.as_bytes().first().is_some_and(|byte| is_word(*byte));
            // `%bridge` / `?bridge` (next char not a word char) is a raw
            // render; a longer path (`%bridge_log::summary(`, `%bridge_list(`)
            // is safe only if [`marker_expression_is_safe`] accepts it —
            // anything else (`%bridge_line`, `%bridge_count`) is unsafe.
            let safe = next_word && marker_expression_is_safe(after);
            if !safe {
                flagged = true;
            }
            rest = after;
        }
        if line.contains("bridge.to_string()") {
            flagged = true;
        }
        if first_non_word_check(line, "{bridge") {
            flagged = true;
        }
        if flagged {
            unsafe_usages.push(original.trim().to_string());
        }
    }
    unsafe_usages
}

/// No covered line may render a bridge value outside the shared formatter:
/// a future direct `bridge = %bridge` (or `?bridge`, `%bridge_line`) fails
/// here even when a safe `bridge_log::summary(...)` sits elsewhere on the
/// same line. `bridge.to_string()` and `{bridge` captures occur
/// legitimately outside event spans, so only the marker family is checked
/// per line — the full set is checked per event span below.
#[test]
fn bridge_log_fields_must_route_through_bridge_log_summary() {
    for (path, source) in COVERED {
        for (index, _line) in source.lines().enumerate() {
            let unsafe_usages = unsafe_bridge_renderings(source.lines().skip(index).take(1))
                .into_iter()
                .filter(|usage| !usage.contains("bridge.to_string()") && !usage.contains("{bridge"))
                .collect::<Vec<_>>();
            assert!(
                unsafe_usages.is_empty(),
                "{path}:{} logs a bridge value outside bridge_log::summary: {unsafe_usages:?}",
                index + 1,
            );
        }
    }
}

/// Tracing event macros covered by the span scan (bare or `tracing::`-qualified).
const EVENT_MACROS: &[&str] = &["info!", "warn!", "error!", "debug!", "trace!", "event!"];

/// Extracts the full (possibly multiline) span of a tracing event macro
/// starting at byte `start` (the `(` is the byte at `open_paren`).
fn event_span(source: &str, open_paren: usize) -> Option<(usize, usize)> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (offset, &byte) in bytes[open_paren..].iter().enumerate() {
        let at = open_paren + offset;
        if in_str {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_str = false;
            }
            continue;
        }
        match byte {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open_paren, at));
                }
            }
            _ => {}
        }
    }
    None
}

/// Byte offset of the `(` for every tracing event macro in `source`.
fn event_macro_opens(source: &str) -> Vec<usize> {
    let bytes = source.as_bytes();
    let mut opens = Vec::new();
    for (at, &byte) in bytes.iter().enumerate() {
        if byte != b'!' {
            continue;
        }
        let name_end = at;
        let name_start = {
            let mut start = name_end;
            while start > 0 && is_word(bytes[start - 1]) {
                start -= 1;
            }
            start
        };
        let name = &source[name_start..name_end];
        if !EVENT_MACROS.contains(&name) {
            continue;
        }
        if name_start > 0 && is_word(bytes[name_start - 1]) {
            continue; // part of a longer path like `my_info!`
        }
        let mut cursor = name_end + 1;
        while cursor < bytes.len() && (bytes[cursor] as char).is_whitespace() {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'(' {
            opens.push(cursor);
        }
    }
    opens
}

/// A direct `Display`/`Debug` render of a bridge value (`?bridge`, `%bridge`,
/// `bridge.to_string()`, or a Rust format implicit capture `{bridge...}`
/// inside the message string) anywhere inside a tracing event span — across
/// multiple lines, not just same-line — fails, even when a safe
/// `bridge_log::summary(...)` field appears elsewhere in the same event.
/// Formatting expansions such as `field = %format!("{bridge}")` are caught
/// too: the capture lives inside a string literal, so the marker scan needs
/// the `{bridge` family.
#[test]
fn event_macros_must_not_render_bridges_directly() {
    for (path, source) in COVERED {
        for open in event_macro_opens(source) {
            let Some((start, end)) = event_span(source, open) else {
                panic!("{path}: unbalanced tracing event macro at byte {open}");
            };
            let span = &source[start..end];
            let start_line = source[..start].lines().count();
            let unsafe_usages = unsafe_bridge_renderings(span.lines());
            assert!(
                unsafe_usages.is_empty(),
                "{path}:{} renders a bridge value directly inside a tracing event                  (must route through bridge_log::summary): {unsafe_usages:?}",
                start_line,
            );
        }
    }
}

/// Unit tests of the scanner itself, with negative source samples it must
/// REJECT and one positive summary-only sample it must accept. Without
/// these the scanner could silently drift into a no-op.
#[cfg(test)]
mod scanner_tests {
    use super::*;

    fn scan(source: &str) -> Vec<String> {
        let mut usages = Vec::new();
        for open in event_macro_opens(source) {
            let (start, end) = event_span(source, open).expect("balanced event span");
            usages.extend(unsafe_bridge_renderings(source[start..end].lines()));
        }
        usages
    }

    #[test]
    fn message_string_format_capture_is_rejected() {
        // The pre-refactor bypass: a single-line message capture.
        assert!(!scan(r#"warn!("bridge {bridge:?}")"#).is_empty());
        assert!(!scan(r#"warn!("bridge {bridge}")"#).is_empty());
        // Bare `%bridge` and bare `?bridge` fields.
        assert!(!scan(r#"warn!(bridge = %bridge, "m")"#).is_empty());
        assert!(!scan(r#"warn!(bridge = ?bridge, "m")"#).is_empty());
        // The same markers with spaces before the identifier.
        assert!(!scan(r#"warn!(bridge = ? bridge, "m")"#).is_empty());
        assert!(!scan(r#"warn!(bridge = %  bridge, "m")"#).is_empty());
        // `{bridge_count}` prose before a real `{bridge:?}` capture on the
        // SAME line: only the first occurrence used to be checked.
        assert!(!scan(
            r#"warn!(count = bridges.len(), "checked {bridge_count} bridges: {bridge:?}")"#
        )
        .is_empty());
    }

    #[test]
    fn both_markers_on_one_line_are_rejected() {
        // The `find("%bridge").or_else(find("?bridge"))` bypass: an earlier
        // `?bridge` was skipped because the scan preferred `%bridge`.
        assert!(
            !scan(r#"warn!(bridge = ?bridge, safe = %bridge_log::summary(bridge), "m")"#)
                .is_empty()
        );
        assert!(!scan(
            r#"warn!(safe = %bridge_log::summary(bridge), bridge = %bridge, other = ?bridge, "m")"#
        )
        .is_empty());
    }

    #[test]
    fn direct_field_beside_safe_summary_is_rejected() {
        // The blanket `span.contains("bridge_log")` bypass: one safe field
        // must not permit a direct render next to it.
        assert!(
            !scan(r#"warn!(safe = %bridge_log::summary(bridge), bridge = %bridge, "m")"#)
                .is_empty()
        );
    }

    #[test]
    fn multiline_direct_field_with_safe_field_elsewhere_is_rejected() {
        let source = r#"warn!(
            safe = %crate::bridge_log::summary(bridge),
            bridge = ?bridge,
            "multiline event"
        )"#
        .to_string();
        assert!(!scan(&source).is_empty());
    }

    #[test]
    fn format_capture_inside_field_is_rejected() {
        assert!(!scan(r#"warn!(out = %format!("{bridge}"), "m")"#).is_empty());
        assert!(!scan(r#"warn!(out = ?format!("{bridge:?}"), "m")"#).is_empty());
    }

    #[test]
    fn bridge_to_string_inside_event_is_rejected() {
        assert!(!scan(r#"warn!(bridge = bridge.to_string(), "m")"#).is_empty());
    }

    #[test]
    fn summary_only_event_is_accepted() {
        assert!(scan(
            r#"warn!(bridge = %crate::bridge_log::summary(bridge), error_class = "bootstrap", "m")"#
        )
        .is_empty());
        // A safe local list helper is accepted too.
        assert!(scan(r#"warn!(dead = %bridge_list(&claim.dead), "m")"#).is_empty());
        // Unrelated `{bridge_count}` captures are prose, not renders.
        assert!(
            scan(r#"warn!(count = bridges.len(), "checked {bridge_count} bridges")"#).is_empty()
        );
        // The safe formatter itself must not false-positive: its argument is
        // a bare identifier (no `{bridge` capture, no `%`/`?` marker).
        assert!(scan(r#"warn!(bridge = %crate::bridge_log::summary(bridge), "m")"#).is_empty());
    }
}

/// The exact signatures that leaked a whole `BridgeLine` (or a full error
/// chain that can echo one) before the bridge-hygiene fix. If any of these
/// reappear, a secret-bearing value is being logged again.
#[test]
fn reverted_leaky_signatures_stay_absent() {
    let banned: &[(&str, &str)] = &[
        // Whole-line Display of a BridgeLine with the raw error chain.
        ("bridge = %bridge, error = %e", "any covered file"),
        ("%bridge, error = %error", "any covered file"),
        // bridge_rank: config parse errors echo config file lines.
        ("= %e, \"config has invalid bridges\"", "bridge_rank.rs"),
        // bridge_verifier: admission + sequential check errors. (The
        // admission worker `%error` reviewed as safe — its only sources are
        // tempdir/PT-binary lookup — is intentionally NOT banned anymore.)
        (
            "%error,\n                \"circuit-verify: bridge check failed\"",
            "bridge_verifier.rs",
        ),
        // bridge_warmer: config reload and warm failures.
        (
            "%error, \"warm-pool: could not reload config\"",
            "bridge_warmer.rs",
        ),
        (
            "error = %e, \"warm-pool: failed to warm channel\"",
            "bridge_warmer.rs",
        ),
        // watchdog soft-failover: signal errors echo tor internals.
        (
            "error = %e, \"soft-failover: failed to signal guard failure\"",
            "watchdog",
        ),
        // server groups: bootstrap/configure/reconfigure/start chains.
        // (The three fixed static `group_settings` errors reviewed as safe
        // — no bridges / pre_endpoint incompatible / state_dir missing —
        // are intentionally NOT banned anymore.)
        (
            "error = %format!(\"{error:#}\"),\n            \"bridge group did not bootstrap",
            "groups.rs",
        ),
        (
            "%error,\n                            \"bridge group could not apply",
            "groups.rs",
        ),
        // bridge-fetcher: FetchError Display can embed the source URL.
        ("error = %e, \"source fetch failed\"", "fetch.rs"),
    ];
    for (path, source) in COVERED {
        for (signature, where_) in banned {
            assert!(
                !source.contains(signature),
                "{path} reintroduced a banned leaky log signature ({where_}): {signature:?}"
            );
        }
    }
}
