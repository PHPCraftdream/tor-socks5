//! Scan only the original tracing payload. Never re-interpret a replacement
//! as a delimiter inside another credential.
use std::sync::LazyLock;

use regex::Regex;

// Match a complete self-identifying secret, or just the introducer of a
// value. In the latter case skip the whole value before searching again.
static MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)",
        r"(?P<pem>-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$))",
        r#"|(?P<phc>\$(?:argon2(?:id|i|d)|scrypt|pbkdf2[^$\s]*|2[aby]?|[156])\$[^\s"'\\\]}]+)"#,
        r#"|(?:[a-z][a-z0-9+.-]*://|\b)(?P<userinfo>[^\s/:@="'{}|]+:[^\s/{}|]*@)"#,
        r"|(?P<opaque>:[0-9]{1,5}\||--upstream-pass(?:\s*=\s*|\s+)|\bkey\s*::\s*)",
        r"|(?P<legacy>\b[\w.-]+:[0-9]{1,5}:)",
        r#"|(?P<barekey>\bkey)\b\\*["']?\s*[:=]\s*(?:Some\()?"#,
        r#"|(?P<list>\b(?:jack-auth|jack-signature|cookie|set-cookie)\b)\\?["']?\s*[:=]\s*"#,
        r#"|\b(?:proxy-)?authorization\b\\?["']?\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?"#,
        r"|\binvite\s*\(valid for [^)]+\):\s*",
        r"|\bwebtunnel[-_]url\s*[:=]\s*",
        r"|(?P<tunnel>\bwebtunnel\b)",
        r#"|(?P<url>\burl)\\?["']?\s*[:=]\s*"#,
        r#"|\bhttps?://[^/\s"']+/(?:[^\s"']*/)?(?:secret|invite|token|join|webtunnel)[-_/]"#,
        r"|\b(?:[\w.-]*[-_.])?(?:pass(?:word|wd|phrase)?(?:[-_ ]?hash)?|pwd|",
        r"private[-_ ]?key|secret(?:[-_ ]?(?:key|url|token))?|seed|signing[-_ ]?key|",
        r"identity[-_ ]?key|privkey|(?:access|refresh|auth|api|bearer)?[-_]?token|api[-_ ]?key|",
        r"credentials?|proxy[-_ ]?auth|auth[-_ ]?key|(?:bridge|webtunnel)[-_]url|",
        r"invite(?:[-_ ]?(?:code|key|proof|url))?|cert(?:ificate)?|psk|signature|sig|bearer|basic)",
        r#"\b\\?["']?\s*[:=]\s*(?:Some\()?"#,
        r"|[?&](?:key|auth|code|session|sessionid|session_id|jwt|secret|signature|sig|apikey|accesskey|authkey|ticket|credential)=",
        r"|\b(?:bearer|basic|password|passphrase|invite(?: code)?|private key|api key|access token|token|secret)\s+",
    ))
    .expect("static tracing credential grammar")
});

// A Debug string containing JSON has \" delimiters and \\\" literal quotes.
// An incomplete quoted value is sensitive through the end of the record.
fn quoted_len(value: &str) -> Option<usize> {
    let slashes = value.bytes().take_while(|&b| b == b'\\').count();
    let quote = *value.as_bytes().get(slashes)?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    let mut escapes = 0;
    for (i, byte) in value.bytes().enumerate().skip(slashes + 1) {
        if byte == quote && escapes % (2 * (slashes + 1)) == slashes {
            return Some(i + 1);
        }
        escapes = if byte == b'\\' { escapes + 1 } else { 0 };
    }
    Some(value.len())
}

fn list_len(mut value: &str) -> usize {
    let total = value.len();
    loop {
        let n = value
            .split_once('=')
            .and_then(|(name, rest)| {
                if name.contains(char::is_whitespace) || name.contains([';', ',']) {
                    return None;
                }
                quoted_len(rest).map(|len| name.len() + 1 + len)
            })
            .unwrap_or_else(|| {
                value
                    .find(|c: char| c.is_whitespace() || ";,}]\"'".contains(c))
                    .unwrap_or(value.len())
            });
        value = &value[n..];
        let Some(rest) = value.strip_prefix([';', ',']) else {
            break;
        };
        let next = rest.trim_start();
        let name = next
            .split(|c: char| c.is_whitespace() || ";,=".contains(c))
            .next()
            .unwrap_or_default();
        if name.is_empty() || !next[name.len()..].starts_with('=') {
            break;
        }
        value = next;
    }
    total - value.len()
}

fn value_len(value: &str, marker: &regex::Captures<'_>) -> usize {
    // Quotes and apparent tracing fields can be literal password bytes.
    // A field marker also consumes the position where a PEM match would start.
    if marker.name("opaque").is_some() || value.starts_with("-----") {
        return value.len();
    }
    // `host:port:user:pass`. A glued token without the `user:pass` shape is a
    // timestamp or a line:column; with it, quotes and spaces may belong to the
    // password, so the rest of the line goes.
    if marker.name("legacy").is_some() {
        let token = value.split(char::is_whitespace).next().unwrap_or_default();
        let credential = token
            .split_once(':')
            .is_some_and(|(user, pass)| !user.is_empty() && !pass.is_empty());
        return if credential { value.len() } else { 0 };
    }
    if let Some(n) = quoted_len(value) {
        return n;
    }
    if marker.name("list").is_some() {
        return list_len(value);
    }
    if marker.name("url").is_some() || value.starts_with("https://") || value.starts_with("http://")
    {
        return value
            .find(|c: char| c.is_whitespace() || "\"'\\}".contains(c))
            .unwrap_or(value.len());
    }
    if value.starts_with('[') {
        return value.find(']').map_or(value.len(), |i| i + 1);
    }
    if value.starts_with('$') {
        return value
            .find(|c: char| c.is_whitespace() || "\"'\\}]".contains(c))
            .unwrap_or(value.len());
    }
    value
        .find(|c: char| c.is_whitespace() || ",;&}])\"'\\".contains(c))
        .unwrap_or(value.len())
}

pub(super) fn line(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut tunnel = false;
    while let Some(marker) = MARKER.captures_at(input, cursor) {
        let found = marker.get(0).expect("whole regex match");
        let end = found.end();
        if marker.name("tunnel").is_some() || (marker.name("url").is_some() && !tunnel) {
            tunnel = marker.name("tunnel").is_some();
            result.push_str(&input[cursor..end]);
            cursor = end;
            continue;
        }
        if marker.name("barekey").is_some() {
            let before = input[..found.start()].trim_end_matches([' ', '-', '_', '.']);
            if before.to_ascii_lowercase().ends_with("public") {
                result.push_str(&input[cursor..end]);
                cursor = end;
                continue;
            }
        }
        // A legacy host:port: prefix can start midway through an IPv6 literal.
        if marker.name("legacy").is_some() {
            let boundary = |c: char| !c.is_ascii_hexdigit() && !matches!(c, ':' | '.');
            let start = input[..found.start()]
                .trim_end_matches(|c| !boundary(c))
                .len();
            let stop = input[end..].find(boundary).map_or(input.len(), |n| end + n);
            if input[start..stop].parse::<std::net::Ipv6Addr>().is_ok() {
                result.push_str(&input[cursor..stop]);
                cursor = stop;
                continue;
            }
        }
        let (start, stop) = if let Some(userinfo) = marker.name("userinfo") {
            (userinfo.start(), end - 1)
        } else if marker.name("pem").is_some() || marker.name("phc").is_some() {
            (found.start(), end)
        } else {
            if marker.name("url").is_some() {
                tunnel = false;
            }
            (end, end + value_len(&input[end..], &marker))
        };
        if stop == start {
            // Nothing secret follows the marker.
            result.push_str(&input[cursor..end]);
            cursor = end;
            continue;
        }
        result.push_str(&input[cursor..start]);
        result.push_str("[redacted]");
        cursor = stop;
    }
    result.push_str(&input[cursor..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_password_can_include_apparent_fields() {
        assert_eq!(
            line("192.0.2.1:1080|user name:pass word status=200"),
            "192.0.2.1:1080|[redacted]"
        );
    }

    #[test]
    fn quotes_inside_proxy_passwords_do_not_end_the_secret() {
        for input in [
            "192.0.2.1:1080:user:abc'needle",
            "socks5://user:abc'needle@192.0.2.1:1080",
            r#"socks5://user:abc"needle@192.0.2.1:1080 status=200"#,
        ] {
            let clean = line(input);
            assert!(!clean.contains("needle"), "{clean}");
        }
        for public in [
            "example.org:443: timed out",
            "2026-12-26T21:30:45.123456Z INFO app::net: started",
            "panicked at src/lib.rs:500:48: boom",
        ] {
            assert_eq!(line(public), public);
        }
    }

    #[test]
    fn public_keys_stay_visible() {
        for public in ["public-key=visible", "server public key: visible"] {
            assert_eq!(line(public), public);
        }
        assert_eq!(line("key: hidden"), "key: [redacted]");
    }

    #[test]
    fn retain_public_context_on_both_sides_of_sensitive_fields() {
        assert_eq!(
            line(r#"request{password="a b\"c" id=42}: app::net: failed token=abc retry=2"#),
            "request{password=[redacted] id=42}: app::net: failed token=[redacted] retry=2"
        );
        let public = "bridge_group{group=west}: app::net: connected peer=[::1]:1080 status=200 url=https://example.org/docs hash=ordinary";
        assert_eq!(line(public), public);
        assert_eq!(
            line("WebTunnel url=https://edge.example/x?a=b&c=d ver=1"),
            "WebTunnel url=[redacted] ver=1"
        );
        assert_eq!(
            line("url=https://example.org/docs?token=hidden&lang=en"),
            "url=https://example.org/docs?token=[redacted]&lang=en"
        );
        for value in [
            "Cookie: sid=one; other=two",
            r#"Cookie: sid="prefix tail"; more=two"#,
            "Set-Cookie: sid=one; Path=/",
            r#"password="Bearer prefix tail""#,
            r#"--password 'private key tail'"#,
            r#"Authorization: Bearer "prefix tail""#,
        ] {
            let clean = line(&format!("{value} status=200"));
            assert!(clean.ends_with("[redacted] status=200"), "{clean}");
        }
    }
}
