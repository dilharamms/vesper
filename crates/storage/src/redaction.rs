use serde::Serialize;
use std::fmt;
use std::io::{self, Write};
use tracing_subscriber::fmt::MakeWriter;
use zeroize::Zeroizing;

/// Constant replacement marker emitted whenever a secret is redacted.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Memory-zeroizing secret string that never prints or serializes plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Explicitly access the inner secret bytes/str at cryptographic boundaries only.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(REDACTED_MARKER)
    }
}

/// Scrubs credentials, bearer tokens, proxy auth URLs, and raw cookies from log lines.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let stage1 = redact_url_credentials(input);
    let stage2 = redact_bearer_tokens(&stage1);
    let stage3 = redact_cookie_headers(&stage2);
    redact_key_value_secrets(&stage3)
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(scheme_pos) = rest.find("://") {
        let authority_start = scheme_pos + 3;
        out.push_str(&rest[..authority_start]);
        rest = &rest[authority_start..];

        // Authority ends at whitespace, slash, quote, or end-of-string.
        let authority_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\'' | ',' | ')' | '}'))
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];

        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(REDACTED_MARKER);
            out.push('@');
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[authority_end..];
    }

    out.push_str(rest);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = "bearer ";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel) = lower[cursor..].find(needle) {
        let start = cursor + rel;
        let token_start = start + needle.len();
        out.push_str(&input[cursor..token_start]);

        let token_end = input[token_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'))
            .map_or(input.len(), |offset| token_start + offset);

        if token_end > token_start {
            out.push_str(REDACTED_MARKER);
        }
        cursor = token_end;
    }

    out.push_str(&input[cursor..]);
    out
}

fn redact_cookie_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let lower = input.to_ascii_lowercase();

    while cursor < input.len() {
        let next_set_cookie = lower[cursor..].find("set-cookie:");
        let next_cookie = lower[cursor..].find("cookie:");

        let chosen = match (next_set_cookie, next_cookie) {
            (Some(a), Some(b)) => {
                if a <= b {
                    Some((a, "set-cookie:".len()))
                } else {
                    Some((b, "cookie:".len()))
                }
            }
            (Some(a), None) => Some((a, "set-cookie:".len())),
            (None, Some(b)) => Some((b, "cookie:".len())),
            (None, None) => None,
        };

        let Some((rel, label_len)) = chosen else {
            out.push_str(&input[cursor..]);
            break;
        };

        let label_start = cursor + rel;
        let value_start = label_start + label_len;
        out.push_str(&input[cursor..value_start]);

        // Preserve optional leading space after colon.
        let mut idx = value_start;
        if input.as_bytes().get(idx) == Some(&b' ') {
            out.push(' ');
            idx += 1;
        }
        out.push_str(REDACTED_MARKER);

        // Consume until newline or closing quote/brace.
        let value_end = input[idx..]
            .find(['\n', '\r', '"', '}'])
            .map_or(input.len(), |offset| idx + offset);
        cursor = value_end;
    }

    out
}

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "proxy_auth",
    "authorization",
    "cookie_value",
    "master_key",
];

fn redact_key_value_secrets(input: &str) -> String {
    let mut current = input.to_owned();
    for key in SENSITIVE_KEYS {
        current = redact_single_key(&current, key);
    }
    current
}

fn redact_single_key(input: &str, key: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel) = lower[cursor..].find(key) {
        let key_start = cursor + rel;
        let key_end = key_start + key.len();

        // Check word boundary before key (MSRV 1.78 compatible).
        let boundary_ok = key_start == 0
            || match input[..key_start].chars().next_back() {
                None => true,
                Some(c) => !c.is_ascii_alphanumeric() && c != '_',
            };

        if !boundary_ok {
            out.push_str(&input[cursor..key_end]);
            cursor = key_end;
            continue;
        }

        // Look for optional closing quote and '=' or ':' delimiter.
        let after = &input[key_end..];
        let delim_offset = if let Some(rest) = after.strip_prefix('"') {
            rest.find(|c: char| !c.is_whitespace()).and_then(|ws| {
                let ch = rest.as_bytes().get(ws).copied();
                if matches!(ch, Some(b':' | b'=')) {
                    Some(1 + ws + 1)
                } else {
                    None
                }
            })
        } else {
            let ws_len = after.len() - after.trim_start_matches(' ').len();
            if matches!(after.as_bytes().get(ws_len), Some(b'=' | b':')) {
                Some(ws_len + 1)
            } else {
                None
            }
        };

        let Some(offset) = delim_offset else {
            out.push_str(&input[cursor..key_end]);
            cursor = key_end;
            continue;
        };

        let mut val_start = key_end + offset;
        out.push_str(&input[cursor..val_start]);

        // Skip spaces after delimiter.
        while input.as_bytes().get(val_start) == Some(&b' ') {
            out.push(' ');
            val_start += 1;
        }

        if input.as_bytes().get(val_start) == Some(&b'"') {
            out.push('"');
            let inner_start = val_start + 1;
            let inner_end = input[inner_start..]
                .find('"')
                .map_or(input.len(), |o| inner_start + o);
            out.push_str(REDACTED_MARKER);
            if inner_end < input.len() {
                out.push('"');
                cursor = inner_end + 1;
            } else {
                cursor = inner_end;
            }
        } else {
            let val_end = input[val_start..]
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | '}' | '&'))
                .map_or(input.len(), |o| val_start + o);
            out.push_str(REDACTED_MARKER);
            cursor = val_end;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

/// A `tracing_subscriber::fmt::MakeWriter` adapter that redacts every emitted tracing payload.
#[derive(Debug, Clone)]
pub struct RedactingMakeWriter<M> {
    inner: M,
}

impl<M> RedactingMakeWriter<M> {
    #[must_use]
    pub const fn new(inner: M) -> Self {
        Self { inner }
    }
}

/// Line/chunk redacting writer produced by [`RedactingMakeWriter`].
#[derive(Debug)]
pub struct RedactingWriter<W> {
    inner: W,
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        let redacted = redact_sensitive_text(&text);
        self.inner.write_all(redacted.as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<'a, M> MakeWriter<'a> for RedactingMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = RedactingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer(),
        }
    }
}
