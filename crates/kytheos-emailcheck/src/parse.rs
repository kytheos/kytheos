//! Parsing of RFC 5322 header blocks: unfolding, RFC 2047 encoded-words, addresses and dates.
//! Everything here is lenient: real headers are messy, and a parse problem must never panic.

use encoding_rs::Encoding;

/// One header field: name as written, and the unfolded value (RFC 5322 section 2.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// Split a header block into fields. Stops at the first blank line (the start of the body, which
/// is dropped and never read further). Folded lines are joined with a single space.
pub fn parse_headers(text: &str) -> Vec<Header> {
    let mut out: Vec<Header> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            if out.is_empty() {
                // Leading blank lines before any header: skip.
                continue;
            }
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.value.push(' ');
                last.value.push_str(line.trim());
            }
            continue;
        }
        // An mbox "From " envelope line is not a header.
        if line.starts_with("From ") && out.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim_end();
            if !name.is_empty() && name.bytes().all(|b| (33..=126).contains(&b) && b != b':') {
                out.push(Header {
                    name: name.to_string(),
                    value: value.trim().to_string(),
                });
            }
        }
    }
    out
}

// ---------- RFC 2047 encoded-words ----------

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 (RFC 4648), ignoring padding and stray characters.
pub fn base64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        if let Some(v) = b64_val(c) {
            acc = (acc << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((acc >> bits) & 0xFF) as u8);
            }
        }
    }
    out
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// RFC 2047 "Q" encoding: `_` is a space, `=XX` is a byte.
fn q_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'_' => out.push(b' '),
            b'=' if i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some() => {
                out.push((hex(b[i + 1]).unwrap_or(0) << 4) | hex(b[i + 2]).unwrap_or(0));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// Decode bytes in a charset label (any WHATWG label: utf-8, iso-8859-x, windows-125x, gb2312,
/// shift_jis, koi8-r ...). `None` when the label is unknown.
fn decode_charset(label: &str, bytes: &[u8]) -> Option<String> {
    // RFC 2231 allows `charset*language`.
    let label = label.split('*').next().unwrap_or(label);
    let enc = Encoding::for_label(label.as_bytes())?;
    let (text, _, _) = enc.decode(bytes);
    Some(text.into_owned())
}

/// Result of decoding a header value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decoded {
    pub text: String,
    /// True when an encoded-word used a charset or encoding we could not read.
    pub undecodable: bool,
    /// True when at least one encoded-word was found.
    pub had_encoded_words: bool,
}

/// Decode every RFC 2047 encoded-word in a value. White space between two adjacent
/// encoded-words is dropped (RFC 2047 section 6.2).
pub fn decode_encoded_words(value: &str) -> Decoded {
    let mut d = Decoded::default();
    let mut rest = value;
    let mut last_was_word = false;
    let mut pending_ws = String::new();
    while !rest.is_empty() {
        if let Some(start) = rest.find("=?") {
            let (before, tail) = rest.split_at(start);
            // Text between words.
            if !before.is_empty() {
                if last_was_word && before.trim().is_empty() {
                    pending_ws.push_str(before);
                } else {
                    d.text.push_str(&pending_ws);
                    pending_ws.clear();
                    d.text.push_str(before);
                    last_was_word = false;
                }
            }
            match parse_word(tail) {
                Some((charset, enc, payload, consumed)) => {
                    let bytes = match enc {
                        'b' | 'B' => base64_decode(payload),
                        'q' | 'Q' => q_decode(payload),
                        _ => Vec::new(),
                    };
                    let known_enc = matches!(enc, 'b' | 'B' | 'q' | 'Q');
                    match (known_enc, decode_charset(charset, &bytes)) {
                        (true, Some(t)) => {
                            if !last_was_word {
                                d.text.push_str(&pending_ws);
                            }
                            pending_ws.clear();
                            d.text.push_str(&t);
                        }
                        _ => {
                            d.undecodable = true;
                            d.text.push_str(&pending_ws);
                            pending_ws.clear();
                            d.text.push_str(&tail[..consumed]);
                        }
                    }
                    d.had_encoded_words = true;
                    last_was_word = true;
                    rest = &tail[consumed..];
                }
                None => {
                    d.text.push_str(&pending_ws);
                    pending_ws.clear();
                    d.text.push_str("=?");
                    last_was_word = false;
                    rest = &tail[2..];
                }
            }
        } else {
            d.text.push_str(&pending_ws);
            pending_ws.clear();
            d.text.push_str(rest);
            break;
        }
    }
    d
}

/// Parse `=?charset?enc?payload?=` at the start of `s`.
fn parse_word(s: &str) -> Option<(&str, char, &str, usize)> {
    let inner = s.strip_prefix("=?")?;
    let (charset, r) = inner.split_once('?')?;
    let (enc, r) = r.split_once('?')?;
    let end = r.find("?=")?;
    let payload = &r[..end];
    if charset.is_empty()
        || enc.chars().count() != 1
        || charset.contains(char::is_whitespace)
        || payload.contains(char::is_whitespace)
    {
        return None;
    }
    let consumed = 2 + charset.len() + 1 + enc.len() + 1 + end + 2;
    Some((charset, enc.chars().next()?, payload, consumed))
}

// ---------- addresses (RFC 5322 section 3.4) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    /// Display name with quoting removed and encoded-words decoded. Empty when none.
    pub display: String,
    pub display_undecodable: bool,
    pub local: String,
    /// Domain as written, lower case (may be Unicode or punycode).
    pub domain: String,
}

impl Mailbox {
    pub fn address(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }
}

/// Remove RFC 5322 comments `( ... )` (nested, with quoted pairs) outside of quoted strings.
pub fn strip_comments(s: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut in_quote = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let n = chars.next();
                if depth == 0 {
                    out.push(c);
                    if let Some(n) = n {
                        out.push(n);
                    }
                }
            }
            '"' if depth == 0 => {
                in_quote = !in_quote;
                out.push(c);
            }
            '(' if !in_quote => depth += 1,
            ')' if !in_quote && depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Split on a separator that is outside quotes and angle brackets.
fn split_top(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut angle = 0usize;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                in_quote = !in_quote;
                cur.push(c);
            }
            '<' if !in_quote => {
                angle += 1;
                cur.push(c);
            }
            '>' if !in_quote => {
                angle = angle.saturating_sub(1);
                cur.push(c);
            }
            c if c == sep && !in_quote && angle == 0 => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    parts
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                }
                '"' => break,
                c => out.push(c),
            }
        }
        out
    } else {
        s.to_string()
    }
}

fn split_addr_spec(spec: &str) -> Option<(String, String)> {
    let spec = spec.trim();
    let at = spec.rfind('@')?;
    let local = unquote(&spec[..at]);
    let domain = spec[at + 1..]
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_lowercase();
    if local.is_empty() || domain.is_empty() || domain.contains(char::is_whitespace) {
        return None;
    }
    Some((local, domain))
}

/// Parse a mailbox list (From, Reply-To). Groups are flattened; unparseable entries are skipped.
/// Handles `Name <a@b>`, `"Name" <a@b>`, bare `a@b`, `a@b (comment)`, obsolete routes
/// (`<@relay:a@b>`), and encoded-word display names.
pub fn parse_mailboxes(value: &str) -> Vec<Mailbox> {
    let mut out = Vec::new();
    // Flatten group syntax `Name: a@b, c@d;` by dropping the label.
    let value_owned;
    let mut value = value;
    if let Some(colon) = top_level_group_colon(value) {
        value_owned = value[colon + 1..].trim_end_matches([';', ' ']).to_string();
        value = &value_owned;
    }
    for part in split_top(value, ',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let (Some(lt), Some(gt)) = (find_unquoted(part, '<'), part.rfind('>')) {
            if lt < gt {
                let name_raw = &part[..lt];
                let mut spec = &part[lt + 1..gt];
                // Obsolete source route: `@a,@b:user@host`.
                if spec.starts_with('@') {
                    if let Some(c) = spec.find(':') {
                        spec = &spec[c + 1..];
                    }
                }
                let spec = strip_comments(spec);
                if let Some((local, domain)) = split_addr_spec(&spec) {
                    let name = strip_comments(name_raw);
                    let dec = decode_encoded_words(&unquote_keep_words(&name));
                    out.push(Mailbox {
                        display: collapse_ws(&dec.text),
                        display_undecodable: dec.undecodable,
                        local,
                        domain,
                    });
                }
                continue;
            }
        }
        // Bare addr-spec, optional comment as the display name (obsolete but common).
        let comment = first_comment(part);
        let spec = strip_comments(part);
        if let Some((local, domain)) = split_addr_spec(&spec) {
            let dec = decode_encoded_words(comment.as_deref().unwrap_or(""));
            out.push(Mailbox {
                display: collapse_ws(&dec.text),
                display_undecodable: dec.undecodable,
                local,
                domain,
            });
        }
    }
    out
}

fn top_level_group_colon(s: &str) -> Option<usize> {
    let mut in_quote = false;
    for (i, c) in s.char_indices() {
        match c {
            '"' => in_quote = !in_quote,
            '<' | '@' if !in_quote => return None,
            ':' if !in_quote => return Some(i),
            _ => {}
        }
    }
    None
}

fn find_unquoted(s: &str, target: char) -> Option<usize> {
    let mut in_quote = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quote => escaped = true,
            '"' => in_quote = !in_quote,
            c if c == target && !in_quote => return Some(i),
            _ => {}
        }
    }
    None
}

fn first_comment(s: &str) -> Option<String> {
    let start = s.find('(')?;
    let mut depth = 0;
    for (i, c) in s[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(s[start + 1..start + i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// Remove the quotes of quoted-string pieces but keep encoded-words intact for decoding.
fn unquote_keep_words(s: &str) -> String {
    let t = s.trim();
    if t.contains('"') {
        // Concatenate unquoted and quoted pieces.
        let mut out = String::new();
        let mut in_quote = false;
        let mut chars = t.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' if in_quote => {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                }
                '"' => in_quote = !in_quote,
                c => out.push(c),
            }
        }
        out
    } else {
        t.to_string()
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------- dates (RFC 5322 section 3.3) ----------

/// Days since 1970-01-01 for a civil date.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn month(s: &str) -> Option<i64> {
    const M: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let l = s.to_ascii_lowercase();
    M.iter()
        .position(|m| l.starts_with(m))
        .map(|i| i as i64 + 1)
}

fn zone_seconds(z: &str) -> Option<i64> {
    let z = z.trim();
    if let Some(sign) = z
        .strip_prefix('+')
        .map(|r| (1, r))
        .or_else(|| z.strip_prefix('-').map(|r| (-1, r)))
    {
        let (sg, digits) = sign;
        if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
            let h: i64 = digits[..2].parse().ok()?;
            let m: i64 = digits[2..].parse().ok()?;
            return Some(sg * (h * 3600 + m * 60));
        }
        return None;
    }
    // Obsolete zones (RFC 5322 section 4.3).
    match z.to_ascii_uppercase().as_str() {
        "UT" | "UTC" | "GMT" | "Z" => Some(0),
        "EST" => Some(-5 * 3600),
        "EDT" => Some(-4 * 3600),
        "CST" => Some(-6 * 3600),
        "CDT" => Some(-5 * 3600),
        "MST" => Some(-7 * 3600),
        "MDT" => Some(-6 * 3600),
        "PST" => Some(-8 * 3600),
        "PDT" => Some(-7 * 3600),
        _ => None,
    }
}

/// Parse an RFC 5322 date-time into seconds since the Unix epoch (UTC).
/// Accepts an optional day name, optional seconds, two or four digit years, and a trailing
/// comment such as `(UTC)`.
pub fn parse_date(value: &str) -> Option<i64> {
    let v = strip_comments(value);
    let v = v.trim();
    let v = match v.split_once(',') {
        Some((_, r)) => r.trim(),
        None => v,
    };
    let mut it = v.split_whitespace();
    let day: i64 = it.next()?.parse().ok()?;
    let mon = month(it.next()?)?;
    let mut year: i64 = it.next()?.parse().ok()?;
    if year < 50 {
        year += 2000;
    } else if year < 100 {
        year += 1900;
    }
    let time = it.next()?;
    let mut tp = time.split(':');
    let h: i64 = tp.next()?.parse().ok()?;
    let mi: i64 = tp.next()?.parse().ok()?;
    let s: i64 = tp.next().map_or(Some(0), |x| x.parse().ok())?;
    let zone = it.next().and_then(zone_seconds).unwrap_or(0);
    if !(1..=31).contains(&day) || h > 23 || mi > 59 || s > 60 || !(1900..=2200).contains(&year) {
        return None;
    }
    Some(days_from_civil(year, mon, day) * 86_400 + h * 3600 + mi * 60 + s - zone)
}

/// Format epoch seconds as `2026-11-03 10:00:00 UTC`.
pub fn format_utc(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let rem = t.rem_euclid(86_400);
    // civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}
