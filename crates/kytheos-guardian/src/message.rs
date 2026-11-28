//! Message checks: scam patterns in a text, SMS, chat or email body, plus
//! every link in it. Matching is on known phrases (English and common
//! Hinglish) at word boundaries, so the evidence is always the exact words
//! found. The message is never stored: it lives only for this call.

use crate::link::{self, check_link, LinkResult};
use crate::patterns::{self, Cat, LANGS, NORMALISED, PHRASE_SCRIPT};
use crate::{any_incomplete, sort_checks, Env, Verdict};
use futures::future::join_all;
use kytheos_core::net::{Http, Resolver};
use kytheos_core::{Check, Severity, Status};
use serde::Serialize;
use std::fmt;

pub const MAX_MESSAGE_CHARS: usize = 5_000;
/// Links checked per message; more are counted, not checked.
pub const MAX_LINKS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageError {
    Empty,
    TooLong,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageError::Empty => f.write_str("Paste the message you received."),
            MessageError::TooLong => write!(
                f,
                "That message is longer than {MAX_MESSAGE_CHARS} characters. Paste the part with the request or the link."
            ),
        }
    }
}

impl std::error::Error for MessageError {}

#[derive(Debug, Clone, Serialize)]
pub struct MessageResult {
    pub kind: &'static str,
    pub engine_version: &'static str,
    pub verdict: Verdict,
    pub incomplete: bool,
    /// Length of the message checked. The text itself is not returned.
    pub characters: usize,
    pub checks: Vec<Check>,
    pub links: Vec<LinkResult>,
    /// Links found beyond the first five, not checked.
    pub links_not_checked: usize,
}

/// UPI handles seen in payment requests (`name@ybl`).
const UPI_HANDLES: &[&str] = &[
    "upi",
    "ybl",
    "ibl",
    "axl",
    "okaxis",
    "okhdfcbank",
    "oksbi",
    "okicici",
    "paytm",
    "apl",
    "yapl",
    "ptyes",
    "ptaxis",
    "pthdfc",
    "ptsbi",
    "axisbank",
    "icici",
    "sbi",
    "hdfcbank",
    "kotak",
    "fbl",
];
/// Endings accepted for bare domains (`sbi-kyc.xyz/a`) when no RDAP directory is loaded.
const COMMON_TLDS: &[&str] = &[
    "com", "net", "org", "in", "co", "io", "ai", "app", "info", "biz", "xyz", "online", "site",
    "store", "tech", "live", "me", "cc", "us", "ae", "sg", "uk", "top", "shop", "club", "vip",
    "icu", "link", "click", "cn", "ru",
];

fn normalise(text: &str) -> String {
    patterns::normalise(text)
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric()
}

/// Byte offsets of `phrase` in `text` at word boundaries.
#[cfg(test)]
fn find_word(text: &str, phrase: &str) -> Option<usize> {
    find_from(text, phrase, false)
}

/// Like [`find_word`]; with `stem`, the phrase may be followed by more letters (word endings).
#[cfg(test)]
fn find_from(text: &str, phrase: &str, stem: bool) -> Option<usize> {
    if phrase.is_empty() {
        return None;
    }
    // Scripts written without spaces (Chinese, Japanese, Thai ...) have no word
    // boundaries to check on that side of the phrase.
    let free_start = phrase.chars().next().is_some_and(unspaced_script);
    let free_end = phrase.chars().next_back().is_some_and(unspaced_script);
    let mut from = 0;
    while let Some(i) = text[from..].find(phrase) {
        let start = from + i;
        let end = start + phrase.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        let ok_before = free_start || before.is_none_or(|c| !is_word_char(c));
        let ok_after = stem || free_end || after.is_none_or(|c| !is_word_char(c));
        if ok_before && ok_after {
            return Some(start);
        }
        from = start + phrase.chars().next().map_or(1, char::len_utf8);
    }
    None
}

/// A short excerpt around a match, for evidence.
fn snippet(text: &str, at: usize, len: usize) -> String {
    let start = text[..at]
        .char_indices()
        .rev()
        .nth(30)
        .map_or(0, |(i, _)| i);
    let end = text[at + len..]
        .char_indices()
        .nth(30)
        .map_or(text.len(), |(i, _)| at + len + i);
    let mut s = text[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if start > 0 {
        s.insert(0, '…');
    }
    if end < text.len() {
        s.push('…');
    }
    s
}

/// Phrases from `list` found in `text`, with an excerpt for each (at most three).
/// One phrase found in a text, after the word boundary check.
#[derive(Debug, Clone, Copy)]
struct Hit {
    start: usize,
    end: usize,
    li: usize,
    ci: usize,
    pi: usize,
}

fn boundary_ok(text: &str, start: usize, end: usize, phrase: &str, stem: bool) -> bool {
    let free_start = phrase.chars().next().is_some_and(unspaced_script);
    let free_end = phrase.chars().next_back().is_some_and(unspaced_script);
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    (free_start || before.is_none_or(|c| !is_word_char(c)))
        && (stem || free_end || after.is_none_or(|c| !is_word_char(c)))
}

/// Every phrase of every language and pattern found in `text`. Phrase by
/// phrase substring search is fast enough here (well under a millisecond for a
/// full message) and, unlike an automaton, costs nothing to set up when a new
/// Worker instance starts.
fn scan(text: &str, cats: &[Cat]) -> Vec<Hit> {
    scan_with(text, cats, false)
}

/// [`scan`]; with `every`, all occurrences of each phrase rather than the first.
fn scan_with(text: &str, cats: &[Cat], every: bool) -> Vec<Hit> {
    let wanted: Vec<usize> = cats.iter().map(|c| patterns::cat_index(*c)).collect();
    let present = patterns::text_scripts(text);
    let mut hits = Vec::new();
    for (li, lang) in NORMALISED.iter().enumerate() {
        let stem = LANGS[li].stems;
        for (ci, list) in lang.iter().enumerate() {
            if !wanted.contains(&ci) {
                continue;
            }
            for (pi, p) in list.iter().enumerate() {
                // Skip phrases in a writing system the message does not use.
                if !present.contains(&PHRASE_SCRIPT[li][ci][pi]) {
                    continue;
                }
                let mut from = 0;
                while let Some(i) = text[from..].find(p.as_str()) {
                    let start = from + i;
                    let end = start + p.len();
                    if boundary_ok(text, start, end, p, stem) {
                        hits.push(Hit {
                            start,
                            end,
                            li,
                            ci,
                            pi,
                        });
                        if !every {
                            break;
                        }
                    }
                    from = start + p.chars().next().map_or(1, char::len_utf8);
                }
            }
        }
    }
    hits
}

/// Phrases of one pattern found in `text` (at most three, longest first where
/// they overlap), each with an excerpt. Labelled with the language unless English.
fn found(hits: &[Hit], text: &str, cat: Cat) -> Vec<(String, String)> {
    let ci = patterns::cat_index(cat);
    let mut mine: Vec<&Hit> = hits.iter().filter(|h| h.ci == ci).collect();
    mine.sort_by_key(|h| (h.start, std::cmp::Reverse(h.end - h.start)));
    let mut chosen: Vec<&Hit> = Vec::new();
    for h in mine {
        if chosen.iter().any(|c| c.start <= h.start && h.end <= c.end) {
            continue;
        }
        chosen.push(h);
        if chosen.len() == 3 {
            break;
        }
    }
    chosen
        .into_iter()
        .map(|h| {
            let lang = &LANGS[h.li];
            let phrase = lang.list(cat)[h.pi];
            let label = if lang.name == "English" {
                phrase.to_string()
            } else {
                format!("{phrase}, {}", lang.name)
            };
            (label, snippet(text, h.start, h.end - h.start))
        })
        .collect()
}

fn sentences(text: &str) -> impl Iterator<Item = &str> {
    text.split(['.', '!', '?', '\n', ';', '。', '！', '？', '؟', '।', '；'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Clauses of a sentence, so a negation applies only to its own clause:
/// "do not share this OTP with anyone else, send the OTP only to me" is two clauses.
fn clauses(sentence: &str) -> Vec<&str> {
    /// Punctuation that separates clauses in any language.
    const MARKS: &[char] = &[',', '，', '、', '،'];
    /// Conjunctions that start a new clause (English, Spanish, Portuguese, French,
    /// German, Italian, Russian, Turkish, Indonesian, Hindi, Vietnamese).
    const WORDS: &[&str] = &[
        " but ",
        " and then ",
        " then ",
        " and ",
        " however ",
        " y ",
        " pero ",
        " e ",
        " mas ",
        " et ",
        " mais ",
        " und ",
        " aber ",
        " ed ",
        " ma ",
        " и ",
        " но ",
        " ve ",
        " ama ",
        " dan ",
        " tapi ",
        " और ",
        " लेकिन ",
        " va ",
        " nhung ",
    ];
    // One pass: punctuation splits anywhere, conjunctions are only checked at spaces.
    let mut out = Vec::new();
    let mut start = 0;
    let mut iter = sentence.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        if MARKS.contains(&c) {
            out.push(&sentence[start..i]);
            start = i + c.len_utf8();
        } else if c == ' ' {
            if let Some(w) = WORDS.iter().find(|w| sentence[i..].starts_with(*w)) {
                out.push(&sentence[start..i]);
                start = i + w.len() - 1; // keep the trailing space out of the word
                while iter.peek().is_some_and(|(j, _)| *j < start) {
                    iter.next();
                }
            }
        }
    }
    out.push(&sentence[start..]);
    out.into_iter()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect()
}

/// Sentences that ask for a code or password. The code may be named anywhere in
/// the sentence ("I sent you an OTP by mistake, share it with me"); the request
/// must sit in a clause that is not negated, so genuine OTP texts that say
/// "do not share it" are not flagged.
fn code_requests(text: &str) -> Vec<(String, String)> {
    // One pass over the whole message; matches are placed in sentences and
    // clauses by position.
    let hits = scan_with(
        text,
        &[Cat::CodeTerms, Cat::RequestVerbs, Cat::Negations],
        true,
    );
    let term = patterns::cat_index(Cat::CodeTerms);
    let verb = patterns::cat_index(Cat::RequestVerbs);
    let neg = patterns::cat_index(Cat::Negations);
    if !hits.iter().any(|h| h.ci == term) {
        return Vec::new();
    }
    let base = text.as_ptr() as usize;
    let mut out = Vec::new();
    for s in sentences(text) {
        let s_start = s.as_ptr() as usize - base;
        let s_end = s_start + s.len();
        let Some(t) = hits
            .iter()
            .filter(|h| h.ci == term && h.start >= s_start && h.end <= s_end)
            .min_by_key(|h| h.start)
        else {
            continue;
        };
        let asked = clauses(s).into_iter().any(|c| {
            let start = c.as_ptr() as usize - base;
            let end = start + c.len();
            let inside = |h: &&Hit| h.start >= start && h.end <= end;
            hits.iter().filter(inside).any(|h| h.ci == verb)
                && !hits.iter().filter(inside).any(|h| h.ci == neg)
        });
        if asked {
            let phrase = LANGS[t.li].list(Cat::CodeTerms)[t.pi];
            let excerpt: String = s.chars().take(140).collect();
            out.push((phrase.to_string(), excerpt));
            if out.len() == 3 {
                break;
            }
        }
    }
    out
}

/// UPI IDs such as `name@ybl` (not email addresses: the handle has no dot).
fn upi_ids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in text.split_whitespace() {
        let tok = tok.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '@' && c != '.' && c != '_' && c != '-'
        });
        let Some((name, handle)) = tok.split_once('@') else {
            continue;
        };
        let name_ok = name.len() >= 2
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
        if name_ok && UPI_HANDLES.contains(&handle) && !out.contains(&tok.to_string()) {
            out.push(tok.to_string());
        }
    }
    out
}

/// Money amounts such as `rs 500`, `rs.500`, `₹500`, `inr 500`, `aed 99`.
fn amounts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in [
        "rs.", "rs ", "rs", "₹", "inr ", "inr", "aed ", "aed", "sgd ", "sgd",
    ] {
        let mut from = 0;
        while let Some(i) = text[from..].find(prefix) {
            let start = from + i;
            let after = &text[start + prefix.len()..];
            let digits: String = after
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == ',' || *c == '.')
                .collect();
            let before_ok = text[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
            if before_ok && digits.chars().any(|c| c.is_ascii_digit()) {
                let a = format!("{}{}", prefix.trim(), digits.trim_end_matches(['.', ',']));
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            from = start + prefix.len();
        }
    }
    out.truncate(3);
    out
}

/// Links in the message, in order, without duplicates.
/// Sentence punctuation that never appears in a link: full width CJK forms,
/// Arabic comma and question mark, Devanagari danda. ASCII punctuation can be
/// part of a link (`?token=`, `[2001:db8::1]`), so it is only trimmed from the ends.
const LINK_BREAKS: &str = "\u{3002}\u{3001}\u{ff0c}\u{ff01}\u{ff1f}\u{300c}\u{300d}\u{300e}\u{300f}\u{ff08}\u{ff09}\u{3010}\u{3011}\u{060c}\u{061f}\u{0964}";

fn is_link_break(c: char) -> bool {
    c.is_whitespace() || LINK_BREAKS.contains(c)
}

/// Trim punctuation that wraps a link in prose: quotes, commas, full stops and
/// closing brackets that have no opening partner inside the link.
fn trim_wrapping(tok: &str) -> &str {
    let mut t = tok.trim_start_matches(|c: char| "([{<\"'\u{201c}\u{2018}*".contains(c));
    loop {
        let before = t;
        t = t.trim_end_matches(|c: char| ".,;:!?\"'\u{201d}\u{2019}*>".contains(c));
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            if t.ends_with(close) && t.matches(open).count() < t.matches(close).count() {
                t = &t[..t.len() - close.len_utf8()];
            }
        }
        if t == before {
            return t;
        }
    }
}

/// The ending of a host is acceptable for a bare domain: a known ending, ASCII
/// letters or an internationalised one (`xn--p1ai` for `.рф`).
fn plausible_tld(tld: &str, known_tld: &dyn Fn(&str) -> bool) -> bool {
    let shaped = (tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
        || (tld.starts_with("xn--") && tld.len() > 4);
    shaped && known_tld(tld)
}

/// Writing systems used without spaces between words. Text in these scripts
/// right after a link's path is the next word, not part of the link.
fn unspaced_script(c: char) -> bool {
    use unicode_script::{Script, UnicodeScript};
    matches!(
        c.script(),
        Script::Han
            | Script::Hiragana
            | Script::Katakana
            | Script::Hangul
            | Script::Thai
            | Script::Lao
            | Script::Khmer
            | Script::Myanmar
    )
}

/// Drop prose glued to the end of a link's path (`/a查看` keeps `/a`). Only a
/// trailing run is cut, so genuine paths such as `/下载/agent.apk` are kept.
fn cut_glued_path(tok: &str) -> &str {
    let after_scheme = tok.find("://").map_or(0, |i| i + 3);
    let Some(slash) = tok[after_scheme..].find('/') else {
        return tok;
    };
    let path_start = after_scheme + slash;
    let trimmed = tok.trim_end_matches(unspaced_script);
    // A run that starts a path segment (`/下载`) is part of the link, not prose.
    if trimmed.len() > path_start && !trimmed.ends_with('/') {
        trimmed
    } else {
        tok
    }
}

/// Parse one candidate. In languages written without spaces a link often runs
/// straight into the next word (`x.com查看`), so when the whole token does not
/// end in a known ending, the trailing non-ASCII run is dropped and it is tried again.
fn parse_candidate(tok: &str, explicit: bool, known_tld: &dyn Fn(&str) -> bool) -> Option<String> {
    let tok = cut_glued_path(tok);
    let mut tries = vec![tok];
    let trimmed = tok.trim_end_matches(|c: char| !c.is_ascii());
    if trimmed.len() < tok.len() && trimmed.len() >= 4 {
        // Prose in an unspaced script glued to a bare host (`example.com查看`) would
        // otherwise be read as part of a punycode ending: try without it first. Paths
        // (`/下载`) are handled by `cut_glued_path`, and a genuine ending in a spaced
        // script (`.рф`) keeps its original order.
        let after_scheme = tok.find("://").map_or(tok, |i| &tok[i + 3..]);
        let host_only = !after_scheme.contains('/');
        if host_only && tok.chars().next_back().is_some_and(unspaced_script) {
            tries.insert(0, trimmed);
        } else {
            tries.push(trimmed);
        }
    }
    for t in tries {
        let t = t.trim_end_matches(['.', ':']);
        let Ok(url) = link::parse(t) else { continue };
        let Some(host) = url.host_str() else { continue };
        let is_ip = matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)));
        let tld = host.rsplit('.').next().unwrap_or_default();
        // An explicit link may use any well formed ending, including an
        // internationalised one (`.рф` is `xn--p1ai`).
        let shaped = (tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
            || (tld.starts_with("xn--") && tld.len() > 4);
        if is_ip || plausible_tld(tld, known_tld) || (explicit && shaped) {
            return Some(url.as_str().to_string());
        }
    }
    None
}

/// Links in the message, in order, without duplicates. Works for text in any
/// language: links are found by their scheme or `www.` even when glued to
/// surrounding words, and bare domains are accepted only with a known ending.
/// Split a token where another link starts (`https://a.com/x,https://b.xyz`), so links
/// joined by punctuation are each checked. Punctuation inside one link is kept.
fn split_at_schemes(tok: &str) -> Vec<&str> {
    let lower = tok.to_ascii_lowercase();
    let mut starts: Vec<usize> = ["https://", "http://"]
        .iter()
        .flat_map(|m| lower.match_indices(m).map(|(i, _)| i))
        .filter(|&i| i > 0)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let mut pieces = Vec::with_capacity(starts.len() + 1);
    let mut from = 0;
    for i in starts {
        pieces.push(&tok[from..i]);
        from = i;
    }
    pieces.push(&tok[from..]);
    pieces.into_iter().filter(|p| !p.is_empty()).collect()
}

pub fn extract_links(text: &str, known_tld: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in text
        .split(is_link_break)
        .filter(|t| !t.is_empty())
        .flat_map(split_at_schemes)
    {
        let lower = tok.to_ascii_lowercase();
        // A scheme or www. inside a token glued to other words: start there.
        let start = ["https://", "http://", "www."]
            .iter()
            .filter_map(|m| lower.find(m))
            .min();
        let (tok, explicit) = match start {
            Some(i) => (&tok[i..], true),
            None => (tok, false),
        };
        let tok = trim_wrapping(tok);
        if tok.chars().count() < 4 {
            continue;
        }
        // A bare domain needs a dot and no @ (emails and UPI IDs are not links).
        if !explicit && (tok.contains('@') || !tok.contains('.')) {
            continue;
        }
        // Prose in an unspaced script glued before a bare host (`点击example.com`).
        // The same text can also be a genuine mixed-script name (`漢google.com` is
        // `xn--google-o35n.com`), so both readings are checked, the host alone
        // first; checking only the ASCII part would let a look-alike name hide
        // behind an official one.
        let glued = (!explicit)
            .then(|| tok.trim_start_matches(unspaced_script))
            .filter(|rest| rest.len() < tok.len())
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()));
        let readings = [
            glued.and_then(|rest| parse_candidate(rest, false, known_tld)),
            parse_candidate(tok, explicit, known_tld),
        ];
        for s in readings.into_iter().flatten() {
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

struct Signals {
    code: Vec<(String, String)>,
    remote: Vec<(String, String)>,
    screen: Vec<(String, String)>,
    authority: Vec<(String, String)>,
    video: Vec<(String, String)>,
    kyc: Vec<(String, String)>,
    delivery: Vec<(String, String)>,
    prize: Vec<(String, String)>,
    job: Vec<(String, String)>,
    investment: Vec<(String, String)>,
    payment: Vec<(String, String)>,
    upi: Vec<String>,
    amounts: Vec<String>,
    urgency: Vec<(String, String)>,
    secrecy: Vec<(String, String)>,
}

/// Patterns scanned over the whole message (codes, verbs and negations are
/// checked sentence by sentence in [`code_requests`]).
const MESSAGE_CATS: &[Cat] = &[
    Cat::Remote,
    Cat::Screen,
    Cat::Authority,
    Cat::Video,
    Cat::Account,
    Cat::Delivery,
    Cat::Prize,
    Cat::Job,
    Cat::Investment,
    Cat::Payment,
    Cat::Urgency,
    Cat::Secrecy,
];

fn signals(text: &str) -> Signals {
    let hits = scan(text, MESSAGE_CATS);
    Signals {
        code: code_requests(text),
        remote: found(&hits, text, Cat::Remote),
        screen: found(&hits, text, Cat::Screen),
        authority: found(&hits, text, Cat::Authority),
        video: found(&hits, text, Cat::Video),
        kyc: found(&hits, text, Cat::Account),
        delivery: found(&hits, text, Cat::Delivery),
        prize: found(&hits, text, Cat::Prize),
        job: found(&hits, text, Cat::Job),
        investment: found(&hits, text, Cat::Investment),
        payment: found(&hits, text, Cat::Payment),
        upi: upi_ids(text),
        amounts: amounts(text),
        urgency: found(&hits, text, Cat::Urgency),
        secrecy: found(&hits, text, Cat::Secrecy),
    }
}

fn with_evidence(mut c: Check, items: &[(String, String)]) -> Check {
    for (phrase, excerpt) in items {
        c = c.evidence(format!("Message: \"{phrase}\""), excerpt);
    }
    c
}

/// Turn signals into checks. `unofficial_link` is true when the message links
/// somewhere other than a known official address.
fn pattern_checks(s: &Signals, unofficial_link: bool) -> Vec<Check> {
    let mut checks = Vec::new();
    let pays = !s.payment.is_empty() || !s.upi.is_empty();
    let urgent = !s.urgency.is_empty();

    if !s.code.is_empty() {
        checks.push(with_evidence(
            Check::new("message.code_request", "Asks for a code or password", Status::Fail, Severity::Critical,
                "The message asks you to share a one time code, PIN, CVV or password.")
                .fix("Never share an OTP, PIN, CVV or password with anyone, including people who say they are from your bank, the police or a company. Real organisations never ask for them."),
            &s.code,
        ));
    }
    if !s.remote.is_empty() {
        checks.push(with_evidence(
            Check::new("message.remote_access", "Remote access or app file", Status::Fail, Severity::Critical,
                "The message asks you to install a remote access app or an app file, which lets someone control your phone or computer.")
                .fix("Do not install it. If you already did, uninstall it, turn off the internet and call your bank on the number printed on your card."),
            &s.remote,
        ));
    } else if !s.screen.is_empty() {
        checks.push(with_evidence(
            Check::new("message.remote_access", "Screen sharing", Status::Fail, Severity::High,
                "The message asks you to share your screen, which shows codes and banking details to the other person.")
                .fix("Do not share your screen with anyone who contacted you."),
            &s.screen,
        ));
    }
    if !s.authority.is_empty() {
        let pressured =
            pays || !s.video.is_empty() || !s.secrecy.is_empty() || !s.remote.is_empty();
        let c = if pressured {
            Check::new("message.authority", "Fake officials", Status::Fail, Severity::Critical,
                "Someone claiming to be police, customs or another authority wants money, a video call or secrecy.")
                .fix("Hang up. Officials do not arrest people over video calls or ask for money to close a case. Call the police yourself on the official number.")
        } else {
            Check::new("message.authority", "Mentions police or officials", Status::Warn, Severity::Medium,
                "The message uses the name of police or an authority to create fear.")
                .fix("Contact the authority yourself through its official website or number, not the one in the message.")
        };
        let mut items = s.authority.clone();
        items.extend(s.video.iter().cloned());
        checks.push(with_evidence(c, &items));
    }
    if !s.kyc.is_empty() {
        let c = if unofficial_link || pays {
            Check::new("message.kyc", "Account or KYC threat", Status::Fail, Severity::High,
                "The message says your account or KYC needs action and sends you to a link or asks for payment.")
        } else {
            Check::new(
                "message.kyc",
                "Account or KYC threat",
                Status::Warn,
                if urgent {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "The message says your account or KYC needs action.",
            )
        };
        checks.push(with_evidence(
            c.fix("Banks do not block accounts by text message. Open your bank's official app, or call the number printed on your card."),
            &s.kyc,
        ));
    }
    if !s.delivery.is_empty() {
        let c = if pays {
            Check::new(
                "message.delivery",
                "Delivery fee",
                Status::Fail,
                Severity::High,
                "The message says a parcel is held and asks for a payment.",
            )
        } else if unofficial_link {
            Check::new(
                "message.delivery",
                "Parcel problem",
                Status::Warn,
                Severity::High,
                "The message says there is a problem with a parcel and sends you to a link.",
            )
        } else {
            Check::new(
                "message.delivery",
                "Parcel message",
                Status::Info,
                Severity::Low,
                "The message is about a parcel or delivery.",
            )
        };
        checks.push(with_evidence(
            c.fix("Track parcels only on the courier's official website or app, using the tracking number from your order."),
            &s.delivery,
        ));
    }
    if !s.prize.is_empty() {
        let c = if pays {
            Check::new(
                "message.prize",
                "Prize with a fee",
                Status::Fail,
                Severity::High,
                "The message offers a prize, reward or refund and asks for a payment first.",
            )
        } else {
            Check::new(
                "message.prize",
                "Prize, reward or refund",
                Status::Warn,
                if unofficial_link {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "The message offers a prize, reward or refund.",
            )
        };
        checks.push(with_evidence(
            c.fix("You never have to pay to receive a real prize or refund. Check rewards in the company's official app."),
            &s.prize,
        ));
    }
    if !s.job.is_empty() {
        let c = if pays {
            Check::new(
                "message.job",
                "Paid task job",
                Status::Fail,
                Severity::High,
                "The message offers easy online work and asks for money or a deposit.",
            )
        } else {
            Check::new(
                "message.job",
                "Easy online job",
                Status::Warn,
                Severity::Medium,
                "The message offers easy online work or daily earnings.",
            )
        };
        checks.push(with_evidence(
            c.fix("Real jobs do not pay you to like videos or ask you to deposit money to unlock earnings."),
            &s.job,
        ));
    }
    if !s.investment.is_empty() {
        let c = if pays {
            Check::new(
                "message.investment",
                "Investment with a deposit",
                Status::Fail,
                Severity::High,
                "The message promises investment returns and asks for money.",
            )
        } else {
            Check::new(
                "message.investment",
                "Investment promise",
                Status::Warn,
                Severity::Medium,
                "The message promises investment returns or trading tips.",
            )
        };
        checks.push(with_evidence(
            c.fix("Guaranteed returns do not exist. Invest only through a registered broker you found yourself."),
            &s.investment,
        ));
    }
    if pays {
        let mut c = Check::new(
            "message.payment",
            "Asks for money",
            Status::Info,
            Severity::Low,
            "The message asks you to pay, transfer or scan a code.",
        );
        for id in &s.upi {
            c = c.evidence("UPI ID", id);
        }
        for a in &s.amounts {
            c = c.evidence("Amount", a);
        }
        checks.push(with_evidence(c.fix("Before paying, confirm the request with the person or company through a number you already have."), &s.payment));
    }
    if urgent {
        checks.push(with_evidence(
            Check::new(
                "message.urgency",
                "Pressure to act fast",
                Status::Info,
                Severity::Low,
                "The message pushes you to act quickly, so you do not stop to check.",
            ),
            &s.urgency,
        ));
    }
    if !s.secrecy.is_empty() {
        checks.push(with_evidence(
            Check::new(
                "message.secrecy",
                "Asks for secrecy",
                Status::Warn,
                Severity::Medium,
                "The message tells you not to tell anyone, a common sign of a scam.",
            )
            .fix("Talk to someone you trust before doing anything."),
            &s.secrecy,
        ));
    }
    if checks.is_empty() {
        checks.push(Check::new(
            "message.patterns",
            "Scam patterns",
            Status::Pass,
            Severity::Info,
            "The text does not contain the scam patterns we look for.",
        ));
    }
    checks
}

/// Check a message and every link in it (up to [`MAX_LINKS`]).
pub async fn check_message<R: Resolver, H: Http>(
    text: &str,
    env: &Env<'_, R, H>,
) -> Result<MessageResult, MessageError> {
    let characters = text.chars().count();
    if text.trim().is_empty() {
        return Err(MessageError::Empty);
    }
    if characters > MAX_MESSAGE_CHARS {
        return Err(MessageError::TooLong);
    }
    let norm = normalise(text);

    let known_tld =
        |tld: &str| COMMON_TLDS.contains(&tld) || env.rdap.is_some_and(|b| b.has_tld(tld));
    let mut urls = extract_links(text, &known_tld);
    let links_not_checked = urls.len().saturating_sub(MAX_LINKS);
    urls.truncate(MAX_LINKS);
    let links: Vec<LinkResult> = join_all(urls.iter().map(|u| check_link(u, env)))
        .await
        .into_iter()
        .filter_map(Result::ok)
        .collect();

    let unofficial_link = links.iter().any(|l| !link::is_trusted_host(&l.host));
    let s = signals(&norm);
    let mut checks = pattern_checks(&s, unofficial_link);
    if links_not_checked > 0 {
        // Skipped links are not checked, so the answer is incomplete.
        checks.push(Check::new(
            "message.links",
            "Links not checked",
            Status::Error,
            Severity::Low,
            format!("The message has {links_not_checked} more links than we check. Paste them separately."),
        ));
    }
    sort_checks(&mut checks);

    let all = checks
        .iter()
        .chain(links.iter().flat_map(|l| l.checks.iter()));
    let verdict = Verdict::from_checks(all.clone());
    let incomplete = any_incomplete(all);
    Ok(MessageResult {
        kind: "guardian_message",
        engine_version: crate::ENGINE_VERSION,
        verdict,
        incomplete,
        characters,
        checks,
        links,
        links_not_checked,
    })
}

#[cfg(test)]
#[path = "message_tests.rs"]
mod tests;
