//! The delivery trail and suspicious header habits: Received chain (RFC 5321 section 4.4),
//! Message-ID (RFC 5322 section 3.6.4), mailer headers and header structure (RFC 5322 section 3.6).

use crate::dom::{self, IpClass};
use crate::parse::{format_utc, parse_date, parse_mailboxes, Mailbox};
use crate::Ctx;
use kytheos_core::{Check, Severity, Status};
use std::net::IpAddr;

const RFC5321_RECEIVED: &str = "https://www.rfc-editor.org/rfc/rfc5321#section-4.4";
const RFC5322_MSGID: &str = "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.4";
const RFC5322_FIELDS: &str = "https://www.rfc-editor.org/rfc/rfc5322#section-3.6";

/// Clock differences below this are normal between servers.
const HOP_SKEW_SECS: i64 = 300;
/// A Date header this far after the first server saw the message is not a clock slip.
const DATE_SKEW_SECS: i64 = 3600;
/// Ordinary mail passes a handful of servers; this many is unusual (a heuristic, not a rule).
const MANY_HOPS: usize = 20;
const LONG_TRANSIT_SECS: i64 = 7 * 86_400;

#[derive(Debug, Clone)]
pub struct Hop {
    pub from: Option<String>,
    pub by: Option<String>,
    pub time: Option<i64>,
    /// Addresses in square brackets in the from part, with their class; `None` when malformed.
    pub ips: Vec<(String, Option<IpClass>)>,
}

fn word_after<'a>(s: &'a str, lower: &str, key: &str) -> Option<&'a str> {
    let i = lower.find(key)? + key.len();
    s[i..]
        .split(|c: char| c.is_whitespace() || c == ';')
        .find(|w| !w.is_empty())
}

pub fn parse_hop(value: &str) -> Hop {
    let (body, date) = match value.rsplit_once(';') {
        Some((b, d)) => (b, Some(d)),
        None => (value, None),
    };
    // A leading space lets " by " match when the line starts with "by".
    let padded_body = format!(" {body}");
    let lower = padded_body.to_ascii_lowercase();
    let by_pos = lower.find(" by ");
    let from_part = match by_pos {
        Some(p) => &padded_body[..p],
        None => &padded_body[..],
    };
    let from = if lower.starts_with(" from ") {
        word_after(&padded_body, &lower, " from ").map(str::to_string)
    } else {
        None
    };
    let by = by_pos
        .and_then(|_| word_after(&padded_body, &lower, " by "))
        .map(str::to_string);
    let mut ips = Vec::new();
    let mut rest = from_part;
    while let Some(open) = rest.find('[') {
        let Some(close) = rest[open..].find(']') else {
            break;
        };
        let inner = rest[open + 1..open + close].trim();
        let candidate = inner
            .strip_prefix("IPv6:")
            .or_else(|| inner.strip_prefix("ipv6:"))
            .unwrap_or(inner);
        match candidate.parse::<IpAddr>() {
            Ok(ip) => ips.push((candidate.to_string(), Some(dom::classify(ip)))),
            Err(_) => {
                let dotted = candidate.split('.').count() == 4
                    && candidate.chars().all(|c| c.is_ascii_digit() || c == '.');
                if dotted {
                    ips.push((candidate.to_string(), None));
                }
            }
        }
        rest = &rest[open + close + 1..];
    }
    Hop {
        from,
        by,
        time: date.and_then(parse_date),
        ips,
    }
}

pub fn hops(ctx: &Ctx) -> Vec<Hop> {
    ctx.all("received")
        .iter()
        .map(|h| parse_hop(&h.value))
        .collect()
}

fn hop_label(h: &Hop) -> String {
    format!(
        "from {} by {}",
        h.from.as_deref().unwrap_or("?"),
        h.by.as_deref().unwrap_or("?")
    )
}

pub fn received_chain(hops: &[Hop]) -> Check {
    let id = "email.received_chain";
    let title = "Received chain";
    let mut c = Check::new(id, title, Status::Pass, Severity::Low, "").reference(RFC5321_RECEIVED);
    if hops.is_empty() {
        c.status = Status::Warn;
        c.summary = "There is no Received header. Every server that handles a message adds one (RFC 5321 section 4.4), so these headers are incomplete or were edited.".into();
        c = c.evidence("Received headers", "0");
        return c.fix("Copy the complete header block from the message as delivered. Do not trust a message whose trail is missing.");
    }
    c = c.evidence("Received headers", hops.len().to_string());
    if let Some(top) = hops.first() {
        c = c.evidence("Newest hop (your server)", hop_label(top));
    }
    if let Some(first) = hops.last() {
        if hops.len() > 1 {
            c = c.evidence("Oldest hop", hop_label(first));
        }
    }
    let unreadable = hops.iter().filter(|h| h.by.is_none()).count();
    if hops.len() >= MANY_HOPS {
        c.status = Status::Warn;
        c.summary = format!(
            "The message passed {} servers, which is unusual (ordinary mail passes a few; heuristic). It may have looped or been padded with fake lines.",
            hops.len()
        );
        c = c.fix("Check the oldest hops: lines added by the sender are not evidence of the real route. Only your own provider's topmost Received line can be trusted.");
    } else if unreadable > 0 {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = format!(
            "{} of {} Received lines are not in the standard form, so they were not read.",
            unreadable,
            hops.len()
        );
    } else {
        c.summary = format!("{} Received line(s) in the standard form.", hops.len());
    }
    c.evidence(
        "Trust",
        "Only the topmost Received line, added by your own server, is reliable; lower ones can be forged by the sender.",
    )
}

fn human(secs: i64) -> String {
    let secs = secs.abs();
    if secs >= 86_400 {
        format!("{} days", secs / 86_400)
    } else if secs >= 3600 {
        format!("{} hours", secs / 3600)
    } else {
        format!("{} minutes", secs / 60)
    }
}

pub fn received_time(ctx: &Ctx, hops: &[Hop]) -> Check {
    let id = "email.received_time";
    let title = "Time order of the Received chain";
    let mut c =
        Check::new(id, title, Status::Pass, Severity::Medium, "").reference(RFC5321_RECEIVED);
    // Oldest first.
    let timed: Vec<(&Hop, i64)> = hops
        .iter()
        .rev()
        .filter_map(|h| h.time.map(|t| (h, t)))
        .collect();
    let date = ctx.first("date").and_then(|h| parse_date(&h.value));
    if timed.len() < 2 && date.is_none() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary =
            "Not enough readable timestamps to compare. Not confirmed from headers alone.".into();
        return c;
    }
    let mut problems = Vec::new();
    for w in timed.windows(2) {
        let (a, ta) = w[0];
        let (b, tb) = w[1];
        if tb < ta - HOP_SKEW_SECS {
            problems.push(format!(
                "{} is stamped {} but the hop before it ({}) is stamped {}: {} earlier",
                hop_label(b),
                format_utc(tb),
                hop_label(a),
                format_utc(ta),
                human(ta - tb)
            ));
        }
    }
    if let (Some(d), Some((h, t))) = (date, timed.first()) {
        if d > t + DATE_SKEW_SECS {
            problems.push(format!(
                "The Date header ({}) is {} after the oldest server stamped the message ({}, {})",
                format_utc(d),
                human(d - t),
                format_utc(*t),
                hop_label(h)
            ));
        }
    }
    if let (Some((_, first)), Some((_, last))) = (timed.first(), timed.last()) {
        c = c.evidence(
            "Oldest to newest stamp",
            format!("{} to {}", format_utc(*first), format_utc(*last)),
        );
    }
    if problems.is_empty() {
        let transit = match (timed.first(), timed.last()) {
            (Some((_, a)), Some((_, b))) => b - a,
            _ => 0,
        };
        if transit > LONG_TRANSIT_SECS {
            c.status = Status::Info;
            c.severity = Severity::Info;
            c.summary = format!("The timestamps run in order, but delivery took {}. Not confirmed from headers alone why.", human(transit));
        } else {
            c.summary = "The timestamps run in order from the oldest to the newest server.".into();
        }
        return c;
    }
    c.status = Status::Warn;
    c.summary = "Timestamps go backwards: a later server is stamped earlier than a previous one, which real mail does not do beyond small clock drift. A Received line may be forged.".into();
    for p in problems {
        c = c.evidence("Time order", p);
    }
    c.fix("Do not rely on the route shown. Trust only your own provider's topmost Received line, and treat the message as unverified.")
}

pub fn received_ips(hops: &[Hop]) -> Check {
    let id = "email.received_ips";
    let title = "Server addresses in the Received chain";
    let mut c = Check::new(id, title, Status::Pass, Severity::Low, "").reference(RFC5321_RECEIVED);
    c = c.evidence("Received lines read", hops.len().to_string());
    let mut odd = Vec::new();
    let mut malformed = Vec::new();
    for (i, h) in hops.iter().enumerate() {
        for (ip, class) in &h.ips {
            match class {
                None => malformed.push(format!("{ip} ({})", hop_label(h))),
                Some(IpClass::Public) => {}
                Some(k) => odd.push((i, ip.clone(), *k, hop_label(h))),
            }
        }
    }
    if hops.iter().all(|h| h.ips.is_empty()) {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "No server addresses could be read from the Received lines. Not confirmed from headers alone.".into();
        return c;
    }
    if !malformed.is_empty() {
        c.status = Status::Warn;
        c.summary = "A Received line shows an address that is not a valid IP address, so the line was not produced by a normal mail server.".into();
        for m in malformed {
            c = c.evidence("Invalid address", m);
        }
        return c.fix("Treat the route shown as unreliable; trust only your provider's topmost Received line.");
    }
    if odd.is_empty() {
        c.summary = "Every address in the chain is a public internet address.".into();
        return c;
    }
    c.status = Status::Info;
    c.severity = Severity::Info;
    let oldest_odd = odd.iter().any(|(i, ..)| *i == hops.len() - 1);
    c.summary = if oldest_odd {
        "The oldest hop came from a private or local address. That is normal for mail sent from inside a network, a website or a script, but it hides the sender's real location. Not confirmed from headers alone.".into()
    } else {
        "Some hops use private or local addresses, which is normal for a provider's internal relays. Not confirmed from headers alone.".into()
    };
    for (_, ip, k, label) in odd {
        c = c.evidence(
            "Non-public address",
            format!("{ip}, {} ({label})", k.label()),
        );
    }
    c
}

// ---------- Message-ID (RFC 5322 section 3.6.4) ----------

pub fn message_id(ctx: &Ctx, from: Option<&Mailbox>) -> Check {
    let id = "email.message_id";
    let title = "Message-ID";
    let mut c = Check::new(id, title, Status::Pass, Severity::Low, "").reference(RFC5322_MSGID);
    let Some(h) = ctx.first("message-id") else {
        c.status = Status::Warn;
        c.summary = "There is no Message-ID. Mail servers add one when it is missing, so a message without one was likely made by a script or tool that bypasses normal mail software.".into();
        return c.evidence("Message-ID", "missing").fix("Treat the message with caution; ordinary mail apps and services always set a Message-ID (RFC 5322 section 3.6.4).");
    };
    let raw = h.value.trim();
    c = c.evidence("Message-ID", raw.to_string());
    let inner = raw.trim_start_matches('<').trim_end_matches('>');
    let Some((left, right)) = inner.rsplit_once('@') else {
        c.status = Status::Warn;
        c.summary = if inner.is_empty() {
            "The Message-ID is empty.".into()
        } else {
            "The Message-ID is not in the id-left@id-right form.".into()
        };
        return c.fix("Treat the message with caution; the sending software does not follow RFC 5322 section 3.6.4.");
    };
    let right = right.trim().trim_matches(['[', ']']).to_lowercase();
    if left.is_empty() || right.is_empty() {
        c.status = Status::Warn;
        c.summary = "The Message-ID has an empty part.".into();
        return c.fix("Treat the message with caution; the sending software does not follow RFC 5322 section 3.6.4.");
    }
    if right == "localhost" || !right.contains('.') {
        c.status = Status::Warn;
        c.summary = "The Message-ID domain is not a real internet name (it was built on a machine without a host name, typical of scripts).".into();
        return c.fix("Treat the message with caution.");
    }
    if let Some(from) = from {
        if dom::org(&right) != dom::org(&from.domain) {
            c.status = Status::Info;
            c.severity = Severity::Info;
            c.summary = "The Message-ID is made on a different domain than From. That is normal for mail sent through a cloud or bulk service. Not confirmed from headers alone.".into();
            return c.evidence(
                "Message-ID domain vs From domain",
                format!("{right} vs {}", dom::ascii(&from.domain)),
            );
        }
    }
    c.summary = "The Message-ID is well formed and made on the sender's own domain.".into();
    c
}

// ---------- Mailer headers ----------

/// Tools used to send phishing simulations or crafted mail. A match is a lead, not proof:
/// security teams use several of these on purpose.
const ATTACK_TOOLS: &[(&str, &str)] = &[
    ("gophish", "GoPhish phishing framework"),
    ("king phisher", "King Phisher phishing framework"),
    ("social-engineer toolkit", "Social-Engineer Toolkit"),
    ("setoolkit", "Social-Engineer Toolkit"),
    ("swaks", "Swaks SMTP test tool"),
    ("sendemail", "sendEmail command line tool"),
    ("evilginx", "Evilginx"),
    ("mass mailer", "mass mailing tool"),
    ("massmailer", "mass mailing tool"),
    ("mailer-daemon-spoof", "mail spoofing tool"),
    ("emkei", "Emkei fake mailer"),
    ("anonymailer", "anonymous mailer"),
];

/// Libraries and scripts that send mail from a website or a program. Common and often innocent.
const SCRIPT_MAILERS: &[(&str, &str)] = &[
    ("phpmailer", "PHPMailer"),
    ("swiftmailer", "SwiftMailer"),
    ("swift mailer", "Swift Mailer"),
    ("php/", "PHP mail()"),
    ("nodemailer", "Nodemailer"),
    ("pear mail", "PEAR Mail"),
    ("python-requests", "Python script"),
    ("microsoft cdo", "Microsoft CDO script"),
];

pub fn mailer(ctx: &Ctx) -> Check {
    let id = "email.mailer";
    let title = "Mailer and sending software headers";
    let mut c = Check::new(id, title, Status::Pass, Severity::Medium, "")
        .reference("https://www.rfc-editor.org/rfc/rfc5322#section-3.6.5");
    let mut attack: Vec<String> = Vec::new();
    let mut script: Vec<String> = Vec::new();
    let mut seen = false;
    for name in [
        "x-mailer",
        "user-agent",
        "x-mailer-info",
        "x-php-originating-script",
        "x-php-script",
        "x-gophish-contact",
        "x-gophish-signature",
    ] {
        for h in ctx.all(name) {
            seen = true;
            let v = h.value.to_ascii_lowercase();
            let hay = format!("{} {}", h.name.to_ascii_lowercase(), v);
            c = c.evidence(
                h.name.clone(),
                h.value.chars().take(120).collect::<String>(),
            );
            if let Some((_, label)) = ATTACK_TOOLS.iter().find(|(k, _)| hay.contains(k)) {
                attack.push((*label).to_string());
            } else if name.starts_with("x-php") {
                script.push("a PHP script on the sending server".to_string());
            } else if let Some((_, label)) = SCRIPT_MAILERS.iter().find(|(k, _)| v.contains(k)) {
                script.push((*label).to_string());
            }
        }
    }
    attack.dedup();
    script.dedup();
    if !attack.is_empty() {
        c.status = Status::Warn;
        c.summary = format!("The headers name a tool used for phishing campaigns or crafted mail: {}. Security teams also use these for training, so this is a lead, not proof.", attack.join(", "));
        return c.fix("Ask the sender through another channel whether this was an authorised test. If not, report it as phishing.");
    }
    if !script.is_empty() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = format!("The message was sent by {}. That is common for website forms and online shops and also for spam; not confirmed from headers alone.", script.join(", "));
        return c;
    }
    c.summary = if seen {
        "The sending software named is not on our list of phishing or crafted-mail tools.".into()
    } else {
        "No mailer headers found; that is normal for many services. None of our listed tools is named.".into()
    };
    c
}

// ---------- Header structure (RFC 5322 section 3.6) ----------

/// Fields that may appear at most once (RFC 5322 section 3.6, table).
const SINGLE: &[&str] = &[
    "from",
    "sender",
    "reply-to",
    "to",
    "cc",
    "bcc",
    "subject",
    "date",
    "message-id",
    "in-reply-to",
    "references",
];

pub fn structure(ctx: &Ctx) -> Check {
    let id = "email.header_structure";
    let title = "Header structure";
    let mut c = Check::new(id, title, Status::Pass, Severity::Medium, "").reference(RFC5322_FIELDS);
    let froms = ctx.all("from");
    let mut fail: Vec<String> = Vec::new();
    let mut warn: Vec<String> = Vec::new();
    let mut fix: Vec<&str> = Vec::new();
    if froms.is_empty() {
        fail.push("There is no From header, which RFC 5322 section 3.6 requires.".into());
        fix.push("Treat the message as unverified; real mail always has a From.");
    }
    if froms.len() > 1 {
        fail.push("There is more than one From header. Receivers may read a different one than your mail app shows, a known way to slip past DMARC (RFC 7489 section 6.6.1 leaves such messages to the receiver).".into());
        fix.push("Do not trust the sender shown.");
        for f in &froms {
            c = c.evidence("From", f.value.clone());
        }
    }
    if let Some(f) = froms.first() {
        let n = parse_mailboxes(&f.value).len();
        if n > 1 {
            warn.push(format!("The From header lists {n} addresses; then a Sender header is required (RFC 5322 section 3.6.2) and DMARC treats it as ambiguous."));
            fix.push("Treat the sender as unverified.");
        }
    }
    for name in SINGLE.iter().filter(|n| **n != "from") {
        let n = ctx.all(name).len();
        if n > 1 {
            warn.push(format!(
                "The {name} header appears {n} times; RFC 5322 section 3.6 allows one."
            ));
            c = c.evidence(format!("{name} count"), n.to_string());
        }
    }
    if ctx.first("date").is_none() {
        warn.push("There is no Date header (required by RFC 5322 section 3.6).".into());
    }
    if let Some(f) = froms.first() {
        c = c
            .evidence("From count", froms.len().to_string())
            .evidence("From", f.value.clone());
    }
    if !fail.is_empty() {
        c.status = Status::Fail;
        c.severity = Severity::High;
        fail.extend(warn);
        c.summary = fail.join(" ");
        return c.fix(fix.join(" "));
    }
    if !warn.is_empty() {
        c.status = Status::Warn;
        c.summary = warn.join(" ");
        if !fix.is_empty() {
            c = c.fix(fix.join(" "));
        } else {
            c = c.fix(
                "Treat the message with caution; ordinary mail software follows the header rules.",
            );
        }
        return c;
    }
    c.summary = "One From, one Date and no repeated single-use headers.".into();
    c
}
