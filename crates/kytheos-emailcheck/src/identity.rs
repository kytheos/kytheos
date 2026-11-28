//! Who the message says it is from: From domain, display name, Reply-To and Return-Path.

use crate::dom;
use crate::parse::{parse_mailboxes, Mailbox};
use crate::Ctx;
use kytheos_core::{Check, Severity, Status};
use kytheos_guardian::brands::{self, How};
use kytheos_guardian::skeleton::{mixing, reads_as_latin, scripts, skeleton, Mixing};

const RFC5322_FROM: &str = "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.2";
const RFC5322_ADDR: &str = "https://www.rfc-editor.org/rfc/rfc5322#section-3.4";
const RFC5321_RP: &str = "https://www.rfc-editor.org/rfc/rfc5321#section-4.4";

fn shown(m: &Mailbox) -> String {
    if m.display.is_empty() {
        m.address()
    } else {
        format!("\"{}\" <{}>", m.display, m.address())
    }
}

// ---------- From domain: look-alike and homograph (RFC 5890, RFC 6532, UTS 39) ----------

pub fn from_domain(from: Option<&Mailbox>) -> Check {
    let id = "email.from_domain";
    let title = "Look-alike or homograph From domain";
    let reference = "https://www.rfc-editor.org/rfc/rfc6532";
    let Some(from) = from else {
        return Check::new(
            id,
            title,
            Status::Error,
            Severity::High,
            "Not assessed: no readable From address.",
        )
        .evidence("From", "missing or unreadable")
        .reference(reference);
    };
    let ascii = dom::ascii(&from.domain);
    let uni = dom::unicode(&from.domain);
    let mut c = Check::new(id, title, Status::Pass, Severity::High, "");
    c = c.evidence(
        "From domain",
        if uni == ascii {
            ascii.clone()
        } else {
            format!("{uni} ({ascii})")
        },
    );
    if !ascii.contains('.') {
        c.status = Status::Warn;
        c.summary = "The From domain has no dot, so it is not a normal internet domain.".into();
        return c
            .fix("Treat the sender as unverified.")
            .reference(reference);
    }
    if ascii.parse::<std::net::IpAddr>().is_ok() || from.domain.starts_with('[') {
        c.status = Status::Warn;
        c.summary = "The From address uses a bare IP address instead of a domain.".into();
        return c
            .fix("Treat the sender as unverified; real organisations send from a domain name.")
            .reference(reference);
    }
    // The brand's own addresses are fine.
    if let Some(b) = brands::official_brand(&ascii) {
        c.summary = format!("The From domain is one of {}'s own addresses.", b.name);
        return c.reference(reference);
    }
    let label = dom::brand_label(&ascii);
    // Writing systems in the registrable label (UTS 39 restriction levels).
    let labels_scripts = scripts(&label);
    if reads_as_latin(&label) {
        c.status = Status::Fail;
        c.summary = "The From domain is written in another alphabet but reads exactly like Latin letters (a homograph domain).".into();
        c = c.evidence("Writing systems", labels_scripts.join(", "));
        return c
            .fix("Do not trust this sender. Real brands rarely use look-alike letters in email domains; type the address yourself or use the official app.")
            .reference(reference);
    }
    match mixing(&label) {
        Mixing::Deceptive => {
            c.status = Status::Fail;
            c.summary = "The From domain mixes writing systems that look alike (for example Latin with Cyrillic or Greek), a known disguise.".into();
            c = c.evidence("Writing systems", labels_scripts.join(", "));
            return c
                .fix("Do not trust this sender; the domain is built to be mistaken for another.")
                .reference(reference);
        }
        Mixing::Unusual => {
            c.status = Status::Warn;
            c.summary = "The From domain mixes writing systems in an unusual way.".into();
            c = c.evidence("Writing systems", labels_scripts.join(", "));
            return c
                .fix("Check the sender through another channel before acting on this message.")
                .reference(reference);
        }
        Mixing::Normal | Mixing::None => {}
    }
    // Names that imitate a known brand.
    let labels: Vec<&str> = ascii.split('.').collect();
    if let Some(imp) = brands::match_label(&label) {
        let (status, severity, what) = match &imp.how {
            How::LookAlike => (
                Status::Fail,
                Severity::High,
                "reads the same as".to_string(),
            ),
            How::Typo => (
                Status::Warn,
                Severity::High,
                "is one letter away from".to_string(),
            ),
            How::SameName => (Status::Warn, Severity::High, "uses the name of".to_string()),
            How::BrandPlusWord(w) => (
                Status::Warn,
                Severity::Medium,
                format!("adds the word \"{w}\" to the name of"),
            ),
            How::BrandPlusOther => (
                Status::Info,
                Severity::Low,
                "contains the name of".to_string(),
            ),
            How::Subdomain => (
                Status::Warn,
                Severity::High,
                "carries the name of".to_string(),
            ),
        };
        c.status = status;
        c.severity = severity;
        c.summary = format!(
            "The From domain {what} {} but is not one of its own addresses.",
            imp.brand.name
        );
        c = c.evidence("Imitated brand", imp.brand.name.to_string());
        if status != Status::Info {
            c = c.fix(format!(
                "Do not click links or open attachments. Contact {} through its official website or app instead.",
                imp.brand.name
            ));
        }
        return c.reference(reference);
    }
    // Brand name in a subdomain of someone else's domain: paypal.com.example.net
    if labels.len() > 2 {
        let reg_len = ascii.len() - dom::org(&ascii).len();
        let prefix = &ascii[..reg_len.saturating_sub(1)];
        let pl: Vec<&str> = prefix.split('.').filter(|p| !p.is_empty()).collect();
        if let Some(imp) = brands::match_subdomain(&pl) {
            c.status = Status::Warn;
            c.summary = format!(
                "The From domain puts the name {} in front of another organisation's domain.",
                imp.brand.name
            );
            c = c.evidence("Imitated brand", imp.brand.name.to_string());
            return c
                .fix("Look at the end of the domain, not the start: the owner is the last two parts. Do not trust this sender.")
                .reference(reference);
        }
    }
    if from.domain.is_ascii() && !ascii.split('.').any(|l| l.starts_with("xn--")) {
        c.summary = "No look-alike signs against the brand names we know. This compares only with a built-in brand list; it cannot know your own domain.".into();
    } else {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "The From domain uses an internationalised name in one writing system. That is normal for organisations in many countries; no look-alike of a known brand found.".into();
        c = c.evidence("Writing systems", labels_scripts.join(", "));
    }
    c.reference(reference)
}

// ---------- Display name (RFC 5322 section 3.4, RFC 2047) ----------

fn hidden_chars(s: &str) -> Vec<String> {
    s.chars()
        .filter(|c| {
            matches!(*c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}' | '\u{061C}')
                || (c.is_control() && !c.is_whitespace())
        })
        .map(|c| format!("U+{:04X}", c as u32))
        .collect()
}

/// An address-like word (`name@host.tld`) inside free text.
fn embedded_address(s: &str) -> Option<String> {
    s.split(|c: char| c.is_whitespace() || "<>()[]\",;:'".contains(c))
        .find(|w| {
            let w = w.trim_matches('.');
            match w.split_once('@') {
                Some((l, d)) => {
                    !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.')
                }
                None => false,
            }
        })
        .map(|w| w.trim_matches('.').to_lowercase())
}

/// A known brand named in the display name (words as they read, so `PayPa1` counts).
fn brand_in(display: &str) -> Option<(&'static brands::Brand, bool)> {
    let words: Vec<String> = display
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    let whole = skeleton(&words.concat());
    for b in brands::BRANDS {
        let name_skel = skeleton(&b.name.split_whitespace().collect::<String>());
        let tokens: Vec<(&str, String)> = b
            .tokens
            .iter()
            .filter(|t| t.len() >= 4)
            .map(|t| (*t, skeleton(t)))
            .collect();
        if whole == name_skel || tokens.iter().any(|(_, s)| *s == whole) {
            return Some((b, true));
        }
        for start in 0..words.len() {
            for len in 1..=4.min(words.len() - start) {
                let w = skeleton(&words[start..start + len].concat());
                if w.len() >= 4 && (w == name_skel || tokens.iter().any(|(_, s)| *s == w)) {
                    return Some((b, false));
                }
            }
        }
    }
    None
}

pub fn display_name(from: Option<&Mailbox>) -> Check {
    let id = "email.display_name";
    let title = "Display name matches the real address";
    let Some(from) = from else {
        return Check::new(
            id,
            title,
            Status::Error,
            Severity::High,
            "Not assessed: no readable From address.",
        )
        .evidence("From", "missing or unreadable")
        .reference(RFC5322_ADDR);
    };
    let mut c = Check::new(id, title, Status::Pass, Severity::High, "").reference(RFC5322_ADDR);
    c = c.evidence("From (decoded, RFC 2047)", shown(from));
    if from.display.is_empty() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "There is no display name; only the address is shown.".into();
        return c;
    }
    let actual = dom::ascii(&from.domain);
    let actual_org = dom::org(&actual);
    let mut problems: Vec<(Status, Severity, String)> = Vec::new();
    let mut fix: Vec<&str> = Vec::new();

    if let Some(addr) = embedded_address(&from.display) {
        let shown_dom = dom::ascii(&dom::domain_of(&addr));
        if dom::org(&shown_dom) != actual_org || addr != from.address().to_lowercase() {
            let same_org = dom::org(&shown_dom) == actual_org;
            if !same_org {
                problems.push((
                    Status::Fail,
                    Severity::High,
                    format!("The display name contains the address {addr}, but the message really comes from {}.", from.address()),
                ));
                fix.push("Many mail apps show only the display name. Look at the real address behind it and ignore the name.");
            }
        }
    }
    if let Some((brand, exact)) = brand_in(&from.display) {
        let own = brands::official_brand(&actual).is_some_and(|b| b == brand);
        if !own {
            let (st, sv) = if exact {
                (Status::Fail, Severity::High)
            } else {
                (Status::Warn, Severity::Medium)
            };
            problems.push((
                st,
                sv,
                format!("The display name names {}, but the address is on {actual}, which is not one of its own domains.", brand.name),
            ));
            fix.push(
                "Check the sender through the brand's official website or app, not the message.",
            );
        }
    }
    let hidden = hidden_chars(&from.display);
    if !hidden.is_empty() {
        problems.push((
            Status::Warn,
            Severity::Medium,
            "The display name contains invisible or direction-changing characters.".into(),
        ));
        c = c.evidence("Hidden characters in display name", hidden.join(" "));
        fix.push("Invisible characters are used to hide or reorder text; treat the sender as unverified.");
    }
    // A display name that mixes alphabets in one word (Latin with Cyrillic or Greek).
    for w in from.display.split_whitespace() {
        let core: String = w.chars().filter(|c| c.is_alphabetic()).collect();
        if core.chars().count() >= 3 && mixing(&core) == Mixing::Deceptive {
            problems.push((
                Status::Warn,
                Severity::Medium,
                format!("The display name word \"{core}\" mixes alphabets that look alike."),
            ));
            fix.push("Look-alike letters can spell a trusted name with other characters; check the address instead.");
            break;
        }
    }
    if from.display_undecodable {
        c = c.evidence(
            "Encoded display name",
            "uses a character set we could not read",
        );
    }
    if problems.is_empty() {
        c.summary = "The display name does not contain another address or a known brand that the real address does not own.".into();
        return c;
    }
    // Strongest first.
    problems.sort_by(|a, b| {
        (b.0 == Status::Fail)
            .cmp(&(a.0 == Status::Fail))
            .then(b.1.cmp(&a.1))
    });
    c.status = problems[0].0;
    c.severity = problems[0].1;
    c.summary = problems
        .iter()
        .map(|p| p.2.clone())
        .collect::<Vec<_>>()
        .join(" ");
    fix.dedup();
    c.fix(fix.join(" "))
}

// ---------- Reply-To (RFC 5322 section 3.6.2) ----------

pub fn reply_to(ctx: &Ctx, from: Option<&Mailbox>) -> Check {
    let id = "email.reply_to";
    let title = "Reply-To matches From";
    let mut c = Check::new(id, title, Status::Pass, Severity::Medium, "").reference(RFC5322_FROM);
    let rts: Vec<Mailbox> = ctx
        .all("reply-to")
        .iter()
        .flat_map(|h| parse_mailboxes(&h.value))
        .collect();
    if rts.is_empty() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "There is no Reply-To, so replies go to the From address.".into();
        return c;
    }
    let Some(from) = from else {
        c.status = Status::Error;
        c.summary = "Not assessed: no readable From address to compare with.".into();
        return c;
    };
    let from_org = dom::org(&from.domain);
    c = c.evidence("From", from.address());
    let mut mismatch = Vec::new();
    let mut lookalike = Vec::new();
    for r in &rts {
        c = c.evidence("Reply-To", r.address());
        let r_org = dom::org(&r.domain);
        if r_org != from_org {
            mismatch.push(r.address());
            let (rl, fl) = (dom::brand_label(&r.domain), dom::brand_label(&from.domain));
            if rl != fl && skeleton(&rl) == skeleton(&fl) {
                lookalike.push(r.address());
            }
        }
    }
    if mismatch.is_empty() {
        c.summary = "Replies go to the same organisation that sent the message.".into();
    } else if !lookalike.is_empty() {
        c.status = Status::Fail;
        c.severity = Severity::High;
        c.summary = "Replies go to a look-alike of the From domain, not to the sender.".into();
        c = c.fix("Do not reply. Contact the sender with an address you already know.");
    } else if ctx.first("list-id").is_some() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "Reply-To is on another domain, which mailing lists commonly do. Not confirmed from headers alone.".into();
    } else {
        c.status = Status::Warn;
        c.summary = "Replies go to a different domain than the one that sent the message. Scammers use this to move the conversation to their own mailbox.".into();
        c = c.fix("Before you reply, check that the Reply-To address is really one the sender uses. Prefer a new message to an address you already know.");
    }
    c
}

// ---------- Return-Path (RFC 5321 section 4.4) ----------

pub fn return_path(ctx: &Ctx, from: Option<&Mailbox>, aligned: bool) -> Check {
    let id = "email.return_path";
    let title = "Return-Path matches From";
    let mut c = Check::new(id, title, Status::Pass, Severity::Low, "").reference(RFC5321_RP);
    let rps = ctx.all("return-path");
    if rps.is_empty() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "No Return-Path in these headers. The receiving server adds it at delivery, so it may have been cut when the headers were copied.".into();
        return c;
    }
    if rps.len() > 1 {
        c.status = Status::Warn;
        c.summary = "There is more than one Return-Path. Only the final delivery server adds one (RFC 5321 section 4.4), so extra ones were added by someone else.".into();
        c = c.fix("Treat the sender as unverified and check the Received lines for where the extra header came from.");
        for r in &rps {
            c = c.evidence("Return-Path", r.value.clone());
        }
        return c;
    }
    let raw = rps[0].value.trim();
    c = c.evidence("Return-Path", raw.to_string());
    let mbs = parse_mailboxes(raw);
    let Some(rp) = mbs.first() else {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "The Return-Path is empty (<>), which is how bounce messages are sent.".into();
        return c;
    };
    let Some(from) = from else {
        c.status = Status::Error;
        c.summary = "Not assessed: no readable From address to compare with.".into();
        return c;
    };
    if dom::org(&rp.domain) == dom::org(&from.domain) {
        c.summary = "The envelope sender is on the same organisation as From.".into();
    } else if aligned {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "The envelope sender is on another domain, which is normal for mail sent through a bulk or cloud mail service; DMARC still aligned.".into();
    } else {
        c.status = Status::Warn;
        c.summary = "The envelope sender is on a different domain than From, and nothing else aligned the From domain.".into();
        c = c.fix("Treat the sender as unverified. If you own the From domain, send through a service that signs with your own domain.");
    }
    c.evidence("From", from.address())
}
