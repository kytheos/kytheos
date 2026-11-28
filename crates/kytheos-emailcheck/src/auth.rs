//! SPF, DKIM, DMARC and DMARC alignment, read from Authentication-Results (RFC 8601).
//!
//! We never verify a signature or query DNS: we report what the receiving server recorded.
//! When no result is recorded the check says "not assessed" (status `error`), never a guess.

use crate::authres::{
    parse_authentication_results, parse_dkim_signature, parse_received_spf, AuthResults,
    DkimSignature,
};
use crate::dom;
use crate::parse::Mailbox;
use crate::Ctx;
use kytheos_core::{Check, Severity, Status};

const RFC7208: &str = "https://www.rfc-editor.org/rfc/rfc7208#section-8";
const RFC6376: &str = "https://www.rfc-editor.org/rfc/rfc6376#section-6";
const RFC7489: &str = "https://www.rfc-editor.org/rfc/rfc7489#section-3";

#[derive(Debug, Clone)]
pub struct Spf {
    pub result: String,
    /// The domain SPF was checked for (MAIL FROM, or HELO when the sender was empty).
    pub domain: Option<String>,
    pub source: &'static str,
    pub shown: String,
}

#[derive(Debug, Clone)]
pub struct Dkim {
    pub result: String,
    pub domain: Option<String>,
    pub selector: Option<String>,
    pub shown: String,
}

#[derive(Debug, Clone)]
pub struct Dmarc {
    pub result: String,
    pub header_from: Option<String>,
    pub shown: String,
}

/// What the headers say about authentication.
#[derive(Debug, Default)]
pub struct AuthView {
    /// The authserv-id of the Authentication-Results we read (the topmost one).
    pub authserv_id: Option<String>,
    /// Other authserv-ids found further down (added by earlier servers).
    pub other_ids: Vec<String>,
    pub spf: Option<Spf>,
    pub dkim: Vec<Dkim>,
    pub dmarc: Option<Dmarc>,
    /// DKIM-Signature headers present, whatever their result.
    pub signatures: Vec<DkimSignature>,
}

fn shown(m: &crate::authres::MethodResult) -> String {
    let mut s = format!("{}={}", m.method, m.result);
    for (k, v) in &m.props {
        s.push(' ');
        s.push_str(k);
        s.push('=');
        s.push_str(v);
    }
    s
}

pub fn analyse(ctx: &Ctx) -> AuthView {
    let mut view = AuthView::default();
    let parsed: Vec<AuthResults> = ctx
        .all("authentication-results")
        .iter()
        .filter_map(|h| parse_authentication_results(&h.value))
        .collect();
    if let Some(top) = parsed.first() {
        view.authserv_id = Some(top.authserv_id.clone());
        for other in &parsed[1..] {
            if other.authserv_id != top.authserv_id && !view.other_ids.contains(&other.authserv_id)
            {
                view.other_ids.push(other.authserv_id.clone());
            }
        }
        // Read every header from the same server (a provider may add several).
        for ar in parsed.iter().filter(|a| a.authserv_id == top.authserv_id) {
            for m in &ar.results {
                match m.method.as_str() {
                    "spf" if view.spf.is_none() => {
                        let domain = m
                            .prop("smtp.mailfrom")
                            .map(dom::domain_of)
                            .or_else(|| m.prop("smtp.helo").map(dom::domain_of))
                            .or_else(|| ctx.return_path_domain());
                        view.spf = Some(Spf {
                            result: m.result.clone(),
                            domain: domain.filter(|d| !d.is_empty()).map(|d| dom::ascii(&d)),
                            source: "Authentication-Results",
                            shown: shown(m),
                        });
                    }
                    "dkim" => {
                        let domain = m
                            .prop("header.d")
                            .map(str::to_string)
                            .or_else(|| m.prop("header.i").map(dom::domain_of));
                        view.dkim.push(Dkim {
                            result: m.result.clone(),
                            domain: domain.filter(|d| !d.is_empty()).map(|d| dom::ascii(&d)),
                            selector: m.prop("header.s").map(str::to_string),
                            shown: shown(m),
                        });
                    }
                    "dmarc" if view.dmarc.is_none() => {
                        view.dmarc = Some(Dmarc {
                            result: m.result.clone(),
                            header_from: m.prop("header.from").map(dom::ascii),
                            shown: shown(m),
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    // Fallback for SPF: the Received-SPF header (RFC 7208 section 9.1).
    if view.spf.is_none() {
        if let Some((result, ef)) = ctx
            .all("received-spf")
            .iter()
            .find_map(|h| parse_received_spf(&h.value))
        {
            let domain = ef
                .map(|e| dom::domain_of(&e))
                .or_else(|| ctx.return_path_domain());
            view.spf = Some(Spf {
                shown: format!("Received-SPF: {result}"),
                result,
                domain: domain.filter(|d| !d.is_empty()).map(|d| dom::ascii(&d)),
                source: "Received-SPF",
            });
        }
    }
    view.signatures = ctx
        .all("dkim-signature")
        .iter()
        .filter_map(|h| parse_dkim_signature(&h.value))
        .collect();
    view
}

fn source_label(view: &AuthView) -> String {
    match &view.authserv_id {
        Some(id) => format!("Authentication-Results (RFC 8601), added by {id}"),
        None => "Authentication-Results (RFC 8601)".to_string(),
    }
}

fn not_assessed(id: &str, title: &str, what: &str, reference: &str, fix: &str) -> Check {
    Check::new(
        id,
        title,
        Status::Error,
        Severity::Medium,
        format!(
            "Not assessed: these headers have no {what} result, so we cannot say if it passed."
        ),
    )
    .evidence("Authentication-Results (RFC 8601)", "no result found")
    .fix(fix)
    .reference(reference)
}

const GET_FULL: &str =
    "Copy the full headers from the message as it arrived in the inbox (in Gmail choose Show original, in Outlook open Message properties), including the Authentication-Results line.";

pub fn spf(view: &AuthView) -> Check {
    let title = "SPF result";
    let Some(spf) = &view.spf else {
        return not_assessed("email.spf", title, "SPF", RFC7208, GET_FULL);
    };
    let (status, severity, summary, fix): (Status, Severity, String, Option<&str>) =
        match spf.result.as_str() {
            "pass" => (
                Status::Pass,
                Severity::High,
                "SPF passed: the sending server is allowed to send for the envelope domain."
                    .to_string(),
                None,
            ),
            "fail" | "hardfail" => (
                Status::Fail,
                Severity::High,
                "SPF failed: the sending server is not allowed to send for the envelope domain."
                    .to_string(),
                Some("Treat this message as unverified. If you own the domain, add the sending server to its SPF record (RFC 7208) or stop sending from servers it does not list."),
            ),
            "softfail" => (
                Status::Warn,
                Severity::High,
                "SPF soft failed: the domain says this server is probably not allowed to send."
                    .to_string(),
                Some("Treat this message with caution. If you own the domain, list the sending server in its SPF record and move from ~all to -all once every sender is listed."),
            ),
            "neutral" | "none" => (
                Status::Warn,
                Severity::Medium,
                format!("SPF gave no verdict ({}): the domain does not say if this server may send.", spf.result),
                Some("If you own the domain, publish an SPF record that lists your senders and ends in -all or ~all."),
            ),
            "temperror" | "permerror" => (
                Status::Warn,
                Severity::Medium,
                format!("SPF could not be evaluated ({}): the domain's record is broken or DNS failed.", spf.result),
                Some("If you own the domain, fix the SPF record (RFC 7208 allows at most 10 DNS lookups and one record)."),
            ),
            other => (
                Status::Info,
                Severity::Info,
                format!("The server recorded an SPF result we do not grade: {other}."),
                None,
            ),
        };
    let mut c = Check::new("email.spf", title, status, severity, summary)
        .evidence(format!("{} (RFC 8601)", spf.source), spf.shown.clone())
        .reference(RFC7208);
    if let Some(d) = &spf.domain {
        c = c.evidence("SPF checked domain (envelope sender)", d.clone());
    }
    if let Some(f) = fix {
        c = c.fix(f);
    }
    c
}

pub fn dkim(view: &AuthView) -> Check {
    let title = "DKIM result";
    if view.dkim.is_empty() {
        let mut c = not_assessed("email.dkim", title, "DKIM", RFC6376, GET_FULL);
        for s in &view.signatures {
            c = c.evidence(
                "DKIM-Signature header (RFC 6376), not verified",
                format!("d={} s={} a={}", s.domain, s.selector, s.algorithm),
            );
        }
        if !view.signatures.is_empty() {
            c.summary = "Not assessed: a DKIM signature is present, but a signature cannot be verified from headers alone and no server result was recorded.".to_string();
        }
        return c;
    }
    let passed = view.dkim.iter().any(|d| d.result == "pass");
    let failed = view.dkim.iter().any(|d| d.result == "fail");
    let (status, summary, fix) = if passed {
        (
            Status::Pass,
            "DKIM passed: at least one signature matched the message.".to_string(),
            None,
        )
    } else if failed {
        (
            Status::Fail,
            "DKIM failed: a signature is present but does not match the message, so it was changed after signing or the signature is forged.".to_string(),
            Some("Treat this message as unverified. If you own the domain, check that no gateway rewrites mail after signing and that the DNS key matches the selector."),
        )
    } else if view.dkim.iter().all(|d| d.result == "none") {
        (
            Status::Warn,
            "The message is not DKIM signed.".to_string(),
            Some("If you own the domain, turn on DKIM signing at your mail provider (RFC 6376) and publish the key it gives you."),
        )
    } else {
        (
            Status::Warn,
            "DKIM could not be confirmed: the server recorded no pass.".to_string(),
            Some("If you own the domain, check the DKIM record in DNS for the selector shown."),
        )
    };
    let mut c =
        Check::new("email.dkim", title, status, Severity::Medium, summary).reference(RFC6376);
    for d in &view.dkim {
        c = c.evidence(source_label(view), d.shown.clone());
    }
    if let Some(f) = fix {
        c = c.fix(f);
    }
    c
}

pub fn dmarc(view: &AuthView) -> Check {
    let title = "DMARC result";
    let Some(d) = &view.dmarc else {
        return not_assessed("email.dmarc", title, "DMARC", RFC7489, GET_FULL);
    };
    let (status, severity, summary, fix): (Status, Severity, String, Option<&str>) =
        match d.result.as_str() {
            "pass" => (
                Status::Pass,
                Severity::High,
                "DMARC passed: the From domain is backed by an aligned SPF or DKIM pass.".to_string(),
                None,
            ),
            "fail" => (
                Status::Fail,
                Severity::High,
                "DMARC failed: neither SPF nor DKIM passed for the domain shown in From. This is how spoofed mail looks.".to_string(),
                Some("Do not trust this message. If you own the domain, make SPF or DKIM pass for the From domain and publish a DMARC policy of quarantine or reject (RFC 7489)."),
            ),
            "none" => (
                Status::Warn,
                Severity::Medium,
                "The From domain has no DMARC policy, so receivers cannot tell if this message is genuine.".to_string(),
                Some("If you own the domain, publish a DMARC record at _dmarc.<your domain> (start with p=none and reports, then move to quarantine and reject)."),
            ),
            "bestguesspass" => (
                Status::Warn,
                Severity::Medium,
                "DMARC best guess pass: the domain has no DMARC record; the server only guessed from SPF or DKIM.".to_string(),
                Some("If you own the domain, publish a DMARC record."),
            ),
            "temperror" | "permerror" => (
                Status::Warn,
                Severity::Medium,
                format!("DMARC could not be evaluated ({}): the policy record is broken or DNS failed.", d.result),
                Some("If you own the domain, fix the DMARC record at _dmarc.<your domain>."),
            ),
            other => (
                Status::Info,
                Severity::Info,
                format!("The server recorded a DMARC result we do not grade: {other}."),
                None,
            ),
        };
    let mut c = Check::new("email.dmarc", title, status, severity, summary)
        .evidence(source_label(view), d.shown.clone())
        .reference(RFC7489);
    if let Some(f) = fix {
        c = c.fix(f);
    }
    c
}

/// DMARC alignment of the From domain with the authenticated SPF and DKIM domains
/// (RFC 7489 section 3.1). Reports whether the message would align in strict and relaxed mode.
pub struct Alignment {
    pub check: Check,
    /// True when an authenticated identifier aligns (relaxed or strict).
    pub aligned: bool,
    /// True when an aligned DKIM pass exists.
    pub dkim_aligned: bool,
}

fn align_kind(from: &str, other: &str) -> Option<&'static str> {
    if from == other {
        Some("strict")
    } else if dom::org(from) == dom::org(other) {
        Some("relaxed")
    } else {
        None
    }
}

pub fn alignment(view: &AuthView, from: Option<&Mailbox>) -> Alignment {
    let title = "DMARC alignment of the From domain";
    let id = "email.dmarc_alignment";
    let Some(from) = from else {
        return Alignment {
            check: Check::new(
                id,
                title,
                Status::Error,
                Severity::High,
                "Not assessed: no readable From address, so alignment cannot be checked.",
            )
            .evidence("From", "missing or unreadable")
            .reference(RFC7489),
            aligned: false,
            dkim_aligned: false,
        };
    };
    let from_dom = dom::ascii(&from.domain);
    let mut ev: Vec<(String, String)> = vec![("From domain (RFC 5322)".into(), from_dom.clone())];
    let mut best: Option<&'static str> = None;
    let mut dkim_best: Option<&'static str> = None;
    let mut known_any = false;
    let mut any_pass = false;
    let mut unknown_domain = false;

    if let Some(spf) = &view.spf {
        known_any = true;
        if spf.result == "pass" {
            any_pass = true;
            match &spf.domain {
                Some(d) => match align_kind(&from_dom, d) {
                    Some(k) => {
                        ev.push((
                            "SPF pass, envelope domain".into(),
                            format!("{d}, aligned ({k})"),
                        ));
                        best = best_of(best, k);
                    }
                    None => ev.push((
                        "SPF pass, envelope domain".into(),
                        format!("{d}, not aligned with {from_dom}"),
                    )),
                },
                None => unknown_domain = true,
            }
        } else {
            ev.push(("SPF".into(), format!("{}, cannot align", spf.result)));
        }
    }
    for d in &view.dkim {
        known_any = true;
        if d.result == "pass" {
            any_pass = true;
            match &d.domain {
                Some(dd) => match align_kind(&from_dom, dd) {
                    Some(k) => {
                        ev.push((
                            "DKIM pass, signing domain d=".into(),
                            format!("{dd}, aligned ({k})"),
                        ));
                        best = best_of(best, k);
                        dkim_best = best_of(dkim_best, k);
                    }
                    None => ev.push((
                        "DKIM pass, signing domain d=".into(),
                        format!("{dd}, not aligned with {from_dom}"),
                    )),
                },
                None => unknown_domain = true,
            }
        } else {
            ev.push(("DKIM".into(), format!("{}, cannot align", d.result)));
        }
    }
    let dmarc_result = view.dmarc.as_ref().map(|d| d.result.as_str());
    if let Some(d) = &view.dmarc {
        if let Some(hf) = &d.header_from {
            if *hf != from_dom {
                ev.push((
                    "DMARC header.from differs from From".into(),
                    format!("{hf} vs {from_dom}"),
                ));
            }
        }
    }

    let (status, severity, summary, fix, aligned): (Status, Severity, String, Option<&str>, bool) =
        match best {
            Some("strict") => (
                Status::Pass,
                Severity::High,
                "An authenticated SPF or DKIM domain matches the From domain exactly (aligned in strict and relaxed mode).".into(),
                None,
                true,
            ),
            Some(_) => {
                ev.push((
                    "Mode".into(),
                    "Aligned only in relaxed mode (same organisational domain). It would fail if the domain's DMARC record sets adkim=s or aspf=s; the record is not in the headers, so we cannot tell.".into(),
                ));
                (
                    Status::Pass,
                    Severity::High,
                    "An authenticated SPF or DKIM domain shares the organisational domain with From (aligned in relaxed mode, the DMARC default).".into(),
                    None,
                    true,
                )
            }
            None if !known_any => (
                Status::Error,
                Severity::High,
                "Not assessed: no SPF or DKIM result in these headers, so alignment cannot be checked.".into(),
                Some(GET_FULL),
                false,
            ),
            None if !any_pass => (
                Status::Fail,
                Severity::High,
                "Nothing authenticated for the From domain: neither SPF nor DKIM passed, so DMARC cannot pass.".into(),
                Some("Do not trust the sender shown. If you own the domain, make SPF or DKIM pass with your own domain (RFC 7489 section 3.1)."),
                false,
            ),
            None if unknown_domain => (
                Status::Error,
                Severity::High,
                "Not assessed: a pass was recorded but the headers do not say which domain it was for.".into(),
                Some(GET_FULL),
                false,
            ),
            None => (
                Status::Fail,
                Severity::High,
                "SPF or DKIM passed, but for a different domain than the one shown in From. That is a common spoofing pattern: the sender authenticates its own domain and shows yours.".into(),
                Some("Do not trust the sender shown. If you own the From domain, sign mail with DKIM using d= set to your domain, and make the envelope sender use your domain."),
                false,
            ),
        };
    // The receiver's own DMARC verdict is better informed than our short suffix list: say so
    // instead of contradicting it.
    let (status, severity, summary, fix) = if !aligned
        && status == Status::Fail
        && dmarc_result == Some("pass")
    {
        ev.push(("Receiver verdict".into(), "dmarc=pass was recorded".into()));
        (
            Status::Info,
            Severity::Info,
            "We found no alignment, but the receiving server recorded dmarc=pass; it may use the full Public Suffix List or an ARC or local policy override. Not confirmed from headers alone.".into(),
            None,
        )
    } else {
        (status, severity, summary, fix)
    };
    let mut c = Check::new(id, title, status, severity, summary).reference(RFC7489);
    for (s, o) in ev {
        c = c.evidence(s, o);
    }
    if let Some(f) = fix {
        c = c.fix(f);
    }
    Alignment {
        check: c,
        aligned,
        dkim_aligned: dkim_best.is_some(),
    }
}

fn best_of(cur: Option<&'static str>, new: &'static str) -> Option<&'static str> {
    match (cur, new) {
        (Some("strict"), _) | (_, "strict") => Some("strict"),
        _ => Some(new),
    }
}

/// Where the results came from and how far to trust them (RFC 8601 sections 5 and 7).
pub fn trust(view: &AuthView, topmost_received_by: Option<&str>) -> Option<Check> {
    let id = view.authserv_id.as_ref()?;
    let mut c = Check::new(
        "email.auth_trust",
        "Who recorded the authentication results",
        Status::Info,
        Severity::Info,
        format!("The results above were added by {id}. They are only as trustworthy as that server: a sender can write a fake Authentication-Results line, and only your own mail provider strips such lines (RFC 8601 section 5). Not confirmed from headers alone."),
    )
    .evidence("Authentication-Results authserv-id", id.clone())
    .reference("https://www.rfc-editor.org/rfc/rfc8601#section-5");
    if let Some(by) = topmost_received_by {
        c = c.evidence("Topmost Received, by", by.to_string());
    }
    if !view.other_ids.is_empty() {
        c = c.evidence(
            "Other Authentication-Results from",
            view.other_ids.join(", "),
        );
        c.summary.push_str(" More than one server added results; only the topmost, from your own provider, should be used.");
    }
    c = c.fix("Check that the authserv-id belongs to your own mail provider and matches the server that last received the message. Ignore results from other hosts.");
    Some(c)
}
