//! Fixtures use example.com, example.net, example.org and RFC 5737 addresses only.

use super::*;
use crate::authres::{parse_authentication_results, parse_dkim_signature, parse_received_spf};
use crate::parse::{decode_encoded_words, parse_date, parse_headers, parse_mailboxes};
use kytheos_core::{Grade, Severity, Status};

fn check<'a>(r: &'a EmailResult, id: &str) -> &'a Check {
    r.report
        .checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("missing check {id}"))
}

fn run(text: &str) -> EmailResult {
    check_headers(text).unwrap_or_else(|e| panic!("{e}"))
}

const GOOD: &str = "Return-Path: <bounce@mail.example.com>\r\n\
Received: from mail.example.com (mail.example.com [198.51.100.10])\r\n\
\tby mx.example.net with ESMTPS id abc123\r\n\
\tfor <recipient@example.net>; Tue, 3 Nov 2026 10:00:05 +0000\r\n\
Received: from app01.example.com (app01.example.com [192.168.1.5])\r\n\
\tby mail.example.com with ESMTP id xyz; Tue, 3 Nov 2026 10:00:02 +0000\r\n\
Authentication-Results: mx.example.net;\r\n\
\tspf=pass smtp.mailfrom=bounce@mail.example.com;\r\n\
\tdkim=pass header.d=example.com header.s=sel1;\r\n\
\tdmarc=pass header.from=example.com\r\n\
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1;\r\n\
\th=from:to:subject; b=AAAA\r\n\
From: Example Support <support@example.com>\r\n\
To: recipient@example.net\r\n\
Subject: Your order SECRETSUBJECT\r\n\
Date: Tue, 3 Nov 2026 10:00:00 +0000\r\n\
Message-ID: <20261103100000.1234@example.com>\r\n\
X-Mailer: Example Mailer 4.2\r\n\
\r\n\
SECRETBODY: the body must never appear in a result.\r\n";

/// A message from `from` with the given Authentication-Results body and extra header lines.
fn msg(from: &str, auth: &str, extra: &str) -> String {
    format!(
        "Return-Path: <bounce@mail.example.com>\n\
Received: from mail.example.com (mail.example.com [198.51.100.10]) by mx.example.net with ESMTPS id a1; Tue, 3 Nov 2026 10:00:05 +0000\n\
Authentication-Results: mx.example.net; {auth}\n\
From: {from}\n\
Date: Tue, 3 Nov 2026 10:00:00 +0000\n\
Message-ID: <id1@example.com>\n\
{extra}"
    )
}

const PASS_ALL: &str = "spf=pass smtp.mailfrom=bounce@mail.example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com";

#[test]
fn a_genuine_message_has_no_problems() {
    let r = run(GOOD);
    for c in &r.report.checks {
        assert!(
            matches!(c.status, Status::Pass | Status::Info),
            "{} was {:?}: {}",
            c.id,
            c.status,
            c.summary
        );
    }
    assert_eq!(r.report.score.grade, Some(Grade::A));
    assert!(r.authentication_assessed);
    assert_eq!(r.received_hops, 2);
    assert_eq!(r.report.kind, "email-header-check");
    assert!(r.report.subject.contains("example.com"));
    // The oldest hop is private: info, not a failure.
    assert_eq!(check(&r, "email.received_ips").status, Status::Info);
    assert_eq!(check(&r, "email.dmarc_alignment").status, Status::Pass);
}

#[test]
fn the_body_and_private_headers_never_appear_in_the_result() {
    let r = run(GOOD);
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(!json.contains("SECRETBODY"));
    assert!(!json.contains("SECRETSUBJECT"));
    assert!(!json.contains("recipient@example.net"));
    assert!(json.contains("\"status\":\"pass\""));
}

#[test]
fn every_graded_check_has_evidence_and_failures_have_a_fix() {
    let bad = msg(
        "\"PayPal\" <x@example.net>",
        "spf=fail smtp.mailfrom=a@example.org; dkim=fail header.d=example.org; dmarc=fail header.from=example.net",
        "Reply-To: other@example.org\nX-Mailer: GoPhish\nFrom: second@example.org\n",
    );
    let r = run(&bad);
    for c in &r.report.checks {
        assert!(!c.evidence.is_empty(), "{} has no evidence", c.id);
        assert!(c.reference.is_some(), "{} has no reference", c.id);
        if matches!(c.status, Status::Fail | Status::Warn) {
            assert!(c.fix.is_some(), "{} has no fix", c.id);
        }
    }
    assert!(r.report.score.points < 50);
}

#[test]
fn input_limits_and_errors() {
    assert_eq!(check_headers("  \n ").err(), Some(HeaderError::Empty));
    assert_eq!(
        check_headers("just some words\nno header here").err(),
        Some(HeaderError::NoHeaders)
    );
    let big = format!("From: a@example.com\n{}", "X-Pad: aaaa\n".repeat(6000));
    assert!(big.len() > MAX_HEADER_BYTES);
    assert_eq!(check_headers(&big).err(), Some(HeaderError::TooLarge));
    assert_eq!(
        check_header_bytes(&vec![b'a'; MAX_HEADER_BYTES + 1]).err(),
        Some(HeaderError::TooLarge)
    );
    assert!(HeaderError::TooLarge.to_string().contains("64 KB"));
}

#[test]
fn bytes_in_an_old_8bit_encoding_are_read() {
    let mut bytes = b"From: Caf".to_vec();
    bytes.push(0xE9); // e acute in Windows-1252, invalid UTF-8
    bytes.extend_from_slice(b" <a@example.com>\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n");
    let r = check_header_bytes(&bytes).unwrap_or_else(|e| panic!("{e}"));
    let c = check(&r, "email.display_name");
    assert!(c.evidence[0].observed.contains("Caf\u{e9}"));
}

// ---------- SPF, DKIM, DMARC ----------

fn with_auth(auth: &str) -> EmailResult {
    run(&msg("Example <a@example.com>", auth, ""))
}

#[test]
fn spf_results_map_to_statuses() {
    let cases = [
        ("pass", Status::Pass),
        ("fail", Status::Fail),
        ("softfail", Status::Warn),
        ("neutral", Status::Warn),
        ("none", Status::Warn),
        ("temperror", Status::Warn),
        ("permerror", Status::Warn),
        ("policy", Status::Info),
    ];
    for (res, want) in cases {
        let r = with_auth(&format!(
            "spf={res} smtp.mailfrom=bounce@mail.example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
        ));
        assert_eq!(check(&r, "email.spf").status, want, "spf={res}");
    }
}

#[test]
fn dkim_results_map_to_statuses() {
    let base = |d: &str| {
        with_auth(&format!(
            "spf=pass smtp.mailfrom=bounce@mail.example.com; {d}; dmarc=pass header.from=example.com"
        ))
    };
    assert_eq!(
        check(&base("dkim=pass header.d=example.com"), "email.dkim").status,
        Status::Pass
    );
    assert_eq!(
        check(&base("dkim=fail header.d=example.com"), "email.dkim").status,
        Status::Fail
    );
    assert_eq!(check(&base("dkim=none"), "email.dkim").status, Status::Warn);
    assert_eq!(
        check(&base("dkim=neutral"), "email.dkim").status,
        Status::Warn
    );
    // One pass among several signatures is a pass.
    let two = base("dkim=fail header.d=example.org; dkim=pass header.d=example.com");
    assert_eq!(check(&two, "email.dkim").status, Status::Pass);
    assert_eq!(check(&two, "email.dkim").evidence.len(), 2);
}

#[test]
fn dmarc_results_map_to_statuses() {
    let base = |d: &str| {
        with_auth(&format!(
            "spf=pass smtp.mailfrom=bounce@mail.example.com; dkim=pass header.d=example.com; {d}"
        ))
    };
    assert_eq!(
        check(&base("dmarc=pass header.from=example.com"), "email.dmarc").status,
        Status::Pass
    );
    assert_eq!(
        check(&base("dmarc=fail header.from=example.com"), "email.dmarc").status,
        Status::Fail
    );
    assert_eq!(
        check(&base("dmarc=none header.from=example.com"), "email.dmarc").status,
        Status::Warn
    );
    assert_eq!(
        check(&base("dmarc=bestguesspass"), "email.dmarc").status,
        Status::Warn
    );
    assert_eq!(
        check(&base("dmarc=permerror"), "email.dmarc").status,
        Status::Warn
    );
}

#[test]
fn missing_authentication_results_are_not_assessed_and_withhold_the_grade() {
    let r = run("From: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n");
    for id in [
        "email.spf",
        "email.dkim",
        "email.dmarc",
        "email.dmarc_alignment",
    ] {
        assert_eq!(check(&r, id).status, Status::Error, "{id}");
    }
    assert!(!r.authentication_assessed);
    assert!(r.report.score.incomplete);
    assert_eq!(r.report.score.grade, None);
    assert!(check(&r, "email.dmarc").summary.contains("Not assessed"));
}

#[test]
fn a_dkim_signature_without_a_server_result_is_not_called_valid() {
    let r = run(
        "From: a@example.com\nDKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1; b=AAAA\n",
    );
    let c = check(&r, "email.dkim");
    assert_eq!(c.status, Status::Error);
    assert!(c.summary.contains("cannot be verified"));
    assert!(c
        .evidence
        .iter()
        .any(|e| e.observed.contains("d=example.com")));
}

#[test]
fn received_spf_header_is_a_fallback_for_spf() {
    let r = run("From: a@example.com\nReceived-SPF: fail (example.net: domain of bounce@example.org does not designate 198.51.100.7 as permitted sender) client-ip=198.51.100.7; envelope-from=bounce@example.org;\n");
    assert_eq!(check(&r, "email.spf").status, Status::Fail);
    assert!(check(&r, "email.spf")
        .evidence
        .iter()
        .any(|e| e.observed == "example.org"));
}

#[test]
fn only_the_topmost_authentication_results_are_graded_and_others_are_flagged() {
    let r = run("Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=a@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\nAuthentication-Results: forged.example.org; spf=fail smtp.mailfrom=a@example.com\nFrom: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n");
    assert_eq!(check(&r, "email.spf").status, Status::Pass);
    let t = check(&r, "email.auth_trust");
    assert_eq!(t.status, Status::Info);
    assert!(t
        .evidence
        .iter()
        .any(|e| e.observed.contains("forged.example.org")));
    assert!(
        t.summary.contains("only your own mail provider") || t.summary.contains("only the topmost")
    );
}

// ---------- alignment ----------

#[test]
fn authenticating_someone_elses_domain_is_not_aligned() {
    let r = run(&msg(
        "Example <a@example.com>",
        "spf=pass smtp.mailfrom=bounce@example.org; dkim=pass header.d=example.org; dmarc=fail header.from=example.com",
        "",
    ));
    let c = check(&r, "email.dmarc_alignment");
    assert_eq!(c.status, Status::Fail);
    assert!(c.summary.contains("different domain"));
    assert!(c.fix.is_some());
}

#[test]
fn relaxed_alignment_passes_with_a_strict_mode_note() {
    let r = run(&msg(
        "Example <a@example.com>",
        "spf=pass smtp.mailfrom=bounce@mail.example.com; dkim=none; dmarc=pass header.from=example.com",
        "",
    ));
    let c = check(&r, "email.dmarc_alignment");
    assert_eq!(c.status, Status::Pass);
    assert!(c
        .evidence
        .iter()
        .any(|e| e.observed.contains("relaxed mode only")
            || e.observed.contains("Aligned only in relaxed")));
}

#[test]
fn strict_alignment_by_dkim_is_a_clean_pass() {
    let r = run(&msg(
        "Example <a@example.com>",
        "spf=fail smtp.mailfrom=x@example.org; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
        "",
    ));
    let c = check(&r, "email.dmarc_alignment");
    assert_eq!(c.status, Status::Pass);
    assert!(c.summary.contains("exactly"));
}

#[test]
fn no_passes_means_nothing_authenticated() {
    let r = run(&msg(
        "Example <a@example.com>",
        "spf=fail smtp.mailfrom=bounce@example.org; dkim=none; dmarc=fail header.from=example.com",
        "",
    ));
    assert_eq!(check(&r, "email.dmarc_alignment").status, Status::Fail);
}

#[test]
fn a_receiver_dmarc_pass_we_cannot_reproduce_is_info_not_a_contradiction() {
    // Both domains share a suffix our short list does not know: we find no alignment.
    let r = run(&msg(
        "Example <a@example.com>",
        "spf=pass smtp.mailfrom=bounce@example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.com",
        "",
    ));
    let c = check(&r, "email.dmarc_alignment");
    assert_eq!(c.status, Status::Info);
    assert!(c.summary.contains("Not confirmed"));
}

#[test]
fn dmarc_header_from_that_differs_from_from_is_shown() {
    let r = run(&msg(
        "Example <a@example.com>",
        "spf=pass smtp.mailfrom=a@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.net",
        "",
    ));
    let c = check(&r, "email.dmarc_alignment");
    assert!(c
        .evidence
        .iter()
        .any(|e| e.source.contains("header.from differs")));
}

#[test]
fn an_unknown_pass_domain_is_not_guessed() {
    let r = run(&msg(
        "Example <a@example.com>",
        "dkim=pass; spf=none; dmarc=none",
        "",
    ));
    // dkim pass without header.d and no SPF pass: we cannot say which domain.
    assert_eq!(check(&r, "email.dmarc_alignment").status, Status::Error);
}

#[test]
fn two_part_suffixes_are_handled_for_alignment() {
    assert_eq!(dom::org("mail.example.co.uk"), "example.co.uk");
    assert_eq!(dom::org("a.b.example.com"), "example.com");
    let r = run(&msg(
        "Example <a@example.co.uk>",
        "spf=pass smtp.mailfrom=b@mail.example.co.uk; dkim=none; dmarc=pass header.from=example.co.uk",
        "",
    ));
    assert_eq!(check(&r, "email.dmarc_alignment").status, Status::Pass);
    // Different registrations under the same two-part suffix must not align.
    let r = run(&msg(
        "Example <a@example.co.uk>",
        "spf=pass smtp.mailfrom=b@other.co.uk; dkim=none; dmarc=fail header.from=example.co.uk",
        "",
    ));
    assert_eq!(check(&r, "email.dmarc_alignment").status, Status::Fail);
}

// ---------- Reply-To and Return-Path ----------

#[test]
fn reply_to_checks() {
    let on_same = run(&msg(
        "A <a@example.com>",
        PASS_ALL,
        "Reply-To: help@mail.example.com\n",
    ));
    assert_eq!(check(&on_same, "email.reply_to").status, Status::Pass);

    let none = run(&msg("A <a@example.com>", PASS_ALL, ""));
    assert_eq!(check(&none, "email.reply_to").status, Status::Info);

    let other = run(&msg(
        "A <a@example.com>",
        PASS_ALL,
        "Reply-To: Boss <boss@example.org>\n",
    ));
    let c = check(&other, "email.reply_to");
    assert_eq!(c.status, Status::Warn);
    assert!(c.fix.is_some());
    assert!(c.evidence.iter().any(|e| e.observed == "boss@example.org"));

    let list = run(&msg(
        "A <a@example.com>",
        PASS_ALL,
        "Reply-To: list@example.org\nList-Id: <news.example.org>\n",
    ));
    assert_eq!(check(&list, "email.reply_to").status, Status::Info);

    let look = run(&msg(
        "A <a@example.com>",
        PASS_ALL,
        "Reply-To: a@examp1e.net\n",
    ));
    assert_eq!(check(&look, "email.reply_to").status, Status::Fail);
}

#[test]
fn return_path_checks() {
    let r = run(&msg("A <a@example.com>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.return_path").status, Status::Pass);

    // Different domain but DMARC aligned through DKIM: info (bulk senders).
    let r = run(&msg(
        "A <a@example.com>",
        "spf=pass smtp.mailfrom=bounce@mail.example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
        "",
    ));
    assert_eq!(check(&r, "email.return_path").status, Status::Pass);

    let esp = "Return-Path: <b@esp.example.net>\nFrom: A <a@example.com>\nAuthentication-Results: mx.example.net; spf=pass smtp.mailfrom=b@esp.example.net; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n";
    let r = run(esp);
    assert_eq!(check(&r, "email.return_path").status, Status::Info);

    let bad = "Return-Path: <b@esp.example.net>\nFrom: A <a@example.com>\nAuthentication-Results: mx.example.net; spf=pass smtp.mailfrom=b@esp.example.net; dkim=none; dmarc=fail header.from=example.com\n";
    let r = run(bad);
    assert_eq!(check(&r, "email.return_path").status, Status::Warn);

    let null = run("Return-Path: <>\nFrom: A <a@example.com>\n");
    assert_eq!(check(&null, "email.return_path").status, Status::Info);

    let missing = run("From: A <a@example.com>\n");
    assert_eq!(check(&missing, "email.return_path").status, Status::Info);

    let dup = run(
        "Return-Path: <a@example.com>\nReturn-Path: <b@example.org>\nFrom: A <a@example.com>\n",
    );
    assert_eq!(check(&dup, "email.return_path").status, Status::Warn);
}

// ---------- display name ----------

#[test]
fn a_display_name_with_another_address_fails() {
    let r = run(&msg(
        "\"billing@example.org\" <x@example.net>",
        PASS_ALL,
        "",
    ));
    let c = check(&r, "email.display_name");
    assert_eq!(c.status, Status::Fail);
    assert!(c.summary.contains("billing@example.org"));
    assert!(c.summary.contains("x@example.net"));
    // Same domain in the name is not a trick.
    let ok = run(&msg(
        "\"billing@example.net\" <x@example.net>",
        PASS_ALL,
        "",
    ));
    assert_eq!(check(&ok, "email.display_name").status, Status::Pass);
}

#[test]
fn a_brand_in_the_display_name_must_match_the_address() {
    let r = run(&msg("\"PayPal\" <service@example.net>", PASS_ALL, ""));
    let c = check(&r, "email.display_name");
    assert_eq!(c.status, Status::Fail);
    assert!(c.summary.contains("PayPal"));

    let r = run(&msg(
        "PayPal Security Team <service@example.net>",
        PASS_ALL,
        "",
    ));
    assert_eq!(check(&r, "email.display_name").status, Status::Warn);

    // Look-alike spelling of the brand reads the same.
    let r = run(&msg("PayPa1 <service@example.net>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.display_name").status, Status::Fail);

    // The real thing is fine.
    let r = run(&msg("PayPal <service@paypal.com>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.display_name").status, Status::Pass);
    let r = run(&msg("PayPal <service@mail.paypal.com>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.display_name").status, Status::Pass);
}

#[test]
fn ordinary_display_names_pass() {
    for name in [
        "Example Support",
        "Jane Doe",
        "Müller & Söhne",
        "山田 太郎",
        "Алексей Иванов",
        "محمد علي",
    ] {
        let r = run(&msg(&format!("\"{name}\" <x@example.net>"), PASS_ALL, ""));
        let c = check(&r, "email.display_name");
        assert_eq!(c.status, Status::Pass, "{name}: {}", c.summary);
    }
    let r = run(&msg("<x@example.net>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.display_name").status, Status::Info);
}

#[test]
fn encoded_word_display_names_are_decoded_before_checking() {
    // "billing@example.org" in base64 inside an encoded-word.
    let b64 = base64_encode(b"billing@example.org");
    let r = run(&msg(
        &format!("=?UTF-8?B?{b64}?= <x@example.net>"),
        PASS_ALL,
        "",
    ));
    assert_eq!(check(&r, "email.display_name").status, Status::Fail);
    // Q encoding, Latin-1.
    let r = run(&msg(
        "=?ISO-8859-1?Q?Caf=E9_Dupont?= <x@example.net>",
        PASS_ALL,
        "",
    ));
    let c = check(&r, "email.display_name");
    assert_eq!(c.status, Status::Pass);
    assert!(c.evidence[0].observed.contains("Caf\u{e9} Dupont"));
}

#[test]
fn display_names_in_other_encodings_are_decoded() {
    for (label, enc, text) in [
        ("Shift_JIS", encoding_rs::SHIFT_JIS, "こんにちは"),
        ("GB2312", encoding_rs::GBK, "你好世界"),
        ("koi8-r", encoding_rs::KOI8_R, "Привет"),
        ("windows-1251", encoding_rs::WINDOWS_1251, "Привет"),
        ("EUC-KR", encoding_rs::EUC_KR, "안녕하세요"),
    ] {
        let (bytes, _, _) = enc.encode(text);
        let word = format!("=?{label}?B?{}?=", base64_encode(&bytes));
        let d = decode_encoded_words(&word);
        assert_eq!(d.text, text, "{label}");
        assert!(!d.undecodable);
    }
}

#[test]
fn invisible_characters_in_a_display_name_are_flagged() {
    let r = run(&msg(
        "\"Support\u{202E}gpj.exe\" <x@example.net>",
        PASS_ALL,
        "",
    ));
    let c = check(&r, "email.display_name");
    assert_eq!(c.status, Status::Warn);
    assert!(c.evidence.iter().any(|e| e.observed.contains("U+202E")));
    let r = run(&msg("\"Sup\u{200B}port\" <x@example.net>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.display_name").status, Status::Warn);
}

#[test]
fn a_display_word_mixing_alphabets_is_flagged() {
    // Latin letters with a Cyrillic "a" and "e".
    let r = run(&msg("\"Supp\u{43E}rt Team\" <x@example.net>", PASS_ALL, ""));
    assert_eq!(check(&r, "email.display_name").status, Status::Warn);
}

// ---------- From domain: look-alikes and homographs ----------

fn from_status(from: &str) -> (Status, String) {
    let r = run(&msg(from, PASS_ALL, ""));
    let c = check(&r, "email.from_domain");
    (c.status, c.summary.clone())
}

#[test]
fn official_brand_domains_pass() {
    assert_eq!(from_status("a@paypal.com").0, Status::Pass);
    assert_eq!(from_status("a@mail.paypal.com").0, Status::Pass);
}

#[test]
fn look_alike_domains_fail_or_warn() {
    assert_eq!(from_status("a@paypa1.com").0, Status::Fail);
    assert_eq!(from_status("a@paypai.com").0, Status::Fail);
    assert_eq!(from_status("a@paypal-secure.example").0, Status::Warn);
    assert_eq!(from_status("a@paypal.example").0, Status::Warn);
    let (s, text) = from_status("a@paypal.com.evil.example");
    assert_eq!(s, Status::Warn);
    assert!(text.contains("PayPal"));
}

#[test]
fn homograph_domains_fail() {
    // Cyrillic a (U+0430) in paypal.
    let (s, text) = from_status("a@p\u{430}ypal.com");
    assert_eq!(s, Status::Fail, "{text}");
    // Punycode form of the same, as it travels on the wire.
    let ascii = idna::domain_to_ascii("p\u{430}ypal.com").unwrap_or_default();
    assert!(ascii.starts_with("xn--"));
    assert_eq!(from_status(&format!("a@{ascii}")).0, Status::Fail);
    // Whole script: every letter Cyrillic, reads as Latin.
    let (s, _) = from_status("a@\u{430}\u{440}\u{440}\u{4CF}\u{435}.com");
    assert_eq!(s, Status::Fail);
    // Greek omicron in google.
    let (s, _) = from_status("a@g\u{3BF}\u{3BF}gle.com");
    assert_eq!(s, Status::Fail);
}

#[test]
fn honest_international_domains_are_info_not_alarms() {
    for d in [
        "b\u{fc}cher.example",
        "\u{4F8B}\u{3048}.example",
        "\u{43F}\u{440}\u{438}\u{43C}\u{435}\u{440}.example",
        "\u{645}\u{62B}\u{627}\u{644}.example",
    ] {
        let (s, text) = from_status(&format!("a@{d}"));
        assert!(matches!(s, Status::Info | Status::Pass), "{d}: {text}");
    }
    assert_eq!(from_status("a@example.com").0, Status::Pass);
}

#[test]
fn odd_domain_shapes_warn() {
    assert_eq!(from_status("a@localhost").0, Status::Warn);
    assert_eq!(from_status("a@[198.51.100.9]").0, Status::Warn);
}

#[test]
fn no_from_address_is_not_assessed() {
    let r = run("Date: Tue, 3 Nov 2026 10:00:00 +0000\nSubject: x\n");
    assert_eq!(check(&r, "email.from_domain").status, Status::Error);
    assert_eq!(check(&r, "email.display_name").status, Status::Error);
    assert_eq!(check(&r, "email.header_structure").status, Status::Fail);
    assert!(r.report.subject.contains("no readable From"));
}

// ---------- Received chain ----------

fn received(by: &str, ip: &str, time: &str) -> String {
    format!("Received: from h{by}.example.net (h{by}.example.net [{ip}]) by {by}.example.com with ESMTP id i{by}; {time}\n")
}

fn with_received(lines: &str, date: &str) -> EmailResult {
    run(&format!(
        "{lines}From: a@example.com\nDate: {date}\nMessage-ID: <1@example.com>\n"
    ))
}

#[test]
fn a_missing_received_chain_is_flagged() {
    let r = run("From: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n");
    let c = check(&r, "email.received_chain");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("no Received"));
    assert_eq!(r.received_hops, 0);
}

#[test]
fn an_ordinary_chain_is_clean() {
    let lines = format!(
        "{}{}",
        received("b", "198.51.100.2", "Tue, 3 Nov 2026 10:00:09 +0000"),
        received("a", "203.0.113.5", "Tue, 3 Nov 2026 10:00:03 +0000"),
    );
    let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
    assert_eq!(check(&r, "email.received_chain").status, Status::Pass);
    assert_eq!(check(&r, "email.received_time").status, Status::Pass);
    assert_eq!(check(&r, "email.received_ips").status, Status::Pass);
}

#[test]
fn too_many_hops_warn() {
    let mut lines = String::new();
    for i in 0..24 {
        lines.push_str(&received(
            &format!("n{i}"),
            "198.51.100.2",
            "Tue, 3 Nov 2026 10:00:09 +0000",
        ));
    }
    let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
    let c = check(&r, "email.received_chain");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("heuristic"));
}

#[test]
fn time_travel_between_hops_is_flagged() {
    // The newer hop (top) claims 08:00, the older hop (bottom) claims 10:00.
    let lines = format!(
        "{}{}",
        received("b", "198.51.100.2", "Tue, 3 Nov 2026 08:00:00 +0000"),
        received("a", "203.0.113.5", "Tue, 3 Nov 2026 10:00:00 +0000"),
    );
    let r = with_received(&lines, "Tue, 3 Nov 2026 09:00:00 +0000");
    let c = check(&r, "email.received_time");
    assert_eq!(c.status, Status::Warn);
    assert!(c
        .evidence
        .iter()
        .any(|e| e.observed.contains("2 hours earlier")));
    assert!(c.fix.is_some());
}

#[test]
fn small_clock_drift_is_not_time_travel() {
    let lines = format!(
        "{}{}",
        received("b", "198.51.100.2", "Tue, 3 Nov 2026 10:00:00 +0000"),
        received("a", "203.0.113.5", "Tue, 3 Nov 2026 10:01:30 +0000"),
    );
    let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
    assert_eq!(check(&r, "email.received_time").status, Status::Pass);
}

#[test]
fn time_zones_are_compared_in_utc() {
    // 12:00 +0200 is 10:00 UTC, in order with a 10:05 UTC top hop.
    let lines = format!(
        "{}{}",
        received("b", "198.51.100.2", "Tue, 3 Nov 2026 10:05:00 +0000"),
        received("a", "203.0.113.5", "Tue, 3 Nov 2026 12:00:00 +0200"),
    );
    let r = with_received(&lines, "Tue, 3 Nov 2026 11:59:00 +0200");
    assert_eq!(check(&r, "email.received_time").status, Status::Pass);
}

#[test]
fn a_date_header_after_the_first_server_saw_the_message_is_flagged() {
    let lines = received("a", "203.0.113.5", "Tue, 3 Nov 2026 10:00:00 +0000");
    let r = with_received(&lines, "Wed, 4 Nov 2026 10:00:00 +0000");
    let c = check(&r, "email.received_time");
    assert_eq!(c.status, Status::Warn);
    assert!(c
        .evidence
        .iter()
        .any(|e| e.observed.contains("Date header")));
}

#[test]
fn very_slow_delivery_is_info() {
    let lines = format!(
        "{}{}",
        received("b", "198.51.100.2", "Thu, 12 Nov 2026 10:00:00 +0000"),
        received("a", "203.0.113.5", "Tue, 3 Nov 2026 10:00:00 +0000"),
    );
    let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
    assert_eq!(check(&r, "email.received_time").status, Status::Info);
}

#[test]
fn unreadable_timestamps_are_info() {
    let lines = "Received: from a.example.net ([198.51.100.2]) by b.example.com; not a date\n";
    let r = run(&format!("{lines}From: a@example.com\n"));
    assert_eq!(check(&r, "email.received_time").status, Status::Info);
}

#[test]
fn private_and_local_addresses_are_info() {
    for ip in [
        "10.1.2.3",
        "172.16.5.4",
        "192.168.0.9",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.7",
        "fd00::1",
        "::1",
    ] {
        let lines = received(
            "a",
            &format!("{}{ip}", if ip.contains(':') { "IPv6:" } else { "" }),
            "Tue, 3 Nov 2026 10:00:00 +0000",
        );
        let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
        let c = check(&r, "email.received_ips");
        assert_eq!(c.status, Status::Info, "{ip}: {}", c.summary);
        assert!(c.summary.contains("Not confirmed"));
    }
    // 172.32.x is public, 172.31.x private.
    let lines = received("a", "172.32.0.1", "Tue, 3 Nov 2026 10:00:00 +0000");
    let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
    assert_eq!(check(&r, "email.received_ips").status, Status::Pass);
    // RFC 5737 documentation addresses stand in for public servers.
    for ip in ["192.0.2.1", "198.51.100.1", "203.0.113.1"] {
        assert_eq!(
            dom::classify(ip.parse().unwrap_or_else(|_| panic!("ip"))),
            dom::IpClass::Public
        );
    }
}

#[test]
fn an_invalid_address_in_received_warns() {
    let lines = received("a", "999.10.10.10", "Tue, 3 Nov 2026 10:00:00 +0000");
    let r = with_received(&lines, "Tue, 3 Nov 2026 10:00:00 +0000");
    let c = check(&r, "email.received_ips");
    assert_eq!(c.status, Status::Warn);
    assert!(c
        .evidence
        .iter()
        .any(|e| e.observed.contains("999.10.10.10")));
}

#[test]
fn received_lines_in_other_formats_are_read() {
    let h = trace::parse_hop("from [198.51.100.4] (helo=mail.example.org) by smtp.example.net with esmtp (Exim 4.9) id 1abc; Tue, 3 Nov 2026 10:00:00 +0000");
    assert_eq!(h.by.as_deref(), Some("smtp.example.net"));
    assert_eq!(h.ips.len(), 1);
    assert!(h.time.is_some());
    let h = trace::parse_hop("by 2002:a05:6a20:1 with SMTP id x; Tue, 3 Nov 2026 10:00:00 +0000");
    assert!(h.from.is_none());
    assert!(h.by.is_some());
    let h = trace::parse_hop("from mx.example.org (mx.example.org [IPv6:2001:db8::5]) by x.example.net; Tue, 3 Nov 2026 10:00:00 +0000");
    assert_eq!(h.ips.len(), 1);
}

// ---------- Message-ID ----------

fn mid_status(extra: &str) -> (Status, String) {
    let r = run(&format!(
        "From: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n{extra}"
    ));
    let c = check(&r, "email.message_id");
    (c.status, c.summary.clone())
}

#[test]
fn message_id_checks() {
    assert_eq!(
        mid_status("Message-ID: <abc.123@example.com>\n").0,
        Status::Pass
    );
    assert_eq!(
        mid_status("Message-ID: <abc.123@mail.example.com>\n").0,
        Status::Pass
    );
    assert_eq!(mid_status("").0, Status::Warn);
    assert_eq!(mid_status("Message-ID:\n").0, Status::Warn);
    assert_eq!(mid_status("Message-ID: <>\n").0, Status::Warn);
    assert_eq!(mid_status("Message-ID: <nodomain>\n").0, Status::Warn);
    assert_eq!(mid_status("Message-ID: <abc@localhost>\n").0, Status::Warn);
    assert_eq!(mid_status("Message-ID: <abc@host>\n").0, Status::Warn);
    let (s, text) = mid_status("Message-ID: <abc@mail.example.net>\n");
    assert_eq!(s, Status::Info);
    assert!(text.contains("Not confirmed"));
}

// ---------- mailer ----------

fn mailer_status(extra: &str) -> Status {
    let r = run(&format!("From: a@example.com\n{extra}"));
    check(&r, "email.mailer").status
}

#[test]
fn mailer_headers() {
    assert_eq!(mailer_status("X-Mailer: gophish\n"), Status::Warn);
    assert_eq!(mailer_status("X-Mailer: GoPhish\n"), Status::Warn);
    assert_eq!(
        mailer_status("X-Gophish-Contact: it@example.org\n"),
        Status::Warn
    );
    assert_eq!(
        mailer_status("User-Agent: King Phisher 1.2\n"),
        Status::Warn
    );
    assert_eq!(mailer_status("X-Mailer: swaks v20201014\n"), Status::Warn);
    assert_eq!(
        mailer_status("X-Mailer: PHPMailer 6.9 (https://github.com/PHPMailer/PHPMailer)\n"),
        Status::Info
    );
    assert_eq!(
        mailer_status("X-PHP-Originating-Script: 1000:mail.php\n"),
        Status::Info
    );
    assert_eq!(
        mailer_status("X-Mailer: Apple Mail (2.3774.300.61)\n"),
        Status::Pass
    );
    assert_eq!(mailer_status(""), Status::Pass);
}

// ---------- header structure ----------

fn structure(text: &str) -> Check {
    check(&run(text), "email.header_structure").clone()
}

#[test]
fn header_structure_checks() {
    let ok = structure("From: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\nSubject: hi\n");
    assert_eq!(ok.status, Status::Pass);

    let dup = structure(
        "From: a@example.com\nFrom: b@example.org\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n",
    );
    assert_eq!(dup.status, Status::Fail);
    assert!(dup.summary.contains("more than one From"));
    assert_eq!(dup.severity, Severity::High);

    let multi =
        structure("From: a@example.com, b@example.org\nDate: Tue, 3 Nov 2026 10:00:00 +0000\n");
    assert_eq!(multi.status, Status::Warn);
    assert!(multi.summary.contains("Sender"));

    let no_from = structure("Date: Tue, 3 Nov 2026 10:00:00 +0000\nSubject: x\n");
    assert_eq!(no_from.status, Status::Fail);

    let dup_subject = structure(
        "From: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\nSubject: a\nSubject: b\n",
    );
    assert_eq!(dup_subject.status, Status::Warn);

    let no_date = structure("From: a@example.com\nSubject: a\n");
    assert_eq!(no_date.status, Status::Warn);
    assert!(no_date.summary.contains("Date"));

    let dup_mid = structure("From: a@example.com\nDate: Tue, 3 Nov 2026 10:00:00 +0000\nMessage-ID: <1@example.com>\nMessage-ID: <2@example.com>\n");
    assert_eq!(dup_mid.status, Status::Warn);
}

// ---------- parsing ----------

#[test]
fn folded_headers_are_unfolded_and_the_body_is_dropped() {
    let h = parse_headers(
        "Subject: one\r\n two\r\n\tthree\r\nFrom: a@example.com\r\n\r\nBody: not a header\r\n",
    );
    assert_eq!(h.len(), 2);
    assert_eq!(h[0].value, "one two three");
    assert!(h.iter().all(|x| x.name != "Body"));
    // LF only, leading blank lines and an mbox envelope line.
    let h = parse_headers(
        "\n\nFrom bounce@example.com Tue Nov  3 10:00:00 2026\nFrom: a@example.com\n",
    );
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].name, "From");
}

#[test]
fn garbage_lines_are_ignored_without_panicking() {
    let h = parse_headers("not a header\n:empty name\nBad Name: x\nGood-Name: y\n\u{0}\u{1}: z\n");
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].name, "Good-Name");
}

#[test]
fn encoded_words() {
    let d = decode_encoded_words("=?UTF-8?B?SGVsbG8=?= =?UTF-8?B?V29ybGQ=?=");
    assert_eq!(
        d.text, "HelloWorld",
        "white space between encoded-words is dropped"
    );
    assert!(d.had_encoded_words);
    let d = decode_encoded_words("Hi =?utf-8?q?W=C3=B6rld_x?= there");
    assert_eq!(d.text, "Hi W\u{f6}rld x there");
    let d = decode_encoded_words("=?utf-8*en?Q?lang?=");
    assert_eq!(d.text, "lang");
    let d = decode_encoded_words("=?x-unknown-charset?B?SGVsbG8=?=");
    assert!(d.undecodable);
    assert!(d.text.contains("x-unknown-charset"));
    let d = decode_encoded_words("=?UTF-8?Z?abc?=");
    assert!(d.undecodable);
    // Broken words stay as text and never panic.
    for broken in [
        "=?",
        "=?utf-8?",
        "=?utf-8?B?",
        "=?utf-8?B?abc",
        "?=",
        "=?=?=",
        "=?a?b?c?= =?",
    ] {
        let _ = decode_encoded_words(broken);
    }
    // Truncated Q escape.
    assert_eq!(decode_encoded_words("=?utf-8?Q?a=4?=").text, "a=4");
}

#[test]
fn mailbox_forms() {
    let one = |s: &str| {
        let v = parse_mailboxes(s);
        assert_eq!(v.len(), 1, "{s}");
        v.into_iter().next().unwrap_or_else(|| panic!("none"))
    };
    let m = one("Jane Doe <jane@Example.COM>");
    assert_eq!(
        (m.display.as_str(), m.local.as_str(), m.domain.as_str()),
        ("Jane Doe", "jane", "example.com")
    );
    let m = one("\"Doe, Jane\" <jane@example.com>");
    assert_eq!(m.display, "Doe, Jane");
    let m = one("jane@example.com");
    assert_eq!(m.display, "");
    let m = one("jane@example.com (Jane Doe)");
    assert_eq!(m.display, "Jane Doe");
    let m = one("Jane (work) <jane@example.com>");
    assert_eq!(m.display, "Jane");
    let m = one("<@relay.example.net:jane@example.com>");
    assert_eq!(m.address(), "jane@example.com");
    let m = one("\"a@b\" <jane@example.com>");
    assert_eq!(m.display, "a@b");
    let m = one("\"Quote \\\" inside\" <jane@example.com>");
    assert_eq!(m.display, "Quote \" inside");
    let m = one("Jane <jane@[198.51.100.1]>");
    assert_eq!(m.domain, "198.51.100.1");
    assert_eq!(
        parse_mailboxes("Team: a@example.com, b@example.org;").len(),
        2
    );
    assert_eq!(
        parse_mailboxes("a@example.com, B <b@example.org>, junk").len(),
        2
    );
    assert!(parse_mailboxes("").is_empty());
    assert!(parse_mailboxes("<>").is_empty());
    assert!(parse_mailboxes("no address here").is_empty());
}

#[test]
fn dates() {
    assert_eq!(
        parse_date("Sat, 1 Jan 2000 00:00:00 +0000"),
        Some(946_684_800)
    );
    assert_eq!(parse_date("1 Jan 2000 00:00 GMT"), Some(946_684_800));
    assert_eq!(
        parse_date("Sat, 01 Jan 2000 01:00:00 +0100"),
        Some(946_684_800)
    );
    assert_eq!(
        parse_date("Fri, 31 Dec 1999 19:00:00 EST"),
        Some(946_684_800)
    );
    assert_eq!(
        parse_date("Sat, 1 Jan 00 00:00:00 +0000"),
        Some(946_684_800)
    );
    assert_eq!(
        parse_date("Sat, 1 Jan 2000 00:00:00 +0000 (UTC)"),
        Some(946_684_800)
    );
    assert_eq!(
        parse_date("Sat, 1 Jan 2000 05:30:00 -0530"),
        Some(946_684_800 + 11 * 3600)
    );
    assert_eq!(parse_date("garbage"), None);
    assert_eq!(parse_date("32 Jan 2000 00:00:00 +0000"), None);
    assert_eq!(parse_date("1 Foo 2000 00:00:00 +0000"), None);
    assert_eq!(parse_date("1 Jan 2000 25:00:00 +0000"), None);
    assert_eq!(parse::format_utc(946_684_800), "2000-01-01 00:00:00 UTC");
    assert_eq!(
        parse::format_utc(parse_date("Tue, 3 Nov 2026 10:00:05 +0000").unwrap_or(0)),
        "2026-11-03 10:00:05 UTC"
    );
}

#[test]
fn authentication_results_parser() {
    let ar = parse_authentication_results(
        "mx.example.net 1; spf = pass (sender SPF authorized) smtp.mailfrom=\"a b@example.com\";\n dkim=fail reason=\"signature body hash mismatch\" header.d=example.com header.s=sel;\n dmarc=none; arc=pass",
    )
    .unwrap_or_else(|| panic!("parse"));
    assert_eq!(ar.authserv_id, "mx.example.net");
    assert_eq!(ar.results.len(), 4);
    assert_eq!(ar.results[0].method, "spf");
    assert_eq!(ar.results[0].result, "pass");
    assert_eq!(ar.results[0].prop("smtp.mailfrom"), Some("a b@example.com"));
    assert_eq!(
        ar.results[1].reason.as_deref(),
        Some("signature body hash mismatch")
    );
    assert_eq!(ar.results[1].prop("header.s"), Some("sel"));
    assert_eq!(ar.results[3].method, "arc");
    // `none` with no results (RFC 8601 section 2.2).
    let none =
        parse_authentication_results("mx.example.net; none").unwrap_or_else(|| panic!("parse"));
    assert!(none.results.is_empty());
    // Case, method versions and a quoted ';'.
    let ar =
        parse_authentication_results("MX.Example.NET; DKIM/1=PASS header.i=\"@a;b.example.com\"")
            .unwrap_or_else(|| panic!("parse"));
    assert_eq!(ar.authserv_id, "mx.example.net");
    assert_eq!(ar.results[0].method, "dkim");
    assert_eq!(ar.results[0].result, "pass");
    assert_eq!(ar.results[0].prop("header.i"), Some("@a;b.example.com"));
    assert!(parse_authentication_results("").is_none());
}

#[test]
fn dkim_signature_and_received_spf_parsers() {
    let s = parse_dkim_signature("v=1; a=rsa-sha256; c=relaxed/relaxed;\n d=Example.com; s=sel1; i=@mail.example.com; b=AAAA BBBB")
        .unwrap_or_else(|| panic!("parse"));
    assert_eq!(
        (s.domain.as_str(), s.selector.as_str(), s.algorithm.as_str()),
        ("example.com", "sel1", "rsa-sha256")
    );
    assert_eq!(s.identity.as_deref(), Some("@mail.example.com"));
    assert!(parse_dkim_signature("v=1; a=rsa-sha256").is_none());
    let (r, ef) = parse_received_spf(
        "Pass (ok) client-ip=198.51.100.1; envelope-from=\"a@example.com\"; helo=x",
    )
    .unwrap_or_else(|| panic!("parse"));
    assert_eq!(r, "pass");
    assert_eq!(ef.as_deref(), Some("a@example.com"));
    assert!(parse_received_spf("garbage here").is_none());
}

#[test]
fn weird_input_never_panics() {
    let inputs = [
        "From:",
        "From: <",
        "From: \"unterminated <a@example.com>",
        "From: (((",
        "From: a@\nReceived: ;;;;\nAuthentication-Results: ;;;==\nReply-To: ,,,\n",
        "Received: from\nReceived: by\nReceived: from [\nReceived: from [] by []\n",
        "Date: \u{202E}\u{0}\u{FFFF}\nMessage-ID: <@>\n",
        "X-Mailer:\nDKIM-Signature: d=\nReceived-SPF:\nReturn-Path: <<<>>>\n",
        "From: =?utf-8?B?????\n",
        "From: \u{1F600} <\u{1F600}@\u{1F600}>\n",
    ];
    for i in inputs {
        let _ = check_headers(i);
    }
}

#[test]
fn json_output_is_snake_case_and_complete() {
    let r = run(GOOD);
    let v = serde_json::to_value(&r).unwrap_or_default();
    assert!(v["report"]["checks"]
        .as_array()
        .is_some_and(|a| a.len() >= 15));
    assert_eq!(v["authentication_assessed"], true);
    assert_eq!(
        v["report"]["engine_version"]
            .as_str()
            .map(|s| s.starts_with("emailcheck/")),
        Some(true)
    );
}

#[test]
fn a_realistic_phish_gets_a_low_grade_with_clear_reasons() {
    let phish = "Return-Path: <x@bulk.example.org>\n\
Received: from unknown (HELO localhost) ([198.51.100.77]) by mx.example.net with SMTP; Tue, 3 Nov 2026 10:00:05 +0000\n\
Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=x@bulk.example.org; dkim=none; dmarc=fail header.from=paypa1-support.example\n\
From: \"PayPal Support\" <service@paypa1-support.example>\n\
Reply-To: collect@example.org\n\
To: victim@example.net\n\
Subject: Verify now\n\
Date: Tue, 3 Nov 2026 10:00:00 +0000\n\
Message-ID: <abc@localhost>\n\
X-Mailer: PHPMailer 5.2\n\n\
Click here\n";
    let r = run(phish);
    assert_eq!(check(&r, "email.dmarc").status, Status::Fail);
    assert_eq!(check(&r, "email.dmarc_alignment").status, Status::Fail);
    assert_eq!(check(&r, "email.display_name").status, Status::Warn);
    assert_eq!(check(&r, "email.from_domain").status, Status::Warn);
    assert_eq!(check(&r, "email.reply_to").status, Status::Warn);
    assert_eq!(check(&r, "email.message_id").status, Status::Warn);
    assert!(matches!(r.report.score.grade, Some(Grade::F | Grade::D)));
    // Most severe first.
    assert_eq!(r.report.checks[0].status, Status::Fail);
}

// Test-only base64 encoder so no encoded text is hard-coded.
fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
