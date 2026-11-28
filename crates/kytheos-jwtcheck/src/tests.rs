//! Every token here is built at run time from parts, so no token-shaped or secret-shaped string
//! is committed. All names and addresses use example.com, example.net and example.org.

use super::*;
use kytheos_core::{Grade, Severity, Status};
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000;

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn jws(header: &Value, payload: &Value, sig_len: usize) -> String {
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(payload.to_string().as_bytes()),
        b64(&vec![7u8; sig_len])
    )
}

fn jwe(header: &Value) -> String {
    format!(
        "{}.{}.{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(&[1u8; 256]),
        b64(&[2u8; 12]),
        b64(&[3u8; 40]),
        b64(&[4u8; 16])
    )
}

fn good_claims() -> Value {
    json!({"iss": "https://id.example.com", "aud": "api.example.com", "sub": "u-1842",
           "iat": NOW - 10, "nbf": NOW - 10, "exp": NOW + 900})
}

fn run(token: &str) -> JwtResult {
    check_token(token, NOW).unwrap_or_else(|e| panic!("{e}"))
}

fn check<'a>(r: &'a JwtResult, id: &str) -> &'a Check {
    r.report
        .checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("missing check {id}"))
}

fn status_for(header: Value, payload: Value, sig: usize, id: &str) -> Status {
    check(&run(&jws(&header, &payload, sig)), id).status
}

#[test]
fn a_well_made_token_gets_an_a() {
    let t = jws(
        &json!({"alg": "RS256", "typ": "at+jwt", "kid": "key-2026-11"}),
        &good_claims(),
        256,
    );
    let r = run(&t);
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
    assert_eq!(r.kind, Kind::Jws);
    assert!(!r.signature_verified);
    assert_eq!(r.report.kind, "jwt-check");
    assert!(r.report.subject.contains("JWS"));
    assert_eq!(check(&r, "jwt.verification").status, Status::Info);
    assert!(r.claim_names.contains(&"exp".to_string()));
    assert!(r.header_parameters.contains(&"kid".to_string()));
}

#[test]
fn the_token_and_signature_never_appear_in_the_result() {
    let t = jws(&json!({"alg": "HS256", "kid": "k1"}), &good_claims(), 32);
    let r = run(&t);
    let json = serde_json::to_string(&r).unwrap_or_default();
    let parts: Vec<&str> = t.split('.').collect();
    assert!(!json.contains(&t));
    assert!(!json.contains(parts[2]), "signature must not be printed");
    assert!(!json.contains(parts[0]));
    assert!(!json.contains(parts[1]));
    assert!(json.contains("\"signature_verified\":false"));
}

#[test]
fn every_check_has_evidence_a_reference_and_failures_have_a_fix() {
    let bad = jws(
        &json!({"alg": "none", "kid": "../../x", "jku": "http://localhost/k", "jwk": {"kty": "oct"}}),
        &json!({"password": "correct-horse-battery", "exp": "soon"}),
        0,
    );
    let r = run(&bad);
    for c in &r.report.checks {
        assert!(!c.evidence.is_empty(), "{} has no evidence", c.id);
        assert!(c.reference.is_some(), "{} has no reference", c.id);
        if matches!(c.status, Status::Fail | Status::Warn) {
            assert!(c.fix.is_some(), "{} has no fix", c.id);
        }
    }
    assert!(matches!(r.report.score.grade, Some(Grade::F | Grade::D)));
    assert_eq!(r.report.checks[0].status, Status::Fail);
}

// ---------- algorithm ----------

#[test]
fn alg_none_in_any_case_is_critical() {
    for alg in ["none", "None", "NONE", "nOnE"] {
        let r = run(&jws(&json!({"alg": alg}), &good_claims(), 0));
        let c = check(&r, "jwt.alg");
        assert_eq!(c.status, Status::Fail, "{alg}");
        assert_eq!(c.severity, Severity::Critical);
        assert!(c.fix.is_some());
        assert_eq!(r.report.score.grade, Some(Grade::D), "critical caps at D");
    }
    // A signature next to alg none is called out.
    let r = run(&jws(&json!({"alg": "none"}), &good_claims(), 32));
    assert!(check(&r, "jwt.alg")
        .evidence
        .iter()
        .any(|e| e.observed.contains("although alg is none")));
}

#[test]
fn missing_or_odd_alg() {
    let r = run(&jws(&json!({"typ": "JWT"}), &good_claims(), 32));
    assert_eq!(check(&r, "jwt.alg").status, Status::Fail);
    assert_eq!(check(&r, "jwt.alg").severity, Severity::Critical);
    let r = run(&jws(&json!({"alg": 256}), &good_claims(), 32));
    assert_eq!(check(&r, "jwt.alg").status, Status::Fail);
    let r = run(&jws(&json!({"alg": ["HS256"]}), &good_claims(), 32));
    assert_eq!(check(&r, "jwt.alg").status, Status::Fail);
    let r = run(&jws(&json!({"alg": "HS999"}), &good_claims(), 32));
    assert_eq!(check(&r, "jwt.alg").status, Status::Warn);
    let r = run(&jws(&json!({"alg": "RSA-OAEP"}), &good_claims(), 32));
    let c = check(&r, "jwt.alg");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("encrypted"));
}

#[test]
fn standard_algorithms_pass() {
    for alg in [
        "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256",
        "PS384", "PS512", "EdDSA", "ES256K",
    ] {
        assert_eq!(
            status_for(json!({"alg": alg}), good_claims(), 64, "jwt.alg"),
            Status::Pass,
            "{alg}"
        );
    }
}

#[test]
fn symmetric_algorithms_are_info_and_stronger_with_third_party_claims() {
    let r = run(&jws(&json!({"alg": "HS256"}), &good_claims(), 32));
    let c = check(&r, "jwt.symmetric");
    assert_eq!(c.status, Status::Info);
    assert!(c.summary.contains("forge"));
    assert!(c.summary.contains("Not confirmed"));
    let third = json!({"iss": "https://id.example.com", "aud": ["a.example.com", "b.example.org"], "scope": "read", "exp": NOW + 60, "iat": NOW});
    let r = run(&jws(&json!({"alg": "HS256"}), &third, 32));
    let c = check(&r, "jwt.symmetric");
    assert!(c.summary.contains("meant for other parties"));
    assert!(c.evidence.len() >= 3);
    let r = run(&jws(&json!({"alg": "ES256"}), &good_claims(), 64));
    assert_eq!(check(&r, "jwt.symmetric").status, Status::Pass);
}

// ---------- signature ----------

#[test]
fn signature_shape_checks() {
    let claims = good_claims();
    // Empty signature on a signed token.
    assert_eq!(
        status_for(json!({"alg": "RS256"}), claims.clone(), 0, "jwt.signature"),
        Status::Fail
    );
    // Fixed length algorithms.
    assert_eq!(
        status_for(json!({"alg": "HS256"}), claims.clone(), 32, "jwt.signature"),
        Status::Pass
    );
    assert_eq!(
        status_for(json!({"alg": "HS256"}), claims.clone(), 20, "jwt.signature"),
        Status::Warn
    );
    assert_eq!(
        status_for(json!({"alg": "ES256"}), claims.clone(), 64, "jwt.signature"),
        Status::Pass
    );
    assert_eq!(
        status_for(json!({"alg": "ES384"}), claims.clone(), 64, "jwt.signature"),
        Status::Warn
    );
    assert_eq!(
        status_for(json!({"alg": "HS512"}), claims.clone(), 64, "jwt.signature"),
        Status::Pass
    );
    assert_eq!(
        status_for(
            json!({"alg": "ES512"}),
            claims.clone(),
            132,
            "jwt.signature"
        ),
        Status::Pass
    );
    // RSA: modulus size from signature length (RFC 7518 section 3.3).
    let weak = run(&jws(&json!({"alg": "RS256"}), &claims, 128));
    let c = check(&weak, "jwt.signature");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("1024"));
    assert!(c.fix.is_some());
    assert_eq!(
        status_for(
            json!({"alg": "RS256"}),
            claims.clone(),
            256,
            "jwt.signature"
        ),
        Status::Pass
    );
    assert_eq!(
        status_for(
            json!({"alg": "PS384"}),
            claims.clone(),
            384,
            "jwt.signature"
        ),
        Status::Pass
    );
    let big = run(&jws(&json!({"alg": "RS512"}), &claims, 512));
    assert!(check(&big, "jwt.signature")
        .evidence
        .iter()
        .any(|e| e.observed.contains("4096")));
    // The signature is described by size only.
    assert!(check(&big, "jwt.signature").evidence[0]
        .observed
        .contains("512 bytes"));
}

#[test]
fn no_signature_check_for_encrypted_tokens() {
    let r = run(&jwe(&json!({"alg": "RSA-OAEP-256", "enc": "A256GCM"})));
    assert!(r.report.checks.iter().all(|c| c.id != "jwt.signature"));
    assert!(r.report.checks.iter().any(|c| c.id == "jwt.jwe"));
}

// ---------- expiry and time ----------

fn with_claims(extra: Value) -> JwtResult {
    run(&jws(&json!({"alg": "ES256"}), &extra, 64))
}

#[test]
fn expiry_checks() {
    let r = with_claims(json!({"iss": "i", "aud": "a"}));
    let c = check(&r, "jwt.expiry");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("never expires"));

    let r = with_claims(json!({"exp": "tomorrow"}));
    assert_eq!(check(&r, "jwt.expiry").status, Status::Fail);
    let r = with_claims(json!({"exp": true}));
    assert_eq!(check(&r, "jwt.expiry").status, Status::Fail);

    // Milliseconds.
    let r = with_claims(json!({"exp": (NOW + 900) * 1000}));
    let c = check(&r, "jwt.expiry");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("milliseconds"));

    // 25 hours from iat is long; exactly 24 hours is not; heuristic is stated.
    let r = with_claims(json!({"iat": NOW, "exp": NOW + 25 * 3600}));
    let c = check(&r, "jwt.expiry");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("heuristic"));
    assert!(c.summary.contains("25 hours") || c.summary.contains("1 days"));
    let r = with_claims(json!({"iat": NOW, "exp": NOW + 24 * 3600}));
    assert_eq!(check(&r, "jwt.expiry").status, Status::Pass);

    // Without iat the time left counts.
    let r = with_claims(json!({"exp": NOW + 30 * 24 * 3600}));
    let c = check(&r, "jwt.expiry");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("30 days"));

    // Expired is info, not a flaw.
    let r = with_claims(json!({"iat": NOW - 7200, "exp": NOW - 3600}));
    let c = check(&r, "jwt.expiry");
    assert_eq!(c.status, Status::Info);
    assert!(c.summary.contains("expired"));

    // Fractional seconds are valid NumericDate values.
    let r = with_claims(json!({"exp": (NOW + 600) as f64 + 0.5}));
    assert_eq!(check(&r, "jwt.expiry").status, Status::Pass);

    let r = with_claims(json!({"exp": NOW + 600}));
    assert_eq!(check(&r, "jwt.expiry").status, Status::Pass);
}

#[test]
fn time_claim_checks() {
    let r = with_claims(json!({"iat": NOW + 7200, "exp": NOW + 9000}));
    let c = check(&r, "jwt.time_claims");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("iat is 2 hours in the future"));

    let r = with_claims(json!({"nbf": NOW + 3 * 3600, "exp": NOW + 4 * 3600}));
    assert!(check(&r, "jwt.time_claims")
        .summary
        .contains("not valid yet"));

    let r = with_claims(json!({"nbf": NOW + 600, "exp": NOW + 300}));
    assert!(check(&r, "jwt.time_claims").summary.contains("never valid"));

    let r = with_claims(json!({"iat": NOW, "exp": NOW - 5}));
    assert!(check(&r, "jwt.time_claims")
        .summary
        .contains("before it was issued"));

    // A little clock drift is fine.
    let r = with_claims(json!({"iat": NOW + 120, "nbf": NOW + 120, "exp": NOW + 900}));
    assert_eq!(check(&r, "jwt.time_claims").status, Status::Pass);

    let r = with_claims(json!({"iat": "now", "exp": NOW + 900}));
    assert_eq!(check(&r, "jwt.time_claims").status, Status::Warn);

    let r = with_claims(json!({"sub": "x"}));
    assert_eq!(check(&r, "jwt.time_claims").status, Status::Info);
}

// ---------- audience and issuer ----------

#[test]
fn audience_and_issuer_are_info_when_missing() {
    let r = with_claims(json!({"exp": NOW + 600}));
    let c = check(&r, "jwt.audience_issuer");
    assert_eq!(c.status, Status::Info);
    assert!(c.summary.contains("iss and no aud"));
    assert!(c.summary.contains("Not confirmed"));
    let r = with_claims(json!({"exp": NOW + 600, "iss": "https://id.example.com"}));
    assert!(check(&r, "jwt.audience_issuer").summary.contains("no aud"));
    let r = with_claims(json!({"exp": NOW + 600, "iss": "i", "aud": []}));
    assert!(check(&r, "jwt.audience_issuer").summary.contains("no aud"));
    let r = with_claims(json!({"exp": NOW + 600, "iss": "i", "aud": ["a", "b"]}));
    assert_eq!(check(&r, "jwt.audience_issuer").status, Status::Pass);
    // Missing iss and aud never lowers the grade.
    let r = with_claims(json!({"exp": NOW + 600, "iat": NOW}));
    assert_eq!(r.report.score.grade, Some(Grade::A));
}

// ---------- key injection and kid ----------

#[test]
fn key_injection_headers() {
    let none = run(&jws(&json!({"alg": "ES256"}), &good_claims(), 64));
    assert_eq!(check(&none, "jwt.key_injection").status, Status::Pass);

    let r = run(&jws(
        &json!({"alg": "ES256", "jku": "https://id.example.com/jwks.json"}),
        &good_claims(),
        64,
    ));
    let c = check(&r, "jwt.key_injection");
    assert_eq!(c.status, Status::Warn);
    assert_eq!(c.severity, Severity::High);

    for url in [
        "http://id.example.com/jwks.json",
        "https://localhost/jwks.json",
        "https://198.51.100.9/jwks.json",
        "https://id.example.com@evil.example.net/jwks.json",
        "https://intranet/jwks.json",
        "https://host.internal/jwks.json",
        "not a url",
    ] {
        let r = run(&jws(
            &json!({"alg": "ES256", "jku": url}),
            &good_claims(),
            64,
        ));
        assert_eq!(check(&r, "jwt.key_injection").status, Status::Fail, "{url}");
    }

    let r = run(&jws(
        &json!({"alg": "RS256", "jwk": {"kty": "RSA", "n": "abc", "e": "AQAB"}}),
        &good_claims(),
        256,
    ));
    let c = check(&r, "jwt.key_injection");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("jwk"));
    assert!(c.summary.contains("Not confirmed"));

    let r = run(&jws(
        &json!({"alg": "RS256", "x5u": "https://id.example.com/c.pem", "x5c": ["MIIB"]}),
        &good_claims(),
        256,
    ));
    assert!(check(&r, "jwt.key_injection").summary.contains("x5u, x5c"));
}

#[test]
fn key_urls_are_shown_without_path_or_query() {
    let r = run(&jws(
        &json!({"alg": "ES256", "jku": "https://id.example.com/secretpath/keys?token=hidden123"}),
        &good_claims(),
        64,
    ));
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(json.contains("https://id.example.com"));
    assert!(!json.contains("secretpath"));
    assert!(!json.contains("hidden123"));
}

#[test]
fn suspicious_kid_values() {
    let status = |kid: &str| {
        let r = run(&jws(
            &json!({"alg": "ES256", "kid": kid}),
            &good_claims(),
            64,
        ));
        check(&r, "jwt.kid").status
    };
    for bad in [
        "../../../../dev/null",
        "..\\..\\windows\\win.ini",
        "/etc/passwd",
        "%2e%2e/%2e%2e/etc/passwd",
        "key%00.pem",
        "a\u{0}b",
        "' OR '1'='1",
        "x' UNION SELECT 'k' --",
        "k1; DROP TABLE keys",
        "1=1",
        "key | cat /etc/shadow",
        "$(id)",
        "<script>x</script>",
    ] {
        assert_eq!(status(bad), Status::Fail, "{bad:?}");
    }
    assert_eq!(status("https://keys.example.com/k1"), Status::Warn);
    assert_eq!(status(&"k".repeat(300)), Status::Warn);
    for good in [
        "key-2026-11",
        "0f5c2d3a-6f2e-4a53-9c62-9d2a5c9c1b11",
        "NjVBRjY5MDlCMUIwNzU4RTA2QzZFMDQ4QzQ2MDAyQjVDNjk1RTM2Qg",
        "rsa_2048#1",
    ] {
        assert_eq!(status(good), Status::Pass, "{good}");
    }
    let r = run(&jws(
        &json!({"alg": "ES256", "kid": 12}),
        &good_claims(),
        64,
    ));
    assert_eq!(check(&r, "jwt.kid").status, Status::Warn);
    let r = run(&jws(&json!({"alg": "ES256"}), &good_claims(), 64));
    assert_eq!(check(&r, "jwt.kid").status, Status::Info);
}

#[test]
fn a_kid_with_control_characters_is_shown_safely() {
    let r = run(&jws(
        &json!({"alg": "ES256", "kid": "a\nb\u{1b}[31m../"}),
        &good_claims(),
        64,
    ));
    let c = check(&r, "jwt.kid");
    assert!(c.evidence[0].observed.chars().all(|ch| !ch.is_control()));
}

// ---------- sensitive data ----------

// Built from parts at run time so no secret-shaped literal is committed.
fn fake_aws_key() -> String {
    format!("{}{}", "AKIA", "ABCDEFGH".repeat(2))
}
fn fake_card() -> String {
    ["4242", "4242", "4242", "4242"].concat()
}
fn fake_api_key() -> String {
    format!("{}{}", "sk-", "q".repeat(40))
}

#[test]
fn emails_and_phones_are_warned_and_masked() {
    let r = with_claims(json!({"exp": NOW + 600, "iss": "i", "aud": "a",
        "email": "jane.doe@example.com", "phone_number": "+15550100234", "contact": "reach me at sam@example.net"}));
    let c = check(&r, "jwt.sensitive_claims");
    assert_eq!(c.status, Status::Warn);
    assert_eq!(c.severity, Severity::Low);
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(!json.contains("jane.doe"), "raw local part leaked");
    assert!(!json.contains("sam@"));
    assert!(!json.contains("15550100234"));
    assert!(json.contains("j***@example.com"));
    assert!(json.contains("+15*******34"));
    assert_eq!(c.evidence.len(), 3);
}

#[test]
fn secrets_fail_and_are_masked() {
    let aws = fake_aws_key();
    let card = fake_card();
    let key = fake_api_key();
    let r = with_claims(json!({"exp": NOW + 600, "iss": "i", "aud": "a",
        "password": "hunter2-hunter2", "cfg": {"aws": aws, "list": [card]}, "note": key,
        "access_token": "opaque-value-123456"}));
    let c = check(&r, "jwt.sensitive_claims");
    assert_eq!(c.status, Status::Fail);
    assert_eq!(c.severity, Severity::High);
    assert!(c.fix.as_deref().is_some_and(|f| f.contains("rotate")));
    let json = serde_json::to_string(&r).unwrap_or_default();
    for raw in [
        "hunter2-hunter2",
        aws.as_str(),
        card.as_str(),
        key.as_str(),
        "opaque-value-123456",
    ] {
        assert!(!json.contains(raw), "{raw} leaked");
    }
    assert!(json.contains("cfg.aws"));
    assert!(json.contains("cfg.list[0]"));
    assert!(json.contains("**** **** **** 4242"));
}

#[test]
fn a_private_key_block_is_a_secret() {
    let block = format!("-----BEGIN {} KEY-----\nabc", "PRIVATE");
    let r = with_claims(json!({"exp": NOW + 600, "blob": block}));
    assert_eq!(check(&r, "jwt.sensitive_claims").status, Status::Fail);
}

#[test]
fn ordinary_claims_are_not_flagged() {
    let r = with_claims(
        json!({"exp": NOW + 600, "iss": "https://id.example.com", "aud": "api",
        "sub": "u-1842", "token_type": "bearer", "token_use": "access", "credential_type": "password",
        "scope": "openid profile", "jti": "7f1f3c1a-2c1b-4d52-8ef1-6a0d3e9b1c11", "ver": 2,
        "auth_time": NOW - 30, "roles": ["admin", "editor"], "number": "12345678"}),
    );
    let c = check(&r, "jwt.sensitive_claims");
    assert_eq!(c.status, Status::Pass, "{:?}", c.evidence);
}

#[test]
fn an_email_used_as_a_claim_name_is_masked() {
    let r = with_claims(json!({"exp": NOW + 600, "carol@example.org": {"password": "pw-123456"}}));
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(!json.contains("carol@example.org"));
    assert!(!json.contains("pw-123456"));
}

#[test]
fn secrets_in_the_header_are_found_too() {
    let secret = fake_api_key();
    let r = run(&jws(
        &json!({"alg": "ES256", "x-custom": secret}),
        &good_claims(),
        64,
    ));
    assert_eq!(check(&r, "jwt.sensitive_claims").status, Status::Fail);
    assert!(!serde_json::to_string(&r)
        .unwrap_or_default()
        .contains(&secret));
}

#[test]
fn masking_helpers() {
    assert_eq!(mask::mask_email("jane@example.com"), "j***@example.com");
    assert_eq!(mask::mask_phone("+15550100234"), "+15*******34");
    assert_eq!(mask::mask_phone("123"), "***");
    assert_eq!(mask::mask_secret("abc"), "*** (3 characters)");
    assert_eq!(mask::mask_secret("abcdefghij"), "ab*** (10 characters)");
    assert_eq!(mask::mask_email("not-an-email"), "no*** (12 characters)");
}

// ---------- size and format ----------

#[test]
fn size_checks() {
    let r = with_claims(json!({"exp": NOW + 600, "pad": "a".repeat(9000)}));
    assert_eq!(check(&r, "jwt.size").status, Status::Warn);
    let r = with_claims(json!({"exp": NOW + 600, "pad": "a".repeat(5000)}));
    assert_eq!(check(&r, "jwt.size").status, Status::Info);
    let r = with_claims(json!({"exp": NOW + 600}));
    assert_eq!(check(&r, "jwt.size").status, Status::Pass);
    let huge = format!("{}.{}.{}", "a".repeat(40_000), "b".repeat(30_000), "c");
    assert_eq!(check_token(&huge, NOW).err(), Some(ParseError::TooLarge));
}

#[test]
fn padding_and_standard_alphabet_are_flagged() {
    let t = jws(&json!({"alg": "ES256"}), &good_claims(), 64);
    let mut parts: Vec<String> = t.split('.').map(str::to_string).collect();
    parts[1].push('=');
    let r = run(&parts.join("."));
    let c = check(&r, "jwt.structure");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("payload"));
}

#[test]
fn repeated_names_are_flagged() {
    let header = r#"{"alg":"none","alg":"HS256"}"#;
    let t = format!(
        "{}.{}.{}",
        b64(header.as_bytes()),
        b64(good_claims().to_string().as_bytes()),
        b64(&[1u8; 32])
    );
    let r = run(&t);
    let c = check(&r, "jwt.structure");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("repeats the name alg"));
    let payload = r#"{"sub":"a","sub":"admin","exp":1}"#;
    let t = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256"}"#),
        b64(payload.as_bytes()),
        b64(&[1u8; 64])
    );
    assert!(check(&run(&t), "jwt.structure")
        .summary
        .contains("claims repeats the name sub"));
}

#[test]
fn typ_and_special_parameters_are_info() {
    let r = run(&jws(
        &json!({"alg": "ES256", "typ": "JWT", "crit": ["exp"], "cty": "JWT"}),
        &good_claims(),
        64,
    ));
    let c = check(&r, "jwt.typ");
    assert_eq!(c.status, Status::Info);
    assert!(c.summary.contains("crit"));
    assert!(c.summary.contains("nested"));
    let r = run(&jws(
        &json!({"alg": "ES256", "typ": "JWT"}),
        &good_claims(),
        64,
    ));
    assert!(check(&r, "jwt.typ").summary.contains("plain JWT header"));
}

// ---------- JWE ----------

#[test]
fn encrypted_tokens_are_read_header_only_and_not_graded() {
    let r = run(&jwe(
        &json!({"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": "k1"}),
    ));
    assert_eq!(r.kind, Kind::Jwe);
    assert!(r.report.subject.contains("JWE"));
    assert!(r.claim_names.is_empty());
    for id in [
        "jwt.expiry",
        "jwt.time_claims",
        "jwt.audience_issuer",
        "jwt.sensitive_claims",
    ] {
        assert_eq!(check(&r, id).status, Status::Error, "{id}");
    }
    assert_eq!(r.report.score.grade, None);
    let c = check(&r, "jwt.jwe");
    assert_eq!(c.status, Status::Info);
    assert!(c.summary.contains("does not prove who sent it"));
    assert_eq!(check(&r, "jwt.alg").status, Status::Pass);
}

#[test]
fn jwe_weaknesses() {
    let r = run(&jwe(&json!({"alg": "RSA1_5", "enc": "A128CBC-HS256"})));
    let c = check(&r, "jwt.alg");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("padding oracle"));

    let r = run(&jwe(
        &json!({"alg": "RSA-OAEP", "enc": "A256GCM", "zip": "DEF"}),
    ));
    let c = check(&r, "jwt.jwe");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("Compression"));

    let r = run(&jwe(
        &json!({"alg": "PBES2-HS256+A128KW", "enc": "A128GCM", "p2c": 100}),
    ));
    let c = check(&r, "jwt.jwe");
    assert_eq!(c.status, Status::Warn);
    assert!(c.summary.contains("1000"));
    assert!(c.summary.contains("password"));

    let r = run(&jwe(&json!({"alg": "dir", "enc": "A128GCM"})));
    assert!(check(&r, "jwt.jwe").summary.contains("shared key"));

    let r = run(&jwe(&json!({"alg": "RSA-OAEP"})));
    assert_eq!(check(&r, "jwt.jwe").status, Status::Warn);
    assert_eq!(check(&r, "jwt.structure").status, Status::Warn);

    let r = run(&jwe(&json!({"alg": "RSA-OAEP", "enc": "ROT13"})));
    assert_eq!(check(&r, "jwt.jwe").status, Status::Warn);

    // A signed algorithm in an encrypted token.
    let r = run(&jwe(&json!({"alg": "HS256", "enc": "A128GCM"})));
    assert_eq!(check(&r, "jwt.alg").status, Status::Warn);
}

// ---------- input handling ----------

#[test]
fn input_errors() {
    assert_eq!(check_token("", NOW).err(), Some(ParseError::Empty));
    assert_eq!(check_token("  \n\t ", NOW).err(), Some(ParseError::Empty));
    assert_eq!(check_token("Bearer ", NOW).err(), Some(ParseError::Empty));
    for bad in [
        "abc",
        "a.b",
        "a.b.c.d",
        "a.b.c.d.e.f",
        "@@@.@@@.@@@",
        "e.e.e",
    ] {
        assert!(
            matches!(check_token(bad, NOW).err(), Some(ParseError::NotJwt(_))),
            "{bad}"
        );
    }
    // Header is JSON but not an object.
    let t = format!("{}.{}.{}", b64(b"[1,2]"), b64(b"{}"), b64(b"x"));
    assert!(matches!(
        check_token(&t, NOW).err(),
        Some(ParseError::NotJwt(_))
    ));
    let t = format!("{}.{}.{}", b64(b"not json"), b64(b"{}"), b64(b"x"));
    let e = check_token(&t, NOW)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(e.contains("does not look like a JWT"));
    assert!(ParseError::TooLarge.to_string().contains("64 KB"));
}

#[test]
fn a_payload_that_is_not_json_is_not_assessed() {
    let t = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256"}"#),
        b64(b"hello world"),
        b64(&[1u8; 64])
    );
    let r = run(&t);
    assert_eq!(check(&r, "jwt.expiry").status, Status::Error);
    assert!(check(&r, "jwt.expiry")
        .summary
        .contains("not a JSON object"));
    assert_eq!(r.report.score.grade, None);
}

#[test]
fn pasted_forms_are_cleaned() {
    let t = jws(&json!({"alg": "ES256"}), &good_claims(), 64);
    for form in [
        format!("Bearer {t}"),
        format!("bearer   {t}  "),
        format!("Authorization: Bearer {t}"),
        format!("\"{t}\""),
        format!("'{t}',"),
        format!("<{t}>"),
        t.replace('.', ".\n"),
        format!("  {}\r\n  {}", &t[..30], &t[30..]),
    ] {
        let r = check_token(&form, NOW);
        assert!(r.is_ok(), "{form}");
    }
}

#[test]
fn odd_input_never_panics() {
    let inputs = [
        "ключ.ключ.ключ",
        "Bearer é",
        "é",
        "\u{0}.\u{0}.\u{0}",
        "....",
        "Authorization:",
        "a.b.c",
        "....................",
        &"x.".repeat(1000),
        "\u{202E}.\u{202E}.\u{202E}",
    ];
    for i in inputs {
        let _ = check_token(i, NOW);
    }
    // alg none with the shortest valid shape: header only.
    let t = format!("{}..", b64(br#"{"alg":"none"}"#));
    let r = run(&t);
    assert_eq!(check(&r, "jwt.alg").status, Status::Fail);
    assert_eq!(check(&r, "jwt.expiry").status, Status::Error);
}

#[test]
fn deeply_nested_claims_do_not_overflow() {
    let mut v = json!("leaf");
    for _ in 0..50 {
        v = json!({"a": v});
    }
    let r = with_claims(json!({"exp": NOW + 600, "deep": v}));
    assert_eq!(check(&r, "jwt.sensitive_claims").status, Status::Pass);
}

#[test]
fn json_output_is_snake_case_and_complete() {
    let r = run(&jws(&json!({"alg": "ES256"}), &good_claims(), 64));
    let v = serde_json::to_value(&r).unwrap_or_default();
    assert_eq!(v["kind"], "jws");
    assert!(v["report"]["checks"]
        .as_array()
        .is_some_and(|a| a.len() >= 13));
    assert_eq!(
        v["report"]["engine_version"]
            .as_str()
            .map(|s| s.starts_with("jwtcheck/")),
        Some(true)
    );
    assert_eq!(v["signature_verified"], false);
}

#[test]
fn a_realistic_attack_token_is_graded_low_with_clear_reasons() {
    let t = jws(
        &json!({"alg": "none", "kid": "../../../../dev/null", "jku": "http://127.0.0.1/keys"}),
        &json!({"sub": "admin", "role": "admin", "email": "root@example.com"}),
        0,
    );
    let r = run(&t);
    assert_eq!(check(&r, "jwt.alg").status, Status::Fail);
    assert_eq!(check(&r, "jwt.kid").status, Status::Fail);
    assert_eq!(check(&r, "jwt.key_injection").status, Status::Fail);
    assert_eq!(check(&r, "jwt.expiry").status, Status::Warn);
    assert_eq!(check(&r, "jwt.sensitive_claims").status, Status::Warn);
    assert!(matches!(r.report.score.grade, Some(Grade::F | Grade::D)));
}
