//! Kytheos JWT check.
//!
//! Paste a JSON Web Token (a JWS or JWE in compact form, RFC 7519, 7515, 7516); get its weak
//! spots, each as a [`Check`] with evidence, a plain fix and the RFC it rests on, graded by the
//! shared Kytheos evidence model (best practice from RFC 8725). Everything runs offline in this
//! crate: the token is decoded locally and never verified against a key or sent anywhere.
//!
//! The token and its signature are never printed. Values in claims that look like emails, phone
//! numbers, secrets or card numbers are masked in the evidence. The current time is passed in by
//! the caller, so the engine stays pure and testable. For an encrypted token (JWE) only the
//! header can be read; the checks that need the claims report "not assessed" (status `error`)
//! so no grade is given instead of a guess.

pub mod checks;
pub mod decode;
pub mod mask;

use kytheos_core::{Check, Report, Status};
use serde::Serialize;

pub use decode::{Kind, ParseError};
pub use kytheos_core;

pub const ENGINE_VERSION: &str = concat!("jwtcheck/", env!("CARGO_PKG_VERSION"));
/// Largest input we accept, in bytes. Real tokens are a few hundred bytes to a few KB.
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct JwtResult {
    pub report: Report,
    pub kind: Kind,
    /// Token length in characters.
    pub characters: usize,
    /// Names of the header parameters (never their values).
    pub header_parameters: Vec<String>,
    /// Names of the claims (never their values); empty for an encrypted token.
    pub claim_names: Vec<String>,
    /// Always false: this tool never verifies a signature.
    pub signature_verified: bool,
}

/// Check a token. `now` is the current time in seconds since 1970 (UTC). Pure and offline.
pub fn check_token(input: &str, now: i64) -> Result<JwtResult, ParseError> {
    let parsed = decode::parse(input)?;
    let mut list: Vec<Check> = vec![
        checks::structure(&parsed),
        checks::algorithm(&parsed),
        checks::symmetric(&parsed),
        checks::expiry(&parsed, now),
        checks::time_claims(&parsed, now),
        checks::audience_issuer(&parsed),
        checks::key_injection(&parsed),
        checks::kid(&parsed),
        checks::sensitive(&parsed),
        checks::size(&parsed),
        checks::typing(&parsed),
        checks::verification(),
    ];
    list.extend(checks::signature(&parsed));
    list.extend(checks::jwe(&parsed));
    sort_checks(&mut list);
    let kind_name = match parsed.kind {
        Kind::Jws => "JWS",
        Kind::Jwe => "JWE, header only",
    };
    let report = Report::new(
        format!("JWT ({kind_name}), {} characters", parsed.length),
        "jwt-check",
        ENGINE_VERSION,
        list,
    );
    Ok(JwtResult {
        report,
        kind: parsed.kind,
        characters: parsed.length,
        header_parameters: parsed
            .header
            .map
            .keys()
            .map(|k| mask::safe_name(k))
            .collect(),
        claim_names: parsed
            .payload
            .as_ref()
            .map(|o| o.map.keys().map(|k| mask::safe_name(k)).collect())
            .unwrap_or_default(),
        signature_verified: false,
    })
}

/// Failures first, then warnings, not assessed, info and passes; by severity within each.
fn sort_checks(checks: &mut [Check]) {
    fn rank(s: Status) -> u8 {
        match s {
            Status::Fail => 0,
            Status::Warn => 1,
            Status::Error => 2,
            Status::Info => 3,
            Status::Pass => 4,
        }
    }
    checks.sort_by(|a, b| {
        rank(a.status)
            .cmp(&rank(b.status))
            .then(b.severity.cmp(&a.severity))
    });
}

#[cfg(test)]
mod tests;
