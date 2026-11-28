//! Kytheos Guardian: is this link or message a scam?
//!
//! Every finding is a [`Check`] computed in code from evidence we can show:
//! part of the link, a DNS answer, a registry date, a phrase in the message.
//! The verdict is derived from the checks, never guessed. Guardian never says
//! "safe": the best verdict is [`Verdict::NoWarningSigns`].
//!
//! Network access goes through the `kytheos_core::net` traits. Guardian only
//! ever asks public DNS, the domain registry (RDAP, from the IANA bootstrap
//! file) and well known link shorteners. It never visits the destination site.

pub mod brands;
pub mod link;
pub mod message;
pub mod patterns;
pub mod rdap;
pub mod skeleton;

use kytheos_core::{Check, Severity, Status};
use serde::Serialize;

pub use link::{check_link, LinkError, LinkResult};
pub use message::{check_message, MessageError, MessageResult, MAX_MESSAGE_CHARS};
pub use rdap::Bootstrap;

pub const ENGINE_VERSION: &str = concat!("guardian/", env!("CARGO_PKG_VERSION"));

/// The overall answer. Ordered from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// At least one strong sign of a scam.
    HighRisk,
    /// Signs worth caution, nothing conclusive.
    Suspicious,
    /// Nothing in our checks looked wrong. Not a guarantee.
    NoWarningSigns,
}

impl Verdict {
    /// The verdict a set of checks supports.
    pub fn from_checks<'a>(checks: impl IntoIterator<Item = &'a Check>) -> Verdict {
        let mut v = Verdict::NoWarningSigns;
        for c in checks {
            let this = match (c.status, c.severity) {
                (Status::Fail, Severity::High | Severity::Critical) => Verdict::HighRisk,
                // Every warning counts: minor observations are reported as Info instead,
                // so "no warning signs" never sits next to a warning.
                (Status::Fail | Status::Warn, _) => Verdict::Suspicious,
                _ => Verdict::NoWarningSigns,
            };
            v = v.min(this);
        }
        v
    }
}

/// True when any check could not be completed.
pub fn any_incomplete<'a>(checks: impl IntoIterator<Item = &'a Check>) -> bool {
    checks.into_iter().any(|c| c.status == Status::Error)
}

/// What the network side of a check may use.
pub struct Env<'a, R, H> {
    pub dns: &'a R,
    pub http: &'a H,
    /// Which registry answers RDAP for which ending. `None` when it could not be loaded:
    /// the domain age is then reported as not checked.
    pub rdap: Option<&'a Bootstrap>,
    /// Current time as seconds since the Unix epoch (for the domain age).
    pub now_unix: i64,
}

/// Sort checks so the most important come first: failures, then warnings, by severity.
pub(crate) fn sort_checks(checks: &mut [Check]) {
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
mod tests {
    use super::*;

    fn c(status: Status, severity: Severity) -> Check {
        Check::new("t", "T", status, severity, "s")
    }

    #[test]
    fn verdict_follows_the_worst_check() {
        assert_eq!(
            Verdict::from_checks(&[c(Status::Pass, Severity::High)]),
            Verdict::NoWarningSigns
        );
        assert_eq!(
            Verdict::from_checks(&[c(Status::Info, Severity::Low)]),
            Verdict::NoWarningSigns
        );
        assert_eq!(
            Verdict::from_checks(&[c(Status::Warn, Severity::Low)]),
            Verdict::Suspicious
        );
        assert_eq!(
            Verdict::from_checks(&[c(Status::Warn, Severity::Medium)]),
            Verdict::Suspicious
        );
        assert_eq!(
            Verdict::from_checks(&[c(Status::Fail, Severity::Medium)]),
            Verdict::Suspicious
        );
        assert_eq!(
            Verdict::from_checks(&[
                c(Status::Warn, Severity::Medium),
                c(Status::Fail, Severity::High)
            ]),
            Verdict::HighRisk
        );
    }

    #[test]
    fn errors_never_pass_and_mark_incomplete() {
        let checks = [c(Status::Error, Severity::High)];
        assert_eq!(Verdict::from_checks(&checks), Verdict::NoWarningSigns);
        assert!(any_incomplete(&checks));
    }

    #[test]
    fn verdict_serialises_in_snake_case() {
        let json = serde_json::to_string(&Verdict::HighRisk).unwrap_or_default();
        assert_eq!(json, "\"high_risk\"");
    }
}
