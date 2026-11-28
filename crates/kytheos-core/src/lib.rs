//! Kytheos evidence model.
//!
//! Every Kytheos product produces a [`Report`]: a list of [`Check`]s, each with a
//! [`Status`], a [`Severity`], the [`Evidence`] it was based on and, where
//! something is wrong, a plain language fix. The grade is computed here, in
//! code, from the checks. AI may later explain a report, but it never changes
//! a status or the grade ("evidence decides, AI explains").

pub mod net;

use serde::{Deserialize, Serialize};

/// Outcome of a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The control is in place and configured well.
    Pass,
    /// Present but weak, or a best practice is missing.
    Warn,
    /// Missing or misconfigured in a way that creates real risk.
    Fail,
    /// Informational only; does not affect the grade.
    Info,
    /// We could not complete the check (network error, timeout). Never read as a pass.
    Error,
}

/// How much a failing check matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Points deducted from 100 when a check of this severity fails.
    /// A warning deducts half.
    fn penalty(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 4,
            Severity::Medium => 10,
            Severity::High => 20,
            Severity::Critical => 35,
        }
    }
}

/// One piece of evidence behind a check: what we looked at and what we saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// What was examined, for example `TXT _dmarc.example.com`.
    pub source: String,
    /// What was observed, verbatim where possible.
    pub observed: String,
}

impl Evidence {
    pub fn new(source: impl Into<String>, observed: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            observed: observed.into(),
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable identifier, for example `email.dmarc`.
    pub id: String,
    /// Short title shown to people, for example `DMARC policy`.
    pub title: String,
    pub status: Status,
    pub severity: Severity,
    /// One sentence in plain language saying what we found.
    pub summary: String,
    pub evidence: Vec<Evidence>,
    /// What to change, when the status is warn or fail.
    pub fix: Option<String>,
    /// Link to the standard or guidance the check is based on.
    pub reference: Option<String>,
}

impl Check {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        status: Status,
        severity: Severity,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status,
            severity,
            summary: summary.into(),
            evidence: Vec::new(),
            fix: None,
            reference: None,
        }
    }

    pub fn evidence(mut self, source: impl Into<String>, observed: impl Into<String>) -> Self {
        self.evidence.push(Evidence::new(source, observed));
        self
    }

    pub fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }

    pub fn reference(mut self, url: impl Into<String>) -> Self {
        self.reference = Some(url.into());
        self
    }
}

/// Letter grade for a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

/// Score out of 100 and the grade it maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Score {
    pub points: u32,
    /// `None` when any check could not be completed: we never grade what we could not see.
    pub grade: Option<Grade>,
    /// True when some checks could not be completed.
    pub incomplete: bool,
}

/// Compute the score from the checks. Deterministic and explainable:
/// start at 100, subtract each failure's penalty and half of each warning's.
/// Any critical failure caps the grade at D.
pub fn score(checks: &[Check]) -> Score {
    let mut deducted: u32 = 0;
    let mut critical_fail = false;
    let mut incomplete = false;
    for c in checks {
        match c.status {
            Status::Fail => {
                deducted += c.severity.penalty();
                critical_fail |= c.severity == Severity::Critical;
            }
            Status::Warn => deducted += c.severity.penalty() / 2,
            Status::Error => incomplete = true,
            Status::Pass | Status::Info => {}
        }
    }
    let points = 100u32.saturating_sub(deducted);
    let mut grade = match points {
        90..=100 => Grade::A,
        80..=89 => Grade::B,
        65..=79 => Grade::C,
        50..=64 => Grade::D,
        _ => Grade::F,
    };
    if critical_fail && grade < Grade::D {
        grade = Grade::D;
    }
    Score {
        points,
        grade: if incomplete { None } else { Some(grade) },
        incomplete,
    }
}

/// A complete report for one subject (a domain, a repository, a prompt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// What was assessed, for example `example.com`.
    pub subject: String,
    /// Which product produced it, for example `domain-check`.
    pub kind: String,
    pub engine_version: String,
    pub score: Score,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn new(
        subject: impl Into<String>,
        kind: impl Into<String>,
        engine_version: impl Into<String>,
        checks: Vec<Check>,
    ) -> Self {
        let score = score(&checks);
        Self {
            subject: subject.into(),
            kind: kind.into(),
            engine_version: engine_version.into(),
            score,
            checks,
        }
    }

    /// Checks that need action, most severe first.
    pub fn actions(&self) -> Vec<&Check> {
        let mut v: Vec<&Check> = self
            .checks
            .iter()
            .filter(|c| matches!(c.status, Status::Fail | Status::Warn))
            .collect();
        v.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| status_rank(b.status).cmp(&status_rank(a.status)))
        });
        v
    }
}

fn status_rank(s: Status) -> u8 {
    match s {
        Status::Fail => 2,
        Status::Warn => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(status: Status, severity: Severity) -> Check {
        Check::new("t", "T", status, severity, "s")
    }

    #[test]
    fn all_pass_is_a() {
        let s = score(&[
            c(Status::Pass, Severity::High),
            c(Status::Info, Severity::Info),
        ]);
        assert_eq!(s.points, 100);
        assert_eq!(s.grade, Some(Grade::A));
        assert!(!s.incomplete);
    }

    #[test]
    fn warnings_cost_half() {
        let s = score(&[c(Status::Warn, Severity::High)]);
        assert_eq!(s.points, 90);
        assert_eq!(s.grade, Some(Grade::A));
    }

    #[test]
    fn critical_failure_caps_grade_at_d() {
        let s = score(&[c(Status::Fail, Severity::Critical)]);
        assert_eq!(s.points, 65);
        assert_eq!(s.grade, Some(Grade::D));
    }

    #[test]
    fn errors_mark_the_score_incomplete_but_never_pass() {
        let s = score(&[c(Status::Error, Severity::High)]);
        assert!(s.incomplete);
        assert_eq!(s.grade, None);
    }

    #[test]
    fn many_failures_floor_at_zero() {
        let checks: Vec<Check> = (0..10)
            .map(|_| c(Status::Fail, Severity::Critical))
            .collect();
        let s = score(&checks);
        assert_eq!(s.points, 0);
        assert_eq!(s.grade, Some(Grade::F));
    }

    #[test]
    fn actions_sorted_by_severity() {
        let r = Report::new(
            "x",
            "k",
            "0",
            vec![
                c(Status::Warn, Severity::Low),
                c(Status::Fail, Severity::High),
                c(Status::Pass, Severity::Critical),
            ],
        );
        let a = r.actions();
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].severity, Severity::High);
    }

    #[test]
    fn serialises_in_snake_case() {
        let json = serde_json::to_string(&c(Status::Fail, Severity::Critical)).unwrap_or_default();
        assert!(json.contains("\"status\":\"fail\""));
        assert!(json.contains("\"severity\":\"critical\""));
    }
}
