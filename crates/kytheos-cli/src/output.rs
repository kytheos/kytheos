//! Output helpers shared by every command: colour, JSON and the `--fail-on` exit code.
//!
//! Exit codes (the same for every command):
//!
//! | code | meaning                                                              |
//! |------|----------------------------------------------------------------------|
//! | 0    | the check ran and nothing at or above `--fail-on` was found          |
//! | 1    | the check ran and found something at or above `--fail-on`            |
//! | 2    | bad input: unreadable file, invalid domain, unparsable config        |
//! | 3    | internal error: the HTTP client could not start, output failed       |

use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::OnceLock;

use clap::ValueEnum;
use kytheos_core::{Check, Severity, Status};
use serde::Serialize;

pub const EXIT_FINDINGS: u8 = 1;
pub const EXIT_BAD_INPUT: u8 = 2;
pub const EXIT_INTERNAL: u8 = 3;

/// Severity names accepted by `--fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<FailOn> for Severity {
    fn from(f: FailOn) -> Self {
        match f {
            FailOn::Info => Severity::Info,
            FailOn::Low => Severity::Low,
            FailOn::Medium => Severity::Medium,
            FailOn::High => Severity::High,
            FailOn::Critical => Severity::Critical,
        }
    }
}

/// The most severe check that needs action (status warn or fail). Passing, informational and
/// incomplete checks never count as findings.
pub fn worst_severity<'a>(checks: impl IntoIterator<Item = &'a Check>) -> Option<Severity> {
    checks
        .into_iter()
        .filter(|c| matches!(c.status, Status::Fail | Status::Warn))
        .map(|c| c.severity)
        .max()
}

/// Exit code for a finished check: 1 when the worst finding reaches the `--fail-on` threshold.
pub fn exit_for(worst: Option<Severity>, fail_on: Option<Severity>) -> ExitCode {
    match (worst, fail_on) {
        (Some(w), Some(t)) if w >= t => ExitCode::from(EXIT_FINDINGS),
        _ => ExitCode::SUCCESS,
    }
}

/// Print any serialisable value as pretty JSON on standard output.
pub fn print_json<T: Serialize + ?Sized>(value: &T) -> Result<(), ExitCode> {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            Ok(())
        }
        Err(e) => {
            eprintln!("Could not write the result: {e}");
            Err(ExitCode::from(EXIT_INTERNAL))
        }
    }
}

static COLOR: OnceLock<bool> = OnceLock::new();

/// Decide once whether text output uses colour: never with `--no-color`, never when the
/// `NO_COLOR` variable is set (https://no-color.org), never when `TERM=dumb`, and only when
/// standard output is a terminal.
pub fn init_color(no_color_flag: bool) {
    let env_off = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
    let on = !no_color_flag && !env_off && !dumb && std::io::stdout().is_terminal();
    let _ = COLOR.set(on);
}

/// Wrap `text` in an ANSI colour when colour is on. `code` is the SGR number, for example 31.
pub fn paint(code: u8, text: &str) -> String {
    if COLOR.get().copied().unwrap_or(false) {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Colour for a status label.
pub fn status_color(s: Status) -> u8 {
    match s {
        Status::Pass => 32,
        Status::Warn => 33,
        Status::Fail | Status::Error => 31,
        Status::Info => 36,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(status: Status, severity: Severity) -> Check {
        Check::new("t", "T", status, severity, "s")
    }

    #[test]
    fn worst_ignores_passes_info_and_errors() {
        let checks = [
            c(Status::Pass, Severity::Critical),
            c(Status::Info, Severity::High),
            c(Status::Error, Severity::Critical),
            c(Status::Warn, Severity::Low),
            c(Status::Fail, Severity::Medium),
        ];
        assert_eq!(worst_severity(&checks), Some(Severity::Medium));
        assert_eq!(worst_severity(&checks[..3]), None);
    }

    #[test]
    fn threshold_is_inclusive() {
        assert_eq!(
            exit_for(Some(Severity::High), Some(Severity::High)),
            ExitCode::from(1)
        );
        assert_eq!(
            exit_for(Some(Severity::Medium), Some(Severity::High)),
            ExitCode::SUCCESS
        );
        assert_eq!(exit_for(None, Some(Severity::Info)), ExitCode::SUCCESS);
        assert_eq!(exit_for(Some(Severity::Critical), None), ExitCode::SUCCESS);
    }

    #[test]
    fn paint_is_plain_until_colour_is_enabled() {
        // Tests never run on a terminal with init_color called, so this stays plain.
        assert_eq!(paint(31, "x"), "x");
    }
}
