//! Kytheos AI prompt safety check.
//!
//! Paste a system prompt; get its weaknesses, each as a [`Check`] with the evidence (line and
//! excerpt) and a fix, graded by the shared Kytheos evidence model. Everything runs offline in
//! this crate: we never call the user's model or any network service, and the prompt is never
//! stored. Secrets found in the prompt are masked in the result.
//!
//! Checks that read wording cover English. For prompts written mostly in another language they
//! report "not assessed" (status `error`), so the grade is withheld instead of guessed; the
//! checks for secrets, hidden characters, links and internal hosts run on any language.

pub mod rules;
pub mod text;

use kytheos_core::{Check, Report, Status};
use serde::Serialize;
use std::fmt;

pub use kytheos_core;

pub const ENGINE_VERSION: &str = concat!("promptcheck/", env!("CARGO_PKG_VERSION"));
/// Largest prompt we check, in characters.
pub const MAX_PROMPT_CHARS: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptError {
    Empty,
    TooLong,
}

impl fmt::Display for PromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PromptError::Empty => f.write_str("Paste the system prompt you want to check."),
            PromptError::TooLong => write!(
                f,
                "That prompt is longer than {MAX_PROMPT_CHARS} characters. Check it in parts."
            ),
        }
    }
}

impl std::error::Error for PromptError {}

#[derive(Debug, Clone, Serialize)]
pub struct PromptResult {
    pub report: Report,
    /// False when the wording checks could not run because the prompt is not in English.
    pub wording_assessed: bool,
    pub characters: usize,
    pub lines: usize,
}

/// Check a system prompt. Pure and offline.
pub fn check_prompt(prompt: &str) -> Result<PromptResult, PromptError> {
    if prompt.trim().is_empty() {
        return Err(PromptError::Empty);
    }
    let characters = prompt.chars().count();
    if characters > MAX_PROMPT_CHARS {
        return Err(PromptError::TooLong);
    }
    let mut text = text::Text::new(prompt);
    // Find secrets first, so no other check can quote one in its evidence.
    let secrets = rules::find_secrets(&text);
    text.redact(secrets.iter().map(|(_, s, _)| s.clone()));
    let english = rules::looks_english(&text);
    let mut checks: Vec<Check> = vec![
        rules::secrets(&text, &secrets),
        rules::hidden_characters(&text),
        rules::injection_prone(&text, english),
        rules::tool_confirmation(&text, english),
        rules::hierarchy(&text, english),
        rules::broad_role(&text, english),
        rules::exfiltration(&text, english),
        rules::scope(&text, english),
        rules::internal_details(&text),
    ];
    sort_checks(&mut checks);
    let report = Report::new(
        format!("System prompt, {characters} characters"),
        "prompt-check",
        ENGINE_VERSION,
        checks,
    );
    Ok(PromptResult {
        report,
        wording_assessed: english,
        characters,
        lines: text.lines(),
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
